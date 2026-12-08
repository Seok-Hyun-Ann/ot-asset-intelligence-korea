# -*- coding: utf-8 -*-
"""신뢰할 수 없는 입력을 다루는 **유일한** 모듈 (표 31, 표 40, R09, NFR-SEC-003).

번들과 CSV 는 외부에서 폐쇄망으로 들어가는 유일한 통로다. 여기가 뚫리면 앞선
세 슬라이스의 방어가 전부 무의미해진다.

다른 모듈에서 `zipfile.extractall` · `json.load` · `csv.reader` 를 직접 부르지 말 것.
전부 이 모듈을 거친다.

방어 대상 (표 40 '파서 적대'):
  경로순회(zip slip) · 절대경로 · 드라이브 문자 · 심볼릭 링크
  압축폭탄(압축비·총량·멤버 수) · 거대 JSON · 과중첩 JSON · CSV 수식 인젝션
  XML 외부 엔티티(XXE) · 내부 엔티티 폭탄(빌리언 러프스) · XML 과중첩
  캡처 길이 필드 위조 · pcapng 블록 길이 0/거대 · 잘린 헤더
"""
from __future__ import annotations

import contextlib
import json
import math
import os
import shutil
import stat
import tempfile
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Iterable, List, Optional, Tuple

# 기본 한계. 호출자가 낮출 수는 있어도 무제한으로 만들 수는 없다.
MAX_RATIO = 100                      # 압축비 상한 (압축폭탄)
MAX_TOTAL_BYTES = 256 * 1024 * 1024  # 압축 해제 총량
MAX_MEMBERS = 10_000
MAX_JSON_BYTES = 64 * 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_CAPTURE_BYTES = 512 * 1024 * 1024
MAX_PACKETS = 5_000_000
MAX_SNAPLEN = 262_144                # 표준 최대 스냅 길이
MAX_XML_BYTES = 64 * 1024 * 1024
MAX_XML_DEPTH = 100                  # AutomationML 실제 깊이는 20 안쪽이다
MAX_XML_ELEMENTS = 2_000_000

# OWASP CSV 수식 인젝션: 이 문자로 시작하면 스프레드시트가 수식으로 해석한다
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


class InputError(ValueError):
    """**입력이 틀렸다** — 프로그램의 결함이 아니다 (ADR-052 O9).

    사람이 준 파일 · 값을 읽다가 '이 값은 받을 수 없다' 고 멈출 때 쓴다. 명령줄은 이 갈래(와
    `UnsafeInput`)만 한 줄로 바꿔 말한다. 그냥 `ValueError` 는 잡지 않는다 — 엔진 안의 결함이
    한 줄짜리 '입력 오류' 로 둔갑하면 안 된다. `ValueError` 의 아래 갈래라서, 전부터 있던
    `except ValueError` 와 `pytest.raises(ValueError)` 는 그대로 돈다.
    """


class UnsafeInput(Exception):
    """거부 사유를 반드시 들고 다닌다 — 감사 로그가 이 문자열을 기록한다."""

    def __init__(self, reason: str, member: Optional[str] = None):
        self.reason = reason
        self.member = member
        super().__init__("%s%s" % (reason, (" (%s)" % member) if member else ""))


class NotJsonNumber(UnsafeInput, ValueError):
    """JSON 파일에 `NaN` · `Infinity` · `-Infinity` 가 숫자로 적혀 있다 (ADR-052 F41).

    두 갈래에 다 든다. 파싱 단계의 거부라 `UnsafeInput` 이다 — 'JSON 파싱 실패' 를 `except UnsafeInput`
    으로 받던 곳(번들 검증 · 가져오기)이 그대로 받는다. 그리고 `ValueError` 다 — 이 값은 전에는 파싱을
    지나 읽는 쪽의 값 검사에 닿았고(정책 파일의 `vendor_critical_cvss: NaN` 은 `load_policy` 가
    `ValueError` 로 거부했다), 그 거부를 `except ValueError` 로 받던 곳이 그대로 받는다.
    """


# --------------------------------------------------------------------------
# ZIP
# --------------------------------------------------------------------------
def check_member_name(name: str) -> None:
    """멤버 이름 단위 방어. zipfile 이 플랫폼별로 이름을 정규화하므로
    실제 아카이브로는 만들 수 없는 공격 이름도 여기서 직접 검증한다."""
    if not name:
        raise UnsafeInput("빈 멤버 이름")
    if "\\" in name:
        raise UnsafeInput("역슬래시 경로 — 윈도우 경로 주입 시도", name)
    if name.startswith("/"):
        raise UnsafeInput("절대 경로", name)
    if len(name) > 2 and name[1] == ":":
        raise UnsafeInput("드라이브 문자 포함 경로", name)
    parts = PurePosixPath(name).parts
    if any(p == ".." for p in parts):
        raise UnsafeInput("상위 디렉터리 참조(zip slip)", name)
    if any(p.startswith("/") for p in parts):
        raise UnsafeInput("절대 경로 조각", name)


#: zip 을 열거나 멤버를 읽을 때 표준 라이브러리가 던지는 것으로 **우리가 만들어 본** 것 (ADR-052 F5).
#: 이 목록으로 걸러 잡지는 않는다 — 목록에 없는 예외(`UnicodeDecodeError` · `OSError` · `LZMAError`)를 던지는
#: 깨짐이 있었다 (F51). zip 을 읽는 자리는 `reading_zip` 이 무엇이든 `UnsafeInput` 으로 바꾼다. 이름은 기록으로 남긴다.
#:   BadZipFile·LargeZipFile  zip 이 아님 · CRC 불일치 · 헤더 불일치
#:   zlib.error · EOFError     깨지거나 잘린 압축 스트림
#:   NotImplementedError       지원하지 않는 압축 방식
#:   RuntimeError              암호가 걸린 멤버
ZIP_ERRORS = (zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error, EOFError,
              NotImplementedError, RuntimeError)


def broken_zip(exc: BaseException, member: Optional[str] = None) -> UnsafeInput:
    """표준 라이브러리의 zip 예외를 거부 사유로 바꾼다."""
    return UnsafeInput("압축 파일이 깨졌거나 zip 이 아닙니다 (%s: %s)"
                       % (type(exc).__name__, exc), member)


@contextlib.contextmanager
def reading_zip(member: Optional[str] = None):
    """이 블록 안의 **zip 읽기**가 던지는 것은 무엇이든 `UnsafeInput` 이다 (ADR-052 F51).

    예외의 종류를 세지 않는다. 열린 zip 을 읽다가 표준 라이브러리가 던지는 것은 — 이름을 풀지 못했든
    (`UnicodeDecodeError`), 압축 스트림이 깨졌든(`OSError` · `LZMAError` · `zlib.error`) — 전부 '깨졌거나
    조작된 아카이브' 라는 같은 사실이고, 목록으로 세면 빠진 것이 샌다. **zip 을 읽는 줄만** 감싼다:
    풀어 쓰는 쪽의 오류(디스크가 찼다)까지 '깨진 zip' 이라고 말하지 않게.
    """
    try:
        yield
    except UnsafeInput:
        raise
    except Exception as exc:
        raise broken_zip(exc, member) from exc


@contextlib.contextmanager
def open_zip(zip_path):
    """zip 을 읽으려고 연다. **파일은 우리가 열고**, 그 뒤는 `zipfile` 에 맡긴다.

    그래서 갈래가 둘로 나뉜다: 경로가 틀린 것(없는 파일 · 권한)은 `open` 의 `OSError` 그대로이고
    (입력이 나쁜 것이 아니다), 열린 뒤에 `zipfile` 이 던지는 것은 전부 `UnsafeInput` 이다.
    멤버를 읽는 줄은 부르는 쪽이 `reading_zip` 으로 감싼다.
    """
    with open(zip_path, "rb") as fh:
        with reading_zip():
            zf = zipfile.ZipFile(fh)
        try:
            yield zf
        finally:
            zf.close()


def inspect_zip(zip_path, *, max_ratio=MAX_RATIO, max_total=MAX_TOTAL_BYTES,
                max_members=MAX_MEMBERS) -> List[zipfile.ZipInfo]:
    """**한 바이트도 풀기 전에** 중앙 디렉터리만 보고 판단한다."""
    with open_zip(zip_path) as zf:
        with reading_zip():
            infos = zf.infolist()

        if len(infos) > max_members:
            raise UnsafeInput("멤버 수 %d > 상한 %d" % (len(infos), max_members))

        total = 0
        for info in infos:
            check_member_name(info.filename)

            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode):
                raise UnsafeInput("심볼릭 링크 멤버", info.filename)
            if info.filename.endswith("/"):
                continue  # 디렉터리 엔트리

            total += info.file_size
            if total > max_total:
                raise UnsafeInput("압축 해제 총량 %d > 상한 %d" % (total, max_total),
                                  info.filename)
            if info.file_size > 0 and info.compress_size == 0:
                raise UnsafeInput("압축 크기 0 — 조작된 헤더", info.filename)
            if info.compress_size > 0:
                ratio = info.file_size / info.compress_size
                if ratio > max_ratio:
                    raise UnsafeInput("압축비 %.0f > 상한 %d (압축폭탄)" % (ratio, max_ratio),
                                      info.filename)
        return infos


def _check_final_path(dest: Path, name: str) -> None:
    """`dest/name` 으로 옮겨도 되는가 — `dest` 는 이미 실제 경로(resolve)다.

    ① 실제 경로가 `dest` 안이어야 한다. 대상 폴더에 이미 있던 링크(심볼릭 링크 · 정션)가 밖을 가리키면
    `os.replace` 는 그 링크를 따라 밖에 쓴다. ② 지나가는 폴더 자리에 파일이 있거나, 파일을 놓을 자리에
    폴더가 있으면 옮기다 멈춘다 — 그 앞의 멤버는 이미 옮겨진 뒤다.
    """
    final = dest / name
    if not str(final.resolve()).startswith(str(dest) + os.sep):
        raise UnsafeInput("대상 디렉터리 밖으로 해석됨 — 대상 폴더 안의 링크가 밖을 가리킵니다", name)
    for parent in final.relative_to(dest).parents:
        if str(parent) != "." and (dest / parent).exists() and not (dest / parent).is_dir():
            raise UnsafeInput("대상 폴더에 같은 이름의 파일이 있어 폴더를 만들 수 없습니다: %s"
                              % parent.as_posix(), name)
    if final.is_dir():
        raise UnsafeInput("대상 폴더에 같은 이름의 폴더가 있어 파일을 놓을 수 없습니다", name)


def safe_extract(zip_path, dest, **limits) -> List[str]:
    """검사를 통과한 멤버만, 대상 디렉터리 안으로만 푼다. **전부 풀리거나, 아무것도 남지 않는다.**

    멤버는 먼저 대상 옆의 임시 폴더에 푼다. 크기를 속였거나 내용이 깨진 멤버는 사전
    검사(중앙 디렉터리)를 지나 **푸는 도중에** 드러나는데, 대상에 바로 풀면 그 앞의
    멤버와 0바이트 파일이 남는다. 끝까지 풀린 뒤에만 대상으로 옮기고, 임시 폴더는
    성공이든 실패든 지운다. 대상 폴더에 이미 있던 파일은 실패 때 건드리지 않는다.

    옮기기 전에 **옮길 자리를 전부 먼저 본다** (ADR-052 F51). 임시 폴더 안의 경로만 보면, 이미 있는 대상
    폴더 안의 링크(심볼릭 링크 · Windows 의 정션)를 따라 대상 밖에 쓰게 된다. 대상에 같은 이름의 파일이 있어
    폴더를 만들 수 없는 경우도 여기서 걸러, 절반만 옮긴 채 멈추지 않는다.
    """
    dest = Path(dest).resolve()
    infos = inspect_zip(zip_path, **limits)

    dest.parent.mkdir(parents=True, exist_ok=True)
    # 대상과 같은 볼륨에 둔다 — 옮기는 것이 복사가 아니라 이름 바꾸기가 되게
    tmp = Path(tempfile.mkdtemp(prefix=".%s.partial-" % dest.name, dir=dest.parent)).resolve()
    written: List[str] = []
    try:
        with open_zip(zip_path) as zf:
            for info in infos:
                if info.filename.endswith("/"):
                    continue
                target = (tmp / info.filename).resolve()
                # 이름 검사를 통과해도 최종 경로를 한 번 더 확인한다
                if not str(target).startswith(str(tmp) + os.sep):
                    raise UnsafeInput("대상 디렉터리 밖으로 해석됨", info.filename)
                try:
                    # 방금 만든 빈 폴더다 — 여기서 자리를 못 만들면 멤버의 이름 탓이다
                    # (파일이면서 폴더인 이름 · 파일 시스템이 받지 않는 이름)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    out = open(target, "wb")
                except OSError as exc:
                    # 사유에 임시 폴더의 경로를 싣지 않는다 (감사 기록에 남는 글이다)
                    raise UnsafeInput("멤버를 풀 자리를 만들 수 없습니다 (%s: %s)"
                                      % (type(exc).__name__, exc.strerror or "이름을 쓸 수 없습니다"),
                                      info.filename) from exc
                with out:
                    with reading_zip(info.filename):
                        src = zf.open(info)
                    with src:
                        remaining = info.file_size
                        while remaining > 0:
                            with reading_zip(info.filename):
                                chunk = src.read(min(1 << 20, remaining))
                            if not chunk:
                                raise UnsafeInput("선언된 크기보다 짧은 멤버", info.filename)
                            out.write(chunk)
                            remaining -= len(chunk)
                written.append(info.filename)

        dest.mkdir(parents=True, exist_ok=True)
        # **하나도 옮기기 전에** 옮길 자리를 전부 본다 — 하나라도 걸리면 대상은 그대로다
        for name in written:
            _check_final_path(dest, name)
        for name in written:
            if not (tmp / name).exists():
                continue          # 같은 이름이 두 번 든 zip — 이미 옮겼다 (예전처럼 뒤의 것이 남는다)
            final = dest / name
            final.parent.mkdir(parents=True, exist_ok=True)
            os.replace(tmp / name, final)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return written


# --------------------------------------------------------------------------
# JSON
# --------------------------------------------------------------------------
def json_bool(obj: dict, key: str, where: str, source: str) -> bool:
    """불리언 선언을 읽는다. **JSON 불리언(`true`·`false`)만 받는다** (ADR-052 F1).

    `bool(값)` 으로 읽으면 문자열 `"false"`·`"no"`·`"아니오"` 가 참이 된다. 그 칸이
    사이트 프로파일의 `conduits_complete` 면 "연결을 전부 적었다" 로 읽혀 도달성이
    '닿지 않는다' 까지 간다 — 사람이 '아니다' 라고 적은 것이 안전 쪽 결론을 만든다.
    뜻을 짐작해서 고쳐 읽지 않는다. 키가 없으면 기본값(거짓)이고, 그 밖의 값
    (문자열·숫자·null)은 `ValueError` 로 거부한다.

    사람이 손으로 적는 파일 셋(사이트 프로파일·토폴로지·구역 선언)이 같은 함수로
    읽는다 — 한 파일은 막고 다른 파일은 받으면 같은 실수가 다른 문으로 들어온다.
    """
    if key not in obj:
        return False
    value = obj[key]
    if value is True or value is False:
        return value
    raise InputError(
        "%s 의 %s 는 true 또는 false 여야 합니다 (받은 것: %r) — 따옴표 없이 적거나 "
        "키를 지워 주세요 (%s)" % (where, key, value, source))


def json_number(obj: dict, key: str, where: str, source: str, cast=float):
    """숫자 칸을 읽는다. 키가 없거나 `null` 이면 None(미상)이다 (ADR-052 O9b).

    숫자와 숫자로 읽히는 글자(`"3.5"`)를 받는다. 읽지 못하면 어느 파일의 어느 칸인지 말하는
    `InputError` 다(파이썬의 `could not convert string to float` 추적 출력이 아니다).

    **파이썬이 숫자로 바꿔 주는 것을 전부 받지는 않는다** (ADR-052 F41 — 오타는 오류, 빈칸은 미확인):

      · `true` · `false` — `float(True)` 는 1.0 이다. 불리언은 숫자가 아니다.
      · 유한하지 않은 값 — `NaN` · `"nan"` · `"inf"` · `"-inf"` · `1e999`. `float()` 는 전부 읽는다.
        NaN 은 어떤 비교에도 거짓이라, Purdue 레벨에 들어가면 '외부(4 이상)인가' 가 조용히
        '아니오' 가 된다.
      · `cast=int` 일 때 정수가 아닌 값 — `int(502.5)` 는 말없이 502 다.
    """
    value = obj.get(key)
    if value is None:
        return None
    want = "정수" if cast is int else "숫자"
    refused = InputError("%s 의 %s 는 %s여야 합니다 (받은 것: %r) — 모르면 키를 지워 주세요 "
                         "(미상으로 다룹니다) (%s)" % (where, key, want, value, source))
    if isinstance(value, bool):
        raise refused
    try:
        if cast is int:
            if isinstance(value, float) and value != int(value):
                raise refused
            return int(value)
        number = float(value)
    except (TypeError, ValueError, OverflowError):      # int(inf) 는 OverflowError, int(nan) 은 ValueError 다
        raise refused from None
    if not math.isfinite(number):
        raise refused
    return number


#: Purdue 레벨의 범위 — 0(물리 공정) … 5(외부). 사이가 있다: 참조 토폴로지의 IDMZ 가 3.5 다 (ADR-013).
PURDUE_MIN, PURDUE_MAX = 0.0, 5.0


def json_purdue_level(obj: dict, key: str, where: str, source: str):
    """Purdue 레벨 칸을 읽는다 — `json_number` 가 읽은 숫자가 0 이상 5 이하일 때만 받는다 (ADR-052 F41).

    레벨은 판정에 쓰인다: 진입점이 4 이상이면 '외부' 다(H03). 범위 밖의 숫자는 레벨이 아니라
    잘못 적은 값이다 — `-1` 은 '내부' 로, `40` 은 '외부' 로 읽혔다. 어느 쪽이든 짐작이므로
    한 줄로 돌려보낸다. 키가 없거나 `null` 이면 전처럼 None(미상)이다.
    """
    level = json_number(obj, key, where, source)
    if level is None:
        return None
    if not PURDUE_MIN <= level <= PURDUE_MAX:
        raise InputError("%s 의 %s 는 0 이상 5 이하여야 합니다 (받은 것: %r) — Purdue 레벨은 0(물리 공정)부터 "
                         "5(외부)까지입니다. 모르면 키를 지워 주세요 (미상으로 다룹니다) (%s)"
                         % (where, key, obj.get(key), source))
    return level


def _depth(obj, limit: int, level: int = 0, name: Optional[str] = None) -> None:
    if level > limit:
        raise UnsafeInput("JSON 중첩 깊이 > 상한 %d" % limit, name)
    if isinstance(obj, dict):
        for v in obj.values():
            _depth(v, limit, level + 1, name)
    elif isinstance(obj, list):
        for v in obj:
            _depth(v, limit, level + 1, name)


def _textual_depth(text: str, limit: int, name: Optional[str] = None) -> None:
    """파싱 **전에** 괄호 깊이를 센다.

    `json.loads` 는 깊이 제한이 없어 과중첩 입력에서 RecursionError 로 죽는다 —
    파싱한 뒤에 깊이를 재는 것은 이미 늦다. 문자열 안의 괄호는 세지 않는다.
    `name` 은 거부할 때 말할 파일 이름이다 — 크기 · 파싱 거부와 같이 `UnsafeInput.member` 에
    싣는다(이유 문장 `reason` 은 그대로다 · ADR-052 O9b).
    """
    depth = 0
    in_str = False
    escaped = False
    for ch in text:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            if depth > limit:
                raise UnsafeInput("JSON 중첩 깊이 > 상한 %d" % limit, name)
        elif ch in "]}":
            depth -= 1


def bounded_json_loads(raw, *, max_bytes=MAX_JSON_BYTES, max_depth=MAX_JSON_DEPTH,
                       name: Optional[str] = None):
    """바이트/문자열을 한계 안에서 파싱한다.

    CSAF·KEV 는 원문 바이트로 sha256 을 먼저 계산하므로 경로가 아니라 바이트를
    받는다. 검사는 `bounded_json_load` 와 같다 — 크기 → 파싱 전 깊이 → 파싱 → 깊이.
    """
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) > max_bytes:
            raise UnsafeInput("JSON 크기 %d > 상한 %d" % (len(raw), max_bytes), name)
        try:
            text = bytes(raw).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise UnsafeInput("UTF-8 디코딩 실패: %s" % exc, name)
    else:
        text = str(raw)
        if len(text.encode("utf-8")) > max_bytes:
            raise UnsafeInput("JSON 크기 > 상한 %d" % max_bytes, name)

    _textual_depth(text, max_depth, name)    # 파싱 전 방어

    def not_json(token):
        # `NaN` · `Infinity` · `-Infinity` 는 JSON 이 아니다(RFC 8259). 파이썬의 json 은 기본으로 읽어 준다 —
        # 읽어 주면 숫자 칸에 '어떤 비교에도 거짓' 인 값이 들어온다 (ADR-052 F41).
        raise NotJsonNumber("JSON 이 아닌 숫자 %s — NaN · Infinity 는 받지 않습니다" % token, name)

    try:
        data = json.loads(text, parse_constant=not_json)
    except json.JSONDecodeError as exc:
        raise UnsafeInput("JSON 파싱 실패: %s" % exc, name)
    except RecursionError:                    # 최후 방어선
        raise UnsafeInput("JSON 중첩이 파서 한계를 초과했습니다", name)
    _depth(data, max_depth, name=name)
    return data


def check_json_bounds(raw, *, max_bytes=MAX_JSON_BYTES, max_depth=MAX_JSON_DEPTH,
                      name="<body>") -> None:
    """**파싱하지 않고** 크기와 깊이만 본다. 통과하면 아무것도 돌려주지 않는다.

    HTTP 본문처럼 **다른 곳이 파싱할 바이트**를 위한 것이다. `bounded_json_loads`
    를 쓰면 같은 본문을 두 번 파싱하게 된다 — FastAPI 가 이미 파싱하기 때문이다.
    여기서는 파싱 전 방어만 하고 파싱은 프레임워크에 맡긴다.
    """
    if len(raw) > max_bytes:
        raise UnsafeInput("JSON 크기 %d > 상한 %d" % (len(raw), max_bytes), name)
    try:
        text = bytes(raw).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise UnsafeInput("UTF-8 디코딩 실패: %s" % exc, name)
    _textual_depth(text, max_depth, name)


def bounded_json_load(path, *, max_bytes=MAX_JSON_BYTES, max_depth=MAX_JSON_DEPTH):
    path = Path(path)
    size = path.stat().st_size
    if size > max_bytes:
        raise UnsafeInput("JSON 크기 %d > 상한 %d" % (size, max_bytes), path.name)
    return bounded_json_loads(path.read_bytes(), max_bytes=max_bytes,
                              max_depth=max_depth, name=path.name)


# --------------------------------------------------------------------------
# CSV
# --------------------------------------------------------------------------
MAX_CSV_BYTES = 32 * 1024 * 1024
MAX_CSV_ROWS = 100_000

#: 현장 표를 읽을 때 **순서대로** 시도하는 인코딩.
#:
#: 한국 Excel 의 「CSV(쉼표로 분리)」 기본 저장은 **CP949** 다. UTF-8 만 받으면
#: 현업자의 **첫 시도가 100% 실패한다** — "엑셀에서 'CSV UTF-8' 로 다시 저장해
#: 주세요" 라고 친절하게 말해도 설비 800대를 공장별로 다시 저장하게 만든다.
#: 추측이 아니라 **순서 있는 시도**다: UTF-8 로 읽히면 UTF-8 이고, 아니면 CP949 다.
#: 둘 다 아니면 그때 사람에게 묻는다.
TABLE_ENCODINGS = ("utf-8-sig", "cp949")


def _decode_table(raw: bytes, name: str) -> Tuple[str, str]:
    """표 파일 바이트를 글자로. 쓴 인코딩을 함께 돌려준다.

    **무엇으로 읽었는지 알려주는 이유**: 글자가 깨진 채로 조용히 들어가면
    `제조사` 가 `������` 가 되어 식별이 통째로 실패하는데, 화면에는 그냥
    '일치 항목 없음' 으로 뜬다 (불변 규칙 1 의 입구다).
    """
    for enc in TABLE_ENCODINGS:
        try:
            return raw.decode(enc), enc
        except UnicodeDecodeError:
            continue
    raise UnsafeInput(
        "글자 인코딩을 알 수 없습니다 (%s 로 읽어 봤습니다) — 엑셀에서 "
        "'CSV UTF-8' 로 다시 저장하거나 .xlsx 를 그대로 주세요"
        % " · ".join(TABLE_ENCODINGS), name)


def bounded_csv_rows(path, *, max_bytes=MAX_CSV_BYTES, max_rows=MAX_CSV_ROWS):
    """CSV 를 한계 안에서 읽는다. 이 모듈이 `csv.reader` 를 부르는 **유일한** 곳이다.

    이 파일 머리의 규칙("`csv.reader` 를 직접 부르지 말 것")은 여기 읽기가 없으면
    지킬 수 없는 말이었다 — `csvimport` 가 자기 상한을 들고 직접 불렀다.

    디코딩 실패도 `UnsafeInput` 으로 바꾼다. `UnicodeDecodeError` 로 새면 호출자의
    `except UnsafeInput` 을 지나쳐 원시 traceback 이 사용자에게 간다 — 읽을 수 없는
    형식은 그렇다고 **말해야** 한다 (ADR-038).

    돌려주는 것은 `(헤더, [(행 번호, 행 dict)], 인코딩)` 이고 행 번호는 1부터 센
    파일 기준이다 (1행은 헤더이므로 데이터는 2부터). **인코딩을 함께 주는 이유**는
    글자가 깨진 채 조용히 들어가면 `제조사` 가 깨져 식별이 통째로 실패하는데
    화면에는 그냥 '일치 항목 없음' 으로 뜨기 때문이다.
    """
    import csv
    import io as _io

    path = Path(path)
    size = path.stat().st_size
    if size > max_bytes:
        raise UnsafeInput("CSV 크기 %d > 상한 %d" % (size, max_bytes), path.name)
    raw = path.read_bytes()
    text, encoding = _decode_table(raw, path.name)
    try:
        reader = csv.DictReader(_io.StringIO(text))
        headers = reader.fieldnames or []
        rows = []
        for i, row in enumerate(reader, start=2):      # 1행은 헤더
            if i - 1 > max_rows:
                raise UnsafeInput("행 수 > 상한 %d" % max_rows, path.name)
            rows.append((i, row))
    except csv.Error as exc:
        raise UnsafeInput("CSV 를 해석할 수 없습니다: %s" % exc, path.name)
    return headers, rows, encoding


# --------------------------------------------------------------------------
# Zeek 로그 (ADR-051)
# --------------------------------------------------------------------------
MAX_ZEEK_BYTES = 512 * 1024 * 1024
MAX_ZEEK_ROWS = 5_000_000
#: 압축 해제 총량 상한. 로테이트된 Zeek 로그는 `.log.gz` 이고, **gzip 폭탄은
#: zip 폭탄과 같은 공격**이다 — 1MB 가 수십 GB 로 풀릴 수 있다. `inspect_zip` 처럼
#: 중앙 디렉터리를 먼저 볼 수가 없으므로(gzip 에는 그런 것이 없다) **읽어 가며**
#: 센다. gzip 꼬리의 ISIZE 필드는 공격자가 고치면 거짓말을 하므로 믿지 않는다.
MAX_ZEEK_UNCOMPRESSED = 2 * 1024 * 1024 * 1024

#: Zeek TSV 의 '값이 없음' 표기. `-` 를 빈 문자열로 접으면 '모른다' 와 '없다' 가
#: 섞인다 — 그래서 구분해서 `None` 으로 돌려준다 (불변 규칙 2).
ZEEK_UNSET = "-"
ZEEK_EMPTY = "(empty)"


def _gunzip_bounded(path: Path, max_out: int) -> bytes:
    """`.gz` 를 **상한 안에서만** 푼다. 꼬리의 선언 크기를 믿지 않는다."""
    import gzip
    out = bytearray()
    with gzip.open(path, "rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            out += chunk
            if len(out) > max_out:
                raise UnsafeInput(
                    "압축을 풀면 %d바이트를 넘습니다 (상한 %d) — gzip 폭탄일 수 "
                    "있습니다" % (len(out), max_out), path.name)
    return bytes(out)


def _zeek_tsv(text: str, name: str, max_rows: int):
    """Zeek TSV. 머리글은 `#fields` 줄이 **선언한다** — 짐작하지 않는다."""
    sep = "\t"
    fields: Optional[List[str]] = None
    rows: List[dict] = []
    for line in text.splitlines():
        if line.startswith("#"):
            if line.startswith("#separator"):
                raw = line.split(None, 1)[1] if " " in line else "\\x09"
                sep = raw.encode().decode("unicode_escape") or "\t"
            elif line.startswith("#fields"):
                fields = line.split(sep)[1:]
            continue
        if not line.strip() or fields is None:
            continue
        if len(rows) >= max_rows:
            raise UnsafeInput("행 수 > 상한 %d" % max_rows, name)
        parts = line.split(sep)
        row = {}
        for i, key in enumerate(fields):
            v = parts[i] if i < len(parts) else ZEEK_UNSET
            # **`-` 는 '모른다' 다.** 빈 문자열로 접으면 '없다' 와 섞인다.
            row[key] = None if v == ZEEK_UNSET else ("" if v == ZEEK_EMPTY else v)
        rows.append(row)
    if fields is None:
        raise UnsafeInput(
            "Zeek TSV 에 `#fields` 머리글이 없습니다 — 열 이름을 짐작하지 "
            "않습니다. JSON 로그라면 그대로 주셔도 됩니다", name)
    return fields, rows


def _zeek_json(text: str, name: str, max_rows: int):
    """Zeek JSON lines (Malcolm 기본). 한 줄에 객체 하나."""
    fields: List[str] = []
    rows: List[dict] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if len(rows) >= max_rows:
            raise UnsafeInput("행 수 > 상한 %d" % max_rows, name)
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise UnsafeInput("JSON 로그 한 줄을 읽지 못했습니다: %s" % exc, name)
        if not isinstance(row, dict):
            raise UnsafeInput("JSON 로그의 한 줄이 객체가 아닙니다", name)
        for k in row:
            if k not in fields:
                fields.append(k)
        rows.append(row)
    return fields, rows


def bounded_zeek_log(path, *, max_bytes=MAX_ZEEK_BYTES, max_rows=MAX_ZEEK_ROWS,
                     max_uncompressed=MAX_ZEEK_UNCOMPRESSED):
    """Zeek 로그 한 장을 한계 안에서 읽는다. `(필드, 행)` 을 돌려준다.

    TSV(`#fields` 머리글)와 JSON lines 를 모두 받고 `.gz` 를 푼다 — 로테이트된
    현장 로그가 대개 `.log.gz` 다. **열 이름을 짐작하지 않는다**: TSV 는
    `#fields` 가 선언하고, JSON 은 키가 곧 이름이다.
    """
    path = Path(path)
    size = path.stat().st_size
    if size > max_bytes:
        raise UnsafeInput("로그 크기 %d > 상한 %d" % (size, max_bytes), path.name)

    if path.suffix == ".gz":
        raw = _gunzip_bounded(path, max_uncompressed)
    else:
        raw = path.read_bytes()
    text, _enc = _decode_table(raw, path.name)

    head = text.lstrip()[:1]
    if head == "{":
        return _zeek_json(text, path.name, max_rows)
    return _zeek_tsv(text, path.name, max_rows)


# --------------------------------------------------------------------------
# 캡처 (pcap · pcapng)
# --------------------------------------------------------------------------
import struct

#: 매직 바이트. 확장자를 믿지 않는다 — `.pcap` 인데 아닐 수도, 아닌데 맞을 수도.
PCAP_MAGICS = {
    b"\xa1\xb2\xc3\xd4": ("<", False),   # big-endian 기록 → 우리는 뒤집어 읽는다
    b"\xd4\xc3\xb2\xa1": ("<", False),
    b"\xa1\xb2\x3c\x4d": ("<", True),    # 나노초 해상도
    b"\x4d\x3c\xb2\xa1": ("<", True),
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


@dataclass(frozen=True)
class Packet:
    """패킷 한 개. `data` 는 링크 계층부터의 **원문 바이트**다."""

    ts: float                 # 초 단위 (epoch)
    data: bytes
    link_type: int


def _endian(magic: bytes) -> Tuple[str, bool]:
    """(struct 접두사, 나노초 여부). 매직이 뒤집혀 있으면 바이트 순서도 뒤집힌다."""
    if magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        return ">", magic == b"\xa1\xb2\x3c\x4d"
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        return "<", magic == b"\x4d\x3c\xb2\xa1"
    raise UnsafeInput("캡처 파일이 아닙니다 (매직 바이트 불일치)")


def capture_kind(raw: bytes) -> str:
    """`pcap` · `pcapng` · 아니면 예외."""
    if len(raw) < 4:
        raise UnsafeInput("파일이 너무 짧습니다")
    if raw[:4] == PCAPNG_MAGIC:
        return "pcapng"
    if raw[:4] in PCAP_MAGICS:
        return "pcap"
    raise UnsafeInput("캡처 파일이 아닙니다 (pcap/pcapng 매직이 아님)")


def _read_pcap(raw: bytes, max_packets: int):
    end, nano = _endian(raw[:4])
    if len(raw) < 24:
        raise UnsafeInput("캡처 헤더가 잘렸습니다")
    snaplen, link = struct.unpack(end + "II", raw[16:24])
    if snaplen > MAX_SNAPLEN:
        raise UnsafeInput("snaplen %d 이 상한 %d 을 넘습니다" % (snaplen, MAX_SNAPLEN))
    off, n = 24, 0
    while off + 16 <= len(raw):
        sec, usec, incl, orig = struct.unpack(end + "IIII", raw[off:off + 16])
        off += 16
        # **길이 필드는 공격자가 쓴 값이다.** 자르기 전에 전부 검사한다.
        if incl > orig:
            raise UnsafeInput("패킷 %d: 저장 길이 %d > 원래 길이 %d" % (n, incl, orig))
        if incl > MAX_SNAPLEN:
            raise UnsafeInput("패킷 %d: 저장 길이 %d 이 상한을 넘습니다" % (n, incl))
        if off + incl > len(raw):
            raise UnsafeInput("패킷 %d: 길이가 파일 끝을 넘습니다" % n)
        n += 1
        if n > max_packets:
            raise UnsafeInput("패킷 수가 상한 %d 을 넘습니다" % max_packets)
        yield Packet(sec + (usec / 1e9 if nano else usec / 1e6),
                     raw[off:off + incl], link)
        off += incl


def _tsresol(opts: bytes, end: str) -> float:
    """IDB 옵션에서 타임스탬프 해상도를 읽는다. 없으면 규격 기본값(마이크로초).

    값이 1바이트다 — 최상위 비트가 0 이면 10의 거듭제곱, 1 이면 2의 거듭제곱.
    """
    off = 0
    while off + 4 <= len(opts):
        code, length = struct.unpack(end + "HH", opts[off:off + 4])
        if code == 0:                          # opt_endofopt
            break
        body = opts[off + 4:off + 4 + length]
        if code == 9 and len(body) >= 1:       # if_tsresol
            v = body[0]
            return float(2 ** (v & 0x7F)) if v & 0x80 else float(10 ** (v & 0x7F))
        off += 4 + length + ((-length) % 4)    # 옵션은 4바이트 정렬
    return 1e6


def _read_pcapng(raw: bytes, max_packets: int):
    """블록 구조. **길이 0 블록이 무한 루프를 만든다** — 그래서 12 미만을 거부한다."""
    end, off, n, link, tsdiv = "<", 0, 0, 1, 1e6
    while off + 12 <= len(raw):
        btype = raw[off:off + 4]
        if btype == PCAPNG_MAGIC:              # Section Header Block
            bom = raw[off + 8:off + 12]
            end = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
        blen = struct.unpack(end + "I", raw[off + 4:off + 8])[0]
        if blen < 12:
            raise UnsafeInput("블록 길이 %d — 12 미만은 무한 루프입니다" % blen)
        if off + blen > len(raw):
            raise UnsafeInput("블록 길이가 파일 끝을 넘습니다")
        code = struct.unpack(end + "I", btype)[0]
        if code == 0x00000001:                 # Interface Description Block
            link = struct.unpack(end + "H", raw[off + 8:off + 10])[0]
            # `if_tsresol`(옵션 9) 을 안 읽고 마이크로초로 가정하면 나노초로 기록된
            # 캡처의 시각이 1000배 어긋난다. 화면에 그대로 보이는 값이다.
            tsdiv = _tsresol(raw[off + 16:off + blen - 4], end)
        elif code == 0x00000006:               # Enhanced Packet Block
            # 최소 구성: 헤더 28 + 데이터 0 + 뒤쪽 길이 4 = 32.
            # 이걸 안 보면 blen=12 인 블록이 위 검사를 통과하고 `struct.unpack` 이
            # 0바이트를 받아 `UnsafeInput` 이 아니라 `struct.error` 로 터진다.
            if blen < 32:
                raise UnsafeInput("패킷 블록 길이 %d — 최소 32 입니다" % blen)
            hi, lo, incl, orig = struct.unpack(end + "IIII", raw[off + 12:off + 28])
            if incl > orig:
                raise UnsafeInput("패킷 %d: 저장 길이 %d > 원래 길이 %d" % (n, incl, orig))
            # 블록은 데이터 뒤에 **4바이트 정렬 패딩과 뒤쪽 길이 필드**까지 담아야
            # 한다. `28 + incl` 만 보면 자리가 없는 블록을 받아들이게 된다.
            need = 28 + incl + ((-incl) % 4) + 4
            if incl > MAX_SNAPLEN or need > blen:
                raise UnsafeInput("패킷 %d: 길이가 블록을 넘습니다 (%d > %d)"
                                  % (n, need, blen))
            n += 1
            if n > max_packets:
                raise UnsafeInput("패킷 수가 상한 %d 을 넘습니다" % max_packets)
            ts = ((hi << 32) | lo) / tsdiv
            yield Packet(ts, raw[off + 28:off + 28 + incl], link)
        off += blen


def bounded_capture(source, *, max_bytes=MAX_CAPTURE_BYTES, max_packets=MAX_PACKETS):
    """캡처 파일의 패킷을 한계 안에서 하나씩 내놓는다.

    길이 필드를 **믿지 않는다.** 남이 만든 파일이고, 이 제품이 받는 입력 중
    가장 위험하다. 검사에 걸리면 그 자리에서 `UnsafeInput` 을 던진다 — 조용히
    건너뛰면 어디까지 읽었는지 아무도 모른다.
    """
    if isinstance(source, (bytes, bytearray)):
        raw = bytes(source)
    else:
        path = Path(source)
        size = path.stat().st_size
        if size > max_bytes:
            raise UnsafeInput("캡처 크기 %d > 상한 %d" % (size, max_bytes), path.name)
        raw = path.read_bytes()
    if len(raw) > max_bytes:
        raise UnsafeInput("캡처 크기 %d > 상한 %d" % (len(raw), max_bytes))
    kind = capture_kind(raw)
    gen = _read_pcap(raw, max_packets) if kind == "pcap" else _read_pcapng(raw, max_packets)
    for pkt in gen:
        yield pkt


# --------------------------------------------------------------------------
# XML
# --------------------------------------------------------------------------
#: 프롤로그에서 DTD 를 찾는다. XML 규격상 DOCTYPE 은 루트 원소보다 **앞**에만
#: 올 수 있으므로, 루트 시작 전까지만 보면 놓치지 않는다. 뒤에 나오는 것은
#: 애초에 잘못된 XML 이라 expat 이 거부한다.
_DOCTYPE = b"<!DOCTYPE"


def reject_dtd(raw: bytes, member: Optional[str] = None) -> None:
    """DTD 가 있으면 거부한다.

    **왜 파싱 옵션이 아니라 거부인가**: `ElementTree` 는 외부 엔티티는 막지만
    내부 엔티티는 확장한다 — 실측에서 347바이트가 100만 자가 됐다. 그리고
    `xml.etree` 의 파서에는 그 확장을 끄는 공개 손잡이가 없다(3.11 에서
    `XMLParser.parser` 가 사라졌다). 문 앞에서 막는 것이 확실하다.

    설비 도구의 내보내기 형식(AutomationML·TIA·PLCopen)은 DTD 를 쓰지 않으므로
    이 거부로 잃는 입력이 없다.

    프롤로그만 훑는다 — 본문 텍스트에 `&lt;!DOCTYPE` 같은 문자열이 있다고
    멀쩡한 파일을 거부하면 안 된다. XML 규격상 DOCTYPE 은 루트 원소보다 앞에만
    올 수 있으므로 루트를 만나면 멈춘다.
    """
    i, n = 0, len(raw)
    while i < n:
        j = raw.find(b"<", i)
        if j < 0:
            return                        # 원소가 없다 — expat 이 따로 거부한다
        if raw.startswith(b"<!--", j):            # 주석
            k = raw.find(b"-->", j)
            if k < 0:
                return
            i = k + 3
        elif raw.startswith(b"<?", j):            # XML 선언·처리명령
            k = raw.find(b"?>", j)
            if k < 0:
                return
            i = k + 2
        elif raw[j:j + 9].lower() == b"<!doctype":
            raise UnsafeInput(
                "DTD 선언이 있습니다 — 외부 엔티티·엔티티 폭탄의 통로라 받지 않습니다",
                member)
        elif raw.startswith(b"<!", j):            # 프롤로그에 올 수 있는 것은 DOCTYPE 뿐
            raise UnsafeInput("프롤로그에 알 수 없는 선언이 있습니다", member)
        else:
            return                        # 루트 원소 — 여기부터는 본문이다


def bounded_xml_parse(source, *, max_bytes=MAX_XML_BYTES, max_depth=MAX_XML_DEPTH,
                      max_elements=MAX_XML_ELEMENTS, member: Optional[str] = None):
    """XML 을 한계 안에서 읽는다. `source` 는 경로 또는 bytes.

    깊이와 원소 수를 **파싱하면서** 센다. 다 읽고 재면 이미 늦다 — 메모리는
    그때 이미 먹혔다. `XMLPullParser` 로 조각을 흘려보내며 셈한다.
    """
    import xml.etree.ElementTree as ET       # 지연 임포트: 이 모듈만 XML 을 만진다

    if isinstance(source, (bytes, bytearray)):
        raw, name = bytes(source), member
    else:
        path = Path(source)
        name = member or path.name
        size = path.stat().st_size
        if size > max_bytes:
            raise UnsafeInput("XML 크기 %d > 상한 %d" % (size, max_bytes), name)
        raw = path.read_bytes()
    if len(raw) > max_bytes:
        raise UnsafeInput("XML 크기 %d > 상한 %d" % (len(raw), max_bytes), name)

    reject_dtd(raw, name)

    parser = ET.XMLPullParser(events=("start", "end"))
    depth = elements = 0
    try:
        parser.feed(raw)
        for event, _el in parser.read_events():
            if event == "start":
                depth += 1
                elements += 1
                if depth > max_depth:
                    raise UnsafeInput("XML 중첩 깊이 > 상한 %d" % max_depth, name)
                if elements > max_elements:
                    raise UnsafeInput("XML 원소 수 > 상한 %d" % max_elements, name)
            else:
                depth -= 1
        parser.close()
    except ET.ParseError as exc:
        raise UnsafeInput("XML 파싱 실패: %s" % exc, name)
    except RecursionError:
        raise UnsafeInput("XML 중첩이 파서 한계를 초과했습니다", name)

    # 여기까지 왔으면 한계 안이다. 이제 트리를 만든다.
    try:
        return ET.fromstring(raw)
    except ET.ParseError as exc:
        raise UnsafeInput("XML 파싱 실패: %s" % exc, name)


# --------------------------------------------------------------------------
# CSV
# --------------------------------------------------------------------------
def _starts_formula(s: str) -> bool:
    """스프레드시트가 수식으로 읽을 수 있는 시작인가.

    **원문의 첫 글자**로 판단한다 (OWASP). 예전에는 `lstrip()` 뒤의 첫 글자만 봤는데,
    `lstrip()` 이 탭·CR 을 공백으로 지워 버려서 `_FORMULA_PREFIXES` 의 그 두 항목에
    닿을 길이 없었다 (탭으로 시작하는 값이 그대로 나갔다). 앞 공백 뒤에 오는 수식 문자
    (`"  =1+1"`)는 예전처럼 계속 막는다 — 공백을 다듬는 도구를 거치면 수식이 된다.
    """
    return bool(s) and (s[0] in _FORMULA_PREFIXES or s.lstrip()[:1] in _FORMULA_PREFIXES)


def sanitize_csv_cell(value) -> str:
    """수식 인젝션 무해화 (OWASP). **들여올 때도, 내보낼 때도** 이 함수를 거친다.

    값을 **버리지 않는다** — 작은따옴표를 앞에 붙여 텍스트로 고정한다.
    원문 보존은 이 제품의 불변 규칙이므로 잘라내지 않는다.
    """
    if value is None:
        return ""
    s = str(value)
    if _starts_formula(s):
        return "'" + s
    return s


def sanitize_csv_row(values) -> List[str]:
    """내보내는 CSV 한 줄. `csv.writer.writerow` 에 넘기기 전에 칸마다 무해화한다."""
    return [sanitize_csv_cell(v) for v in values]


def is_formula(value) -> bool:
    s = "" if value is None else str(value)
    return _starts_formula(s)
