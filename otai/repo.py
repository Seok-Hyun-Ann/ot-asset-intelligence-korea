# -*- coding: utf-8 -*-
"""자산 저장소 — 여러 자산을 등록하고 목록으로 관리한다.

기획서 5장의 입력 단위는 장치 한 줄이 아니라
**Factory → Site/Area → Zone/Cell → Asset → Component** 계층이다.
지금까지는 자산이 픽스처 파일로만 존재했다. 웹앱에는 저장소가 필요하다.

관측은 여전히 **append-only** 다 (불변 규칙 3). 자산의 '현재 값' 은 저장된 것이
아니라 관측들에서 계산한 뷰이고, 자산 행은 그 뷰의 캐시일 뿐이다.

저장소는 `otai/db.py` 의 `Conn` 을 통해 SQLite 와 PostgreSQL 을 모두 쓴다 (ADR-027).
웹앱은 PostgreSQL 이 기본이고 CLI 는 SQLite 다. PostgreSQL 쪽은 `tests/test_postgres.py` 가
append-only 와 `/api/actions` 의 건수까지 확인한다. 두 엔진의 목록·패싯·완성도를 맞대어
보는 테스트는 2026-12 테스트 개편 뒤 아직 다시 만들지 않았다.
"""
from __future__ import annotations

import fnmatch
import json
import os
from datetime import date
from pathlib import Path
from typing import Dict, List, Optional

from .safeio import InputError, bounded_json_load
from .db import Conn, StoreReadError, translate_ddl
from .model import Asset, asset_from_dict

SCHEMA = """
CREATE TABLE IF NOT EXISTS zone (
    zone_id     TEXT PRIMARY KEY,
    factory     TEXT NOT NULL,
    name        TEXT NOT NULL,
    purdue_level REAL,
    criticality TEXT
);

CREATE TABLE IF NOT EXISTS asset_row (
    asset_id      TEXT PRIMARY KEY,
    asset_type    TEXT NOT NULL,
    factory       TEXT,
    zone_id       TEXT,
    body_json     TEXT NOT NULL,      -- 부록 C 형식 원문
    created_as_of TEXT NOT NULL,
    updated_as_of TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_asset_zone ON asset_row (factory, zone_id);
CREATE INDEX IF NOT EXISTS ix_asset_type ON asset_row (asset_type);

CREATE TABLE IF NOT EXISTS repo_change (
    name TEXT PRIMARY KEY,            -- 'asset_row' 한 행뿐이다
    n    BIGINT NOT NULL              -- 자산을 넣거나 지운 횟수 (ADR-052 F15b)
);

"""

# 변경 횟수는 **DB 의 한 행**이다 (ADR-052 F15b). 자산을 넣거나 지우는 쓰기가 같은 트랜잭션에서 올린다.
# 메모리 안의 수였을 때는 다른 프로세스 · 다른 연결의 쓰기(띄워 둔 채 `web --seed` 를 한 번 더 · 같은
# PostgreSQL 에 서버 둘)를 웹이 몰랐다. 두 엔진에 같은 SQL 이다.
CHANGE_SEED = "INSERT INTO repo_change (name, n) VALUES ('asset_row', 0) ON CONFLICT (name) DO NOTHING"
CHANGE_BUMP = "UPDATE repo_change SET n = n + 1 WHERE name = 'asset_row'"
# 그 행이 없을 때(다른 도구가 지웠다) 쓰기가 되살린다 (ADR-052 F44). 같은 때 다른 연결이 먼저 되살렸으면 그 수에 더한다.
CHANGE_RESTORE = ("INSERT INTO repo_change (name, n) VALUES ('asset_row', 1)"
                  " ON CONFLICT (name) DO UPDATE SET n = repo_change.n + 1")
CHANGE_READ = "SELECT n FROM repo_change WHERE name = 'asset_row'"

# 식별 완성도 L0~L5 (표 8) — 자산 목록의 핵심 열이다
LEVELS = [
    ("L5", lambda b: bool((b.get("operations") or {}).get("next_maintenance_window")
                          or (b.get("operations") or {}).get("safety_criticality"))
                     and bool(b.get("network"))),
    ("L4", lambda b: bool(b.get("network"))),
    ("L3", lambda b: any((c.get("version") or {}).get("raw")
                         for c in b.get("components") or [])),
    ("L2", lambda b: bool((b.get("identity") or {}).get("model_raw")
                          or (b.get("identity") or {}).get("order_number"))),
    ("L1", lambda b: bool((b.get("identity") or {}).get("vendor_raw"))),
    ("L0", lambda b: bool(b.get("asset_type"))),
]


class SeedError(InputError):
    """자산 폴더(`web --seed`)를 넣을 수 없다 — **입력 탓이다**: 없는 폴더 · 목록을 읽을 수 없는 폴더 · 읽지 못하는 파일 ·
    겹치는 `asset_id` (ADR-052 F17 · F17b · F46). 입력 오류(`InputError` ⊂ `ValueError`)라 명령줄이 한 줄로 말한다."""


class SeedStoreError(RuntimeError):
    """자산 폴더를 저장소에 넣다가 **입력 탓이 아닌** 까닭으로 실패했다 — 디스크 · 잠금 · 프로그램의 버그 (ADR-052 F46).

    입력 오류가 아니다. 명령줄은 이것을 한 줄로 줄이지 않고(추적 출력은 이런 실패에 쓴다 — O9), 원래 예외가 `__cause__` 로
    남는다. 그전에는 저장 단계의 어떤 예외든 `SeedError` 로 싸여 심은 버그도 '입력 오류 한 줄' 이 됐다.
    """


def _why(exc: Exception) -> str:
    """예외를 한 줄 이유로. 우리 검사가 낸 문장은 그대로, 그 밖의 것은 종류를 붙인다."""
    text = " ".join(str(exc).split())
    return text if isinstance(exc, ValueError) else "%s: %s" % (type(exc).__name__, text)


class BadAssetBody(InputError):
    """자산 본문을 저장소에 들일 수 없다 — 엔진이나 목록이 읽지 못한다 (ADR-052 F23). `ValueError` 다."""


def _shown(value) -> str:
    return json.dumps(value, ensure_ascii=False)[:40]


def _check_leaves(body: dict, aid: str) -> None:
    """읽는 코드가 **글자 · 객체 · 목록으로 읽는 잎 값**의 모양을 본다 (ADR-052 F45). `asset_from_dict` 가 읽은 뒤에 부른다.

    그릇의 모양만 보던 때는 `remediation_evidence: [1]` · 숫자 `lifecycle_status` · 숫자 주문번호 같은 본문이 문을 지났고,
    그 뒤 그 자산의 발견 · 마인드맵 화면이 500, 전수 계산이 503 이 됐다. 여기 적은 칸은 **틀린 모양의 값을 하나씩 넣어 보고
    읽는 곳이 실제로 죽은 칸**이다 — 하나만 예외다: 목록 화면의 한 칸이 되는 넷 가운데 죽은 것은 제조사뿐이고
    (`scripts/inventory.py`), 제품군 · 모델 · 버전은 같은 줄의 칸이라 함께 막는다(`tests/test_defect_regressions.py` 의 F45 표 — 읽는 코드가 바뀌어 다른 칸이 죽으면 그
    테스트가 알린다). 빈칸(null · 없는 키)은 전처럼 미확인이다 — 오타는 오류, 빈칸은 미확인.
    """
    def refuse(path: str, want: str, value) -> None:
        raise BadAssetBody("자산 %s 의 %s 은(는) %s (받은 것: %s)" % (aid, path, want, _shown(value)))

    def text(path: str, value) -> None:
        if value is not None and not isinstance(value, str):
            refuse(path, "글자여야 합니다 — 모르면 비워 두세요(null)", value)

    def scalar(path: str, value) -> None:
        if isinstance(value, (list, dict)):
            refuse(path, "목록이나 객체일 수 없습니다", value)

    ident = body.get("identity") or {}
    text("lifecycle_status", body.get("lifecycle_status"))
    text("identity.order_number", ident.get("order_number"))
    for key in ("vendor_raw", "family_raw", "model_raw"):      # 목록 화면의 한 칸이 된다 — 세는 쪽이 그 값으로 묶는다(제조사)
        scalar("identity.%s" % key, ident.get(key))
    for i, c in enumerate(body.get("components") or ()):
        text("components[%d].evidence_id" % i, c.get("evidence_id"))
        scalar("components[%d].version.raw" % i, (c.get("version") or {}).get("raw"))
    net = body.get("network") or {}
    for i, s in enumerate(net.get("services") or net.get("protocols") or ()):
        text("network.services[%d].protocol" % i, s.get("protocol"))
    remote = net.get("remote_access")
    if remote is not None and not isinstance(remote, dict):
        refuse("network.remote_access", "객체여야 합니다 — 원격접속이 없으면 비워 두세요(null)", remote)
    scalar("operations.safety_criticality", (body.get("operations") or {}).get("safety_criticality"))
    remediation = body.get("remediation_evidence")
    if remediation is not None and not isinstance(remediation, list):
        refuse("remediation_evidence", "목록이어야 합니다", remediation)
    for i, r in enumerate(remediation or ()):
        if not isinstance(r, dict):
            refuse("remediation_evidence[%d]" % i, "객체여야 합니다", r)


def check_body(body) -> None:
    """자산 본문을 **엔진과 목록이 읽는 코드로 읽어 본다.** 읽지 못하면 이유를 말하는 입력 오류(`InputError`).

    저장소로 들어오는 문(`Repo.put`)과 `--seed` 폴더(`Repo.import_dirs`)가 이 함수 하나를 쓴다 — 규칙을 따로
    적지 않고 실제로 읽는 코드(`asset_from_dict` · `Repo._row`)를 불러 본다 (ADR-052 F17 · F23). 그전에는
    웹의 `POST /api/assets` 가 `{"asset_id": "x1", "components": "oops"}` 같은 본문을 200 으로 받았고, 그 한 행
    때문에 자산 목록과 첫 화면이 500, 행동 큐가 503 이 됐다. `asset_id` 는 비어 있지 않은 글자여야 하고, 표의 열에
    그대로 들어가는 `asset_type` · `location.factory` · `location.zone` 은 목록이나 객체가 아니어야 한다 — 그러면
    저장하다가 500 이었다(숫자는 전처럼 받는다). 모르는 `method` 는 `UnknownMethod` 그대로 나간다 (F12).

    **어디까지 보나 (ADR-052 F45).** ① 그릇의 모양 — `asset_from_dict` · `Repo._row` 로 읽어 본다(F23). ② **기준 시점으로
    투영해 본다** — 엔진은 판정할 때마다 `Asset.as_of` 로 그 시점에 알던 자산을 만든다. 가장 이른 날과 가장 늦은 날 둘 다
    (투영은 관측 날짜마다 다른 갈래를 탄다). ③ 읽는 코드가 글자 · 객체로 읽는 잎 값 — `_check_leaves`. 권고문 · 토폴로지 ·
    정책이 있어야 도는 판정 자체는 여기서 돌리지 않는다(문에는 그것들이 없다) — 그 대신 테스트가 칸마다 틀린 값을 넣고
    읽는 곳 전부를 돌려 본다.
    """
    if not isinstance(body, dict):
        raise BadAssetBody("JSON 객체가 아닙니다 (%s)" % type(body).__name__)
    aid = body.get("asset_id")
    if not isinstance(aid, str) or not aid:
        raise BadAssetBody("asset_id 는 비어 있지 않은 글자여야 합니다 (받은 것: %s)"
                           % ("없음" if aid is None else json.dumps(aid, ensure_ascii=False)[:40]))
    loc = body.get("location") or {}
    if not isinstance(loc, dict):
        raise BadAssetBody("자산 %s 의 location 이 객체가 아닙니다" % aid)
    for name, value in (("asset_type", body.get("asset_type")), ("location.factory", loc.get("factory")),
                        ("location.zone", loc.get("zone"))):
        if isinstance(value, (list, dict)):    # 표의 열에 그대로 들어가는 값 — 목록 · 객체는 저장하다가 500 이었다
            raise BadAssetBody("자산 %s 의 %s 에 목록이나 객체를 넣을 수 없습니다 (받은 것: %s)"
                               % (aid, name, _shown(value)))
    try:
        asset = asset_from_dict(body)         # 엔진이 읽는 모양 — 모르는 method(F12) 도 여기서 걸린다
        Repo._row(body, aid, "", "")          # 목록 화면이 읽는 모양
        _check_leaves(body, aid)              # 읽는 코드가 글자 · 객체로 읽는 잎 값 (F45)
        asset.as_of(date.min)                 # 판정할 때마다 거치는 투영 — 모든 관측이 '그 뒤' 인 갈래
        asset.as_of(date.max)                 # … 모든 관측이 '그 전' 인 갈래
    except InputError:
        raise
    except Exception as exc:                  # 저장은 되지만 읽을 때마다 목록이 죽거나 전수 계산이 서는 본문
        raise BadAssetBody("자산 %s 의 본문을 읽지 못합니다 (%s)" % (aid, _why(exc))) from exc


def completeness(body: dict) -> str:
    """이 자산이 어느 단계까지 채워졌는가 (표 8)."""
    for name, test in LEVELS:
        try:
            if test(body):
                return name
        except Exception:
            continue
    return "L0"


class Repo:
    def __init__(self, dsn):
        self.dsn = str(dsn)
        self.conn = Conn(self.dsn)
        self.conn.script(translate_ddl(self.conn, SCHEMA))
        with self.conn.atomic():
            self.conn.execute(CHANGE_SEED)
        #: 닫기 직전에 부를 것들. 이 연결을 쓰는 배경 스레드(웹앱의 전수 계산)가 여기에 '멈추고
        #: 끝나기를 기다린다' 를 건다 — 쓰는 중인 SQLite 연결을 닫으면 프로세스가 죽는다 (실측).
        self.before_close = []

    @property
    def backend(self) -> str:
        return "postgresql" if self.conn.pg else "sqlite"

    @property
    def changes(self) -> int:
        """이 **DB** 에 자산을 넣거나 지운 횟수 — 어느 프로세스 · 어느 연결이 썼든 센다.

        웹앱이 '전수 계산이 본 저장소가 지금 저장소인가' 를 이 수로 가린다 (ADR-052 F15 · F15b).
        쓰는 문이 put · delete 둘뿐이고 둘 다 자산 행과 **같은 트랜잭션**에서 이 수를 올린다 — 행만
        들어가고 수는 그대로인 쓰기는 없다. 부를 때마다 DB 에서 읽는다(작은 SELECT 하나).
        이 문을 거치지 않고 표를 직접 고친 것(다른 도구의 SQL)은 잡히지 않는다.

        **그 행이 없으면 0 이 아니라 '읽지 못했다'(`StoreReadError`)다** (ADR-052 F44) — 0 으로 읽으면 몇 번을 써도 0 이다.
        이 객체를 열 때 행을 만들므로(`CHANGE_SEED`) 없다면 그 뒤에 누가 지운 것이다. 다음 쓰기(`_bump`)가 되살린다.
        """
        row = self.conn.one(CHANGE_READ)
        if row is None:
            raise StoreReadError("변경 횟수 행(repo_change 의 'asset_row')이 없습니다 — 다음 쓰기나 다시 시작이 되살립니다")
        return int(row["n"])

    def _bump(self) -> None:
        """변경 횟수를 하나 올린다 — 자산 행을 쓰는 묶음 안에서 부른다(여기서 연 묶음은 그 묶음에 합쳐진다).
        행이 없으면 **말없이 지나가지 않고 되살린다** — `UPDATE` 가 0행을 고치면 그 쓰기를 웹이 끝내 모른다 (ADR-052 F44)."""
        with self.conn.atomic():
            cur = self.conn.execute(CHANGE_BUMP)
            if not cur.rowcount:
                self.conn.execute(CHANGE_RESTORE)

    # ---- 쓰기 -------------------------------------------------------------
    def put(self, body: dict, as_of: str) -> str:
        # 저장소로 들어오는 문은 여기 하나다 (웹 POST · --seed · 프로젝트 파일 · 자산대장).
        # 엔진이나 목록이 읽지 못하는 본문 · 모르는 method 는 들이지 않는다 — 들어온 뒤에는 읽을 때마다
        # 목록이 죽거나 전수 계산이 멈춘다 (ADR-052 F12 · F23).
        check_body(body)
        aid = body["asset_id"]
        loc = body.get("location") or {}
        # 자산 행 · 구역 행 · 변경 횟수는 한 묶음이다 — 다른 연결은 셋을 함께 보거나 하나도 보지 못한다.
        with self.conn.atomic():
            row = self.conn.one("SELECT created_as_of FROM asset_row WHERE asset_id=?", (aid,))
            created = row["created_as_of"] if row else as_of
            self.conn.execute(
                "INSERT INTO asset_row (asset_id, asset_type, factory, zone_id, body_json,"
                " created_as_of, updated_as_of) VALUES (?,?,?,?,?,?,?)"
                " ON CONFLICT(asset_id) DO UPDATE SET asset_type=excluded.asset_type,"
                " factory=excluded.factory, zone_id=excluded.zone_id,"
                " body_json=excluded.body_json, updated_as_of=excluded.updated_as_of",
                (aid, body.get("asset_type") or "unknown", loc.get("factory"), loc.get("zone"),
                 json.dumps(body, ensure_ascii=False, sort_keys=True), created, as_of))
            if loc.get("zone"):
                self.conn.execute(
                    "INSERT INTO zone (zone_id, factory, name) VALUES (?,?,?)"
                    " ON CONFLICT (zone_id) DO NOTHING",
                    (loc["zone"], loc.get("factory") or "", loc["zone"]))
            self._bump()
        return aid

    def delete(self, asset_id: str) -> bool:
        with self.conn.atomic():
            cur = self.conn.execute("DELETE FROM asset_row WHERE asset_id=?", (asset_id,))
            self._bump()
        return (cur.rowcount or 0) > 0

    def put_many(self, bodies, as_of: str, *, record=None) -> int:
        """자산 여럿을 **한 묶음으로** 넣는다 — 전부 들어가거나 하나도 들어가지 않는다 (ADR-052 F46).

        `record(넣은 수)` 는 묶음을 올리기(commit) **직전에** 부른다 — 감사 기록을 여기서 쓴다. 기록이 실패하면 자산도
        들어가지 않는다: 기록 없는 쓰기가 남지 않는다. 그전의 웹(자산대장 · 프로젝트 파일 적용)은 한 행씩 넣다가 실패하면
        앞의 행이 기록 없이 남았다. 기록까지 쓴 뒤 올리기가 실패하면 기록만 남는다 — 두 저장소는 연결이 다르다(한계).
        """
        bodies = list(bodies)
        with self.conn.atomic():
            for body in bodies:
                self.put(body, as_of)
            if record is not None:
                record(len(bodies))
        return len(bodies)

    def import_dir(self, directory, as_of: str) -> int:
        """폴더 하나의 `*.json` 을 전부 자산으로 넣는다 — `import_dirs([directory], as_of)` 와 같다."""
        return self.import_dirs([directory], as_of)

    def import_dirs(self, directories, as_of: str) -> int:
        """폴더들의 `*.json` 을 전부 자산으로 넣는다 (`web --seed 폴더…`). **문제가 하나라도 있으면 아무것도 넣지 않고 멈춘다.**

        그전에는 깨진 파일 · 객체가 아닌 JSON · 넣지 못한 자산을 말없이 건너뛰었고 건너뛴 수도
        남기지 않았다 — 그 장비는 행동 큐에서 조용히 사라진다 (ADR-052 F17). 자산 폴더에 자산이
        아닌 `*.json` 이 놓일 까닭은 없다(이 도구가 쓰는 폴더는 전부 자산 파일뿐이다 — 실측).

        먼저 **준 폴더 전부를** 읽어 보고(파싱 · 자산 본문인가 · method · 엔진이 읽는가) 문제를 **전부**
        한 줄로 말한다. 그 뒤에 넣는다. 멈추는 문제 (`SeedError` — 입력 오류):

        - 읽지 못하는 파일 (F17)
        - **없는 폴더 · 폴더가 아닌 경로** (F17b) — 그전에는 '자산 0건' 으로 지나가 빈 저장소로 서버가 떴다. 빈 행동 큐는
          '할 일 없음' 으로 읽힌다
        - **목록을 읽을 수 없는 폴더** (권한 등 — F46) — 파일 찾기가 그 오류를 삼켜 같은 '자산 0건' 이었다
        - **같은 `asset_id` 를 가진 파일이 둘 이상** (한 폴더 안이든 폴더 사이든 — F17b) — 그전에는 뒤 파일이 앞 파일을
          말없이 덮었다. 어느 쪽이 맞는지 도구는 모른다. 겹침은 **id 가 읽힌 파일 전부**로 본다 — 다른 문제로 걸린
          파일도 센다 (F46)

        같은 폴더를 두 번 주면 한 번만 읽는다(같은 파일이다 — 겹침이 아니다). 이미 저장소에 있는 id 를 다시
        넣는 것도 겹침이 아니다 — 고쳐 넣기다. 넣는 일 전체가 한 묶음이라 저장 단계에서 실패해도 반만 든
        저장소가 남지 않는다. 저장 단계의 실패는 까닭이 입력 오류일 때만 `SeedError` 이고, 그 밖의 것은
        `SeedStoreError` 다 — 입력 오류가 아니고 원래 예외가 사슬로 남는다 (F46).
        """
        folders, seen = [], set()
        for d in directories:
            d = Path(d)
            key = str(d.resolve())
            if key not in seen:
                seen.add(key)
                folders.append(d)
        bodies, sentences = [], []
        by_id: Dict[str, List[Path]] = {}
        for directory in folders:
            if not directory.exists():
                sentences.append("자산 폴더 %s 이(가) 없습니다 — 경로를 확인해 주세요" % directory)
                continue
            if not directory.is_dir():
                sentences.append("자산 폴더 %s 은(는) 폴더가 아닙니다 — 자산 JSON 이 든 폴더를 주세요" % directory)
                continue
            # 목록을 읽지 못하면 그렇게 말한다 — `Path.glob` 은 그 오류를 삼키고 빈 목록을 준다 (ADR-052 F46)
            try:
                with os.scandir(directory) as entries:
                    found = sorted(directory / e.name for e in entries if fnmatch.fnmatch(e.name, "*.json"))
            except OSError as exc:
                sentences.append("자산 폴더 %s 의 목록을 읽지 못합니다 (%s) — 권한을 확인해 주세요" % (directory, _why(exc)))
                continue
            problems = []
            for p in found:
                try:
                    body = bounded_json_load(p)
                except Exception as exc:
                    problems.append("%s: %s" % (p.name, _why(exc)))
                    continue
                aid = body.get("asset_id") if isinstance(body, dict) else None
                if isinstance(aid, str) and aid:      # 겹침은 id 가 읽힌 파일 전부로 본다 — 아래 검사에 걸린 파일도
                    by_id.setdefault(aid, []).append(directory / p.name)
                try:
                    check_body(body)                  # 저장소의 문(put)과 같은 검사다 (ADR-052 F23)
                except Exception as exc:
                    problems.append("%s: %s" % (p.name, _why(exc)))
                    continue
                bodies.append((directory, p, body))
            if problems:
                shown = problems[:10]
                more = " · 외 %d개" % (len(problems) - len(shown)) if len(problems) > len(shown) else ""
                sentences.append("자산 폴더 %s 에 읽지 못하는 파일이 %d개 있습니다 — %s%s"
                                 % (directory, len(problems), " · ".join(shown), more))
        dups = ["%s: %s" % (aid, " · ".join(str(f) for f in files))
                for aid, files in sorted(by_id.items()) if len(files) > 1]
        if dups:
            shown = dups[:10]
            more = " / 외 %d개" % (len(dups) - len(shown)) if len(dups) > len(shown) else ""
            sentences.append("같은 asset_id 를 가진 파일이 둘 이상입니다(어느 것이 맞는지 알 수 없습니다) — %s%s"
                             % (" / ".join(shown), more))
        if sentences:
            raise SeedError("%s — 아무것도 넣지 않았습니다" % " // ".join(sentences))
        at = None                                     # 지금 넣고 있는 파일 — 묶음을 열거나 올리는 동안에는 없다
        try:
            with self.conn.atomic():                  # 전부 들어가거나 하나도 들어가지 않는다
                for directory, p, body in bodies:
                    at = directory / p.name
                    self.put(body, as_of)
                at = None
        except Exception as exc:
            where = ("%s 을(를) 저장소에 넣지 못했습니다" % at if at is not None
                     else "자산 %d건을 넣는 묶음을 열거나 올리지 못했습니다" % len(bodies))
            sentence = "%s (%s) — 아무것도 넣지 않았습니다" % (where, _why(exc))
            if isinstance(exc, InputError):           # 저장소의 문이 그 본문을 거절했다 — 입력 탓이다
                raise SeedError(sentence) from exc
            raise SeedStoreError(sentence) from exc   # 디스크 · 잠금 · 버그 — 입력 오류가 아니다. 사슬을 남긴다 (ADR-052 F46)
        return len(bodies)

    # ---- 읽기 -------------------------------------------------------------
    def body(self, asset_id: str) -> Optional[dict]:
        r = self.conn.one("SELECT body_json FROM asset_row WHERE asset_id=?", (asset_id,))
        # 우리 DB 안의 값이다. 들어올 때 이미 `bounded_json_load` 를 거쳤고,
        # 목록 화면은 모든 행을 파싱하는 핫 경로라 여기서 다시 묶지 않는다.
        # 외부 바이트가 이 경로로 들어오게 만들지 말 것 (ADR-041).
        return json.loads(r["body_json"]) if r else None

    def asset(self, asset_id: str) -> Optional[Asset]:
        b = self.body(asset_id)
        return None if b is None else asset_from_dict(b)

    def list(self, factory=None, zone=None, asset_type=None,
             level=None, q=None) -> List[dict]:
        sql = "SELECT * FROM asset_row WHERE 1=1"
        args: List = []
        if factory:
            sql += " AND factory = ?"; args.append(factory)
        if zone:
            sql += " AND zone_id = ?"; args.append(zone)
        if asset_type:
            sql += " AND asset_type = ?"; args.append(asset_type)
        if q:
            sql += " AND (asset_id LIKE ? OR body_json LIKE ?)"
            args += ["%" + q + "%", "%" + q + "%"]
        out = []
        for r in self.conn.query(sql + " ORDER BY asset_id", args):
            try:
                b = json.loads(r["body_json"])
                row = self._row(b, r["asset_id"], r["asset_type"], r["updated_as_of"],
                                factory=r["factory"], zone=r["zone_id"])
            except Exception as exc:
                # 검사(ADR-052 F23)가 생기기 전에 들어온, 목록이 읽지 못하는 행. 이 한 행 때문에 목록 전체가
                # 죽지도, 그 행이 목록에서 사라지지도 않는다 — 표의 열만으로 한 줄을 만들고 `error` 에 이유를
                # 단다. **읽을 수 있는 행에는 `error` 키가 없다.** 전수 계산 · 시점 비교는 이 키를 보고 멈춘다.
                row = self._unread_row(r, _why(exc))
            if level and row["level"] != level:
                continue
            out.append(row)
        return out

    @staticmethod
    def _unread_row(r, why: str) -> dict:
        """목록이 읽지 못한 행의 한 줄 — 표의 열(id · 종류 · 공장 · 구역 · 갱신 시점)과 이유만 있다 (ADR-052 F23)."""
        return {
            "asset_id": r["asset_id"], "asset_type": r["asset_type"],
            "factory": r["factory"], "zone": r["zone_id"],
            "level": "L0",                    # 읽지 못했으므로 채워진 것을 말할 수 없다
            "vendor": None, "model": None, "firmware": None, "lifecycle": None, "safety": None,
            "updated_as_of": r["updated_as_of"],
            "synthetic": False,               # 예시인지 모른다 — '예시 지우기' 가 지우지 않는다(지울지는 사람이 본다)
            "error": "저장된 본문을 읽지 못합니다 (%s) — 고쳐 넣거나 지워 주세요" % why,
        }

    @staticmethod
    def _row(b: dict, asset_id, asset_type, updated_as_of, *, factory=None, zone=None) -> dict:
        """자산 본문 → 목록 한 줄. `check_body` 가 넣기 전에 같은 코드로 읽어 본다 (ADR-052 F17 · F23)."""
        ident = b.get("identity") or {}
        return {
            "asset_id": asset_id,
            "asset_type": asset_type,
            "factory": factory, "zone": zone,
            "level": completeness(b),
            "vendor": ident.get("vendor_raw"),
            "model": ident.get("model_raw") or ident.get("family_raw"),
            "firmware": next((c.get("version", {}).get("raw")
                              for c in b.get("components") or []
                              if (c.get("version") or {}).get("raw")), None),
            "lifecycle": b.get("lifecycle_status"),
            "safety": (b.get("operations") or {}).get("safety_criticality"),
            "updated_as_of": updated_as_of,
            # 합성 자산은 스스로 그렇다고 선언한다 (ADR-013 과 같은 규칙)
            "synthetic": bool(b.get("synthetic")),
        }

    def facets(self) -> Dict[str, List[str]]:
        def col(name):
            return sorted({r[name] for r in self.conn.query(
                "SELECT DISTINCT %s FROM asset_row WHERE %s IS NOT NULL" % (name, name))
                if r[name]})
        levels = sorted({completeness(json.loads(r["body_json"]))
                         for r in self.conn.query("SELECT body_json FROM asset_row")})
        return {"factory": col("factory"), "zone": col("zone_id"),
                "asset_type": col("asset_type"), "level": levels}

    def count(self) -> int:
        r = self.conn.one("SELECT COUNT(*) AS c FROM asset_row")
        return int(r["c"]) if r else 0

    def close(self):
        for hook in self.before_close:
            hook()
        self.conn.close()
