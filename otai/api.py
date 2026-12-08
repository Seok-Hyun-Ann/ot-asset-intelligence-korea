# -*- coding: utf-8 -*-
"""REST API — 표 29 의 초기 인터페이스.

기획서 표 27 의 Application API 자리다. 판정·우선순위·경로 계산은 전부 기존
엔진(`otai/*`)을 그대로 부른다 — API 는 얇은 껍데기이고 규칙을 다시 쓰지 않는다.

인증이 없다 (슬라이스 5 보류). 그래서 **127.0.0.1 에만 바인딩한다.**
감사 로그의 actor 는 여전히 인증되지 않은 주장이다 (ADR-019).
"""
from __future__ import annotations

import functools
import hashlib
import json
import threading
from dataclasses import replace
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from fastapi import Body, Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import (FileResponse, JSONResponse, RedirectResponse,
                               Response)
from fastapi.staticfiles import StaticFiles

from .applicability import PHRASES, decide_applicability
from .ask import apply_answer, next_question
from .attack import EDGE_TYPE_TECHNIQUES, find_bundle, load_attack
from .csaf import load_advisory
from .csvimport import apply_report, build_report
from .db import StoreReadError, is_postgres
from .exposure import find as find_exposure
from .identity import could_match, index_advisory
from .kev import find_snapshot, load_kev
from .lifecycle import from_advisory as lifecycle_from_advisory
from .lifecycle import from_asset as lifecycle_from_asset
from .lifecycle import resolve as lifecycle_resolve
from .logic import Tri
from .paths import blocking_candidates, evaluate_reachability, find_paths, search_note
from .policy import DEFAULT_POLICY, active_policy, preview as policy_preview
from .model import UnknownMethod
from .priority import BUCKET_ORDER, BUCKET_PHRASES, LENS_PRESETS, evaluate_priority, sort_queue
from .priority import PRIORITY_ENGINE_VERSION
from .repo import Repo, check_body, completeness
from .safeio import (MAX_CAPTURE_BYTES, MAX_CSV_BYTES, MAX_JSON_BYTES,
                     MAX_XML_BYTES, UnsafeInput, check_json_bounds)
from .capture import scan_capture, to_topology as capture_topology
from .projectfile import (build_vocabulary, devices as project_devices,
                          scan_file, to_asset as project_asset)
from .timeline import (ORDER as CHANGE_ORDER, check_as_of, diff as timeline_diff, known_at,
                       kev_at, summarize as change_counts, visible_at)
from .sources import (UNVERIFIED, compare_cvss, compare_products, link_advisories,
                      provenance_table, publisher_role)
from .store import Store
from .topology import load_topology

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "web"
DIST = WEB / "dist"          # Vite 빌드 결과 (frontend/ → npm run build)


def ui_built() -> bool:
    """화면 빌드가 있는가 — 폴더가 아니라 `dist/index.html` 파일을 본다.

    라우팅(`/` · `/ui`)과 서버 시작 안내(`cli._cmd_web`)가 이 함수 하나만 묻는다.
    부를 때마다 `DIST` 를 다시 읽는다 — 서버를 켠 채 빌드해도 맞아야 한다.
    """
    return (DIST / "index.html").is_file()

CTX: Dict[str, Any] = {}

#: 행동 큐 · 노출 목록 · 렌즈 비교가 **지금 저장소와 정책에 맞는** 전수 계산을 기다리는 최대 시간(초).
#: 그 안에 끝나지 않으면 빈 목록(200)이 아니라 상태를 말하는 503 으로 답한다 (ADR-052 F15).
SWEEP_WAIT_SECONDS = 600.0


def audit_dsn(db: str) -> str:
    """감사 저장소의 DSN.

    PostgreSQL 이면 **같은 데이터베이스**를 쓴다 — 테이블 이름이 겹치지 않고
    (`asset_row/zone` vs `assertion/decision/event/exception/identity_link`),
    무엇보다 감사 로그가 자산과 다른 곳에 흩어지면 계보가 끊긴다 (불변 규칙 5).
    SQLite 일 때만 파일을 나눈다 — 한 파일에 두 스키마를 넣던 기존 동작 유지.
    """
    return db if is_postgres(db) else str(db).replace(".db", "-audit.db")


class BoundedBody:
    """요청 본문을 `safeio` 한계 안에서만 들여보낸다 (ADR-041 · ADR-045).

    `body: dict = Body(...)` 는 **FastAPI 가 먼저 파싱한다** — 우리 코드가 돌기
    전이라 `MAX_JSON_BYTES` · `MAX_JSON_DEPTH` 가 전부 건너뛰어졌다. 그런데
    `POST /api/assets` 는 append-only 저장소에 바로 쓰고, 이 서버에는 인증도
    CSRF 토큰도 없다(127.0.0.1 전용이라는 고지뿐이다).

    `otai/server.py` 의 단순한 입력 서버는 이미 본문을 묶고 있었다 — FastAPI
    계층만 물려받지 못했다.

    **핸들러를 async 로 바꾸지 않는다.** 바꾸면 동기 DB 쓰기가 스레드풀이 아니라
    이벤트 루프에서 돌아 스윕 스레드와 함께 서버를 멈춘다. 그래서 ASGI 층에서
    본문을 모아 검사하고 **그대로 다시 흘려보낸다** — 지금 라우트와 앞으로
    추가될 라우트가 모두 덮인다.
    """

    #: 본문을 볼 메서드. GET·HEAD 는 본문이 없다.
    METHODS = ("POST", "PUT", "PATCH")

    #: **파일을 base64 로 실어 보내는 라우트는 상한이 다르다.** 프런트엔드가
    #: `FileReader.readAsDataURL` 로 인코딩해 JSON 안에 넣으므로(`content_base64`),
    #: 본문은 원본의 약 4/3 배다. 여기에 `MAX_JSON_BYTES` 를 걸면 캡처 엔진이
    #: 512MB 까지 받는데 웹에서는 48MB 쯤에서 413 이 나고 **CLI 와 웹이 갈린다.**
    #: 그래서 각 경로가 기대는 `safeio` 상한에서 역산한다.
    LIMITS = {
        "/api/topology/capture": MAX_CAPTURE_BYTES * 4 // 3 + 8192,
        "/api/assets/project-file": MAX_XML_BYTES * 4 // 3 + 8192,
        "/api/assets/import": MAX_CSV_BYTES * 4 // 3 + 8192,
    }

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http" or scope.get("method") not in self.METHODS:
            return await self.app(scope, receive, send)

        limit = self.LIMITS.get(scope.get("path", ""), MAX_JSON_BYTES)
        chunks, total = [], 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            total += len(chunk)
            if total > limit:
                # 더 읽지 않는다. 읽어들이는 것 자체가 비용이다.
                return await self._reject(
                    send, 413, "본문 크기 %d바이트 초과 (상한 %d)" % (total, limit))
            chunks.append(chunk)
            if not message.get("more_body", False):
                break
        raw = b"".join(chunks)

        # 깊이·인코딩 검사는 **본문이 텍스트일 때만** 한다. 지금 라우트는 전부
        # JSON 이지만, 앞으로 multipart 업로드 라우트가 생기면 바이너리 본문이
        # UTF-8 디코딩에서 걸려 **없는 문제로 거절**하게 된다. 그래서 '폼·바이너리
        # 라고 스스로 밝힌 것' 만 건너뛴다 — content-type 이 없거나 모르는 값이면
        # 검사한다(우리 라우트는 JSON 이므로 그쪽이 안전한 기본값이다).
        if raw and not self._declares_binary(scope):
            try:
                check_json_bounds(raw, max_bytes=limit,
                                  name=scope.get("path", "<body>"))
            except UnsafeInput as exc:
                return await self._reject(send, 400, str(exc))

        replayed = False

        async def replay():
            nonlocal replayed
            if replayed:
                return {"type": "http.disconnect"}
            replayed = True
            return {"type": "http.request", "body": raw, "more_body": False}

        return await self.app(scope, replay, send)

    #: 스스로 '텍스트가 아니다' 라고 밝힌 본문. 이것만 텍스트 검사를 건너뛴다.
    BINARY_TYPES = (b"multipart/", b"application/x-www-form-urlencoded",
                    b"application/octet-stream")

    @classmethod
    def _declares_binary(cls, scope) -> bool:
        for key, value in scope.get("headers") or ():
            if key == b"content-type":
                low = value.lower()
                return any(low.startswith(t) for t in cls.BINARY_TYPES)
        return False

    @staticmethod
    async def _reject(send, status, detail):
        payload = json.dumps({"detail": detail}, ensure_ascii=False).encode("utf-8")
        await send({"type": "http.response.start", "status": status,
                    "headers": [(b"content-type", b"application/json; charset=utf-8"),
                                (b"content-length", str(len(payload)).encode())]})
        await send({"type": "http.response.body", "body": payload})


class StoreUnread(Exception):
    """저장소의 변경 횟수를 읽지 못했다 — 전수 계산이 본 저장소가 지금 저장소인지 알 수 없다 (ADR-052 F15b)."""


def build_app(*, db: str, advisory_paths: List[Path], as_of: str,
              topology: Optional[Path], kev_path: Optional[Path],
              policy_dir: Optional[Path] = None) -> FastAPI:
    db = str(db)
    check_as_of(as_of)        # 저장소를 열기 전에 본다 — 읽을 수 없는 기준 시점으로는 띄우지 않는다 (ADR-052 F42)
    repo = Repo(db)
    store = Store(audit_dsn(db))
    advisories = [load_advisory(p) for p in advisory_paths]
    # 자산 × 권고문 전부를 매 요청마다 판정할 수는 없다 (212만 쌍). 색인으로 거른다.
    indexes = [index_advisory(a) for a in advisories]
    snap = kev_path or find_snapshot()
    kev = load_kev(snap) if snap else None
    topo = load_topology(topology) if topology else None
    bundle = find_bundle()
    attack = load_attack(bundle) if bundle else None

    # 승인된 정책을 읽는 자리. `otai web` 은 다른 명령과 같은 자리(`--data`, 안 주면 ./data)를 넘긴다
    # (ADR-052 F14c). 넘기지 않고 이 함수를 직접 부르면 예전처럼 `ROOT/data` 다. 절대 경로로 굳혀 둔다 —
    # 요청마다 다시 읽는 자리(F15)가 프로세스의 현재 폴더를 따라 옮겨 가지 않는다.
    policy_dir = Path(policy_dir).resolve() if policy_dir is not None else ROOT / "data"
    CTX.update(repo=repo, store=store, advisories=advisories, kev=kev, topo=topo,
               attack=attack, as_of=as_of, policy=active_policy(policy_dir))

    # 기준 시점에 **알려져 있던 것만** (ADR-037). 스윕 스레드가 `_at` 보다 먼저
    # 뜨므로 빌드 때 한 번 만들어 둔다. 배제는 `false` 일 때만 한다.
    BASE_VIS = visible_at(advisories, indexes, as_of)
    BASE_KEV = kev_at(kev, as_of)

    # 소스가 '얼마나 큰가' 와 '우리 범위에서 얼마나 쓰이나' 는 다른 수다.
    # 둘을 같이 보여주지 않으면 카탈로그 크기가 우리 커버리지로 읽힌다.
    _all_cves = set()
    for _a in advisories:
        _all_cves |= {v.cve for v in _a.vulnerabilities if v.cve}
    _kev_overlap = len(_all_cves & set(kev.cve_ids)) if kev else 0
    _mapped_techniques = sorted({t for tids in EDGE_TYPE_TECHNIQUES.values() for t in tids})
    # 권위를 확인하지 못한 발행처가 몇 곳인가. 조용히 넘어가면 안 되는 수다 (ADR-024).
    _unverified_pubs = sorted({a.publisher_name for a in advisories
                               if publisher_role(a)[0] == UNVERIFIED})
    _unverified_advs = sum(1 for a in advisories if publisher_role(a)[0] == UNVERIFIED)

    # 행동 큐는 전수 계산이 필요하다. 요청 때 돌리면 수십 초 걸리므로 배경에서 돌리고
    # 결과를 들고 있는다. 큐 요청은 그것을 기다린다.
    #
    # **계산은 '세대' 마다 새 기록에 쓴다** (ADR-052 F15). 자산을 넣거나 지우거나 승인된 정책이
    # 바뀌면 새 세대가 시작되고, 읽는 쪽은 **지금 세대가 끝난 것**으로만 답한다. 옛 세대의
    # 스레드는 자기 기록에만 쓰므로 새 결과를 덮어쓸 수 없고, 다음 자산에서 스스로 그만둔다.
    # 그전에는 시작할 때 한 번 돈 결과를 끝까지 들고 있었다 — 계산이 안 끝났거나 저장소가
    # 바뀐 뒤에도 그것으로 200 을 냈고, 빈 행동 큐는 '할 일 없음' 으로 읽혔다.
    cond = threading.Condition()
    # 정책 파일과 저장소의 변경 횟수를 읽고 견주는 일은 한 번에 한 요청만 한다 (ADR-052 F15b). 읽은 순서와
    # 견주는 순서가 같아야 늦게 도착한 옛 값이 새 세대를 낡은 수로 다시 시작하지 않는다. DB 를 읽는 동안
    # `cond` 는 쥐지 않는다 — 계산 스레드와 기다리는 요청을 막지 않는다.
    sync_lock = threading.Lock()
    live: Dict[str, Any] = {"gen": 0, "sweep": None, "worker": None, "stopped": False}
    _diff_cache: Dict[Tuple[str, str, str, int], Dict] = {}

    def _blank(gen: int, policy, changes: int) -> Dict[str, Any]:
        return {
            "gen": gen, "policy": policy, "changes": changes,
            "state": "계산 중", "done": 0, "total": 0, "pairs": 0, "skipped": 0,
            "evaluated": 0, "no_match": 0, "rows": [], "error": None, "seconds": 0.0,
            # 실패의 까닭이 '저장소를 읽지 못했다' 인가 (ADR-052 F44) — 그 자산을 고칠 일이 아니고, 다음 요청이 다시 읽는다
            "store_unread": False,
            # 표 4: 노출·구성 위험은 자산 단위이고 권고문과 무관하다
            "exposures": [], "questions": [],
        }

    def _unread_sentence(listing) -> Optional[str]:
        """목록이 읽지 못한 행(`error` 칸 — ADR-052 F23)이 있으면 그 자산들을 말하는 한 문장. 없으면 None.

        그 행을 빼고 계산하면 그 장비는 행동 큐에서 조용히 사라진다 — F12 의 결정과 같이 어느 자산인지 말하고
        멈춘다. 잘려도 수와 할 일이 남도록 앞에 둔다(실패 문장은 300자에서 자른다)."""
        unread = [str(r["asset_id"]) for r in listing if r.get("error")]
        if not unread:
            return None
        return ("저장된 자산 %d건을 읽지 못합니다(이유는 /api/assets 의 error 칸) — %s%s"
                % (len(unread), " · ".join(unread[:5]),
                   " · 외 %d건" % (len(unread) - 5) if len(unread) > 5 else ""))

    def run_sweep(rec: Dict[str, Any]) -> None:
        import time as _t
        t0 = _t.perf_counter()
        pol = rec["policy"]                 # 이 세대가 끝까지 쓰는 정책 — 도중에 바뀐 것과 섞지 않는다
        at = None                           # 지금 보고 있는 자산 — 실패하면 어느 자산인지 말한다

        def superseded() -> bool:
            return live["gen"] != rec["gen"]

        try:
            if superseded():
                return
            listing = repo.list()
            rec["total"] = len(listing)
            unread = _unread_sentence(listing)
            if unread:                      # 그 행을 빼고 답하지 않는다 — 고쳐 넣거나 지우면 다시 계산한다 (F15)
                raise ValueError(unread)
            rows, pairs, skipped, evaluated, no_match = [], 0, 0, 0, 0
            exposures, questions = [], []
            rec["not_yet_published"] = len(advisories) - len(BASE_VIS)
            for i, row in enumerate(listing):
                if superseded():            # 더 새로운 세대가 시작됐다 — 이 결과는 아무도 읽지 않는다
                    return
                rec["done"] = i + 1
                at = row["asset_id"]
                a = repo.asset(row["asset_id"])
                if a is None:
                    continue
                # 표 4 의 노출·구성 위험 — 권고문이 없어도 존재한다
                ex, qs = find_exposure(a, topology=topo, as_of=as_of,
                                       max_hops=pol.max_hops)
                for f in ex:
                    exposures.append((row, f))
                questions.extend(qs)
                for adv, ix, _k in BASE_VIS:
                    pairs += 1
                    if not could_match(a, ix):
                        skipped += 1
                        continue
                    evaluated += 1
                    d = decide_applicability(a, adv, as_of=as_of,
                                             freshness_days=pol.freshness_days)
                    if d.status == "no_known_match":
                        no_match += 1
                        continue
                    rows.append((row, a, d, adv))
            # 같은 사실이 CVE 쪽 H02 의 근거로도 쓰였으면 서로를 가리키게 한다. 이 단계도 자산마다 판정한다 —
            # 여기서 죽어도 어느 자산인지 말한다 (ADR-052 F37 · F45).
            h02_assets = set()
            for r, _a, d, _adv in rows:
                at = r["asset_id"]
                if "H02" in _priority_rules(_a, d, pol):
                    h02_assets.add(r["asset_id"])
            at = None
            exposures = [(r, replace(f, also_raises_cve=(r["asset_id"] in h02_assets)))
                         for r, f in exposures]
            with cond:
                rec.update(rows=rows, pairs=pairs, skipped=skipped, evaluated=evaluated,
                           no_match=no_match, state="완료",
                           exposures=exposures, questions=questions,
                           seconds=round(_t.perf_counter() - t0, 1))
                cond.notify_all()
        except Exception as exc:                      # 실패해도 서버는 살아 있어야 한다
            why = str(exc)
            unread = isinstance(exc, StoreReadError)
            if unread:
                # 저장소가 행을 돌려주지 못했다 (ADR-052 F44). 그전에는 그 읽기가 0행이어서 여기 오지 않고 '완료' 였다 —
                # 자산 없이. 그 자산의 본문 탓이 아니므로 '고쳐 넣으라' 고 하지 않는다.
                if at is not None:
                    why = "%s (자산 %s 을(를) 읽던 중)" % (why, at)
            elif at is not None and str(at) not in why:   # 모르는 method 는 스스로 자산을 말한다 (F12)
                why = "자산 %s 을(를) 읽거나 판정하지 못했습니다 (%s: %s)" % (at, type(exc).__name__, why)
            with cond:
                rec.update(state="실패", error=why[:300], store_unread=unread)
                cond.notify_all()

    def _worker() -> None:
        # 계산 스레드는 한 번에 하나다. 도는 중에 새 세대가 생기면 하던 것을 그만두고 **가장 새 세대**로
        # 넘어간다 — 연달아 쓴 스무 번이 계산 스무 번이 되지 않는다.
        try:
            while True:
                with cond:
                    rec = live["sweep"]
                    if live["stopped"] or rec["state"] != "계산 중":
                        live["worker"] = None
                        return
                run_sweep(rec)
        finally:
            with cond:
                if live["worker"] is threading.current_thread():
                    live["worker"] = None

    def _start_generation(changes: int) -> None:
        """새 세대의 전수 계산을 시작한다. `cond` 를 쥔 채로 부른다.

        `changes` 는 **목록을 읽기 전에** DB 에서 읽어 둔 변경 횟수다. 그 뒤에 들어온 쓰기는 이 세대가
        봤을 수도 못 봤을 수도 있지만 수가 달라져 있으므로 다음 요청이 다시 계산한다 — 못 본 쓰기를
        본 것으로 치는 일은 없다.
        """
        live["gen"] += 1
        live["sweep"] = _blank(live["gen"], CTX["policy"], changes)
        _diff_cache.clear()                 # 시점 비교도 저장소 · 정책이 바뀌면 다시 계산한다
        if live["worker"] is None:
            live["worker"] = threading.Thread(target=_worker, name="otai-sweep", daemon=True)
            live["worker"].start()

    def _stop_sweep() -> None:
        """저장소를 닫기 전에: 돌고 있는 계산을 그만두게 하고 끝나기를 기다린다."""
        with cond:
            live["stopped"] = True
            live["gen"] += 1                # 어느 기록의 세대도 아니다 — 계산이 다음 자산에서 그만둔다
            worker = live["worker"]
        if worker is not None:
            worker.join(timeout=60)

    # 계산 스레드가 쓰는 중인 SQLite 연결을 닫으면 프로세스가 죽는다 (실측) — 닫기 전에 멈춘다.
    repo.before_close.append(_stop_sweep)

    def _sync(*, quiet: bool = False) -> None:
        """승인된 정책과 저장소가 지금 세대가 본 것과 같은지 보고, 다르면 새 세대를 시작한다.

        `/api/` 요청마다 앞뒤로 한 번씩 부른다 — 앞은 읽는 요청이 낡은 계산을 받지 않게, 뒤는
        방금 쓴 요청이 곧바로 다시 계산을 시작하게. 정책은 **파일을 다시 읽어** 견준다: 서버를
        띄워 둔 채 `otai policy approve` · `rollback` 한 것이 다음 요청부터 닿는다. 저장소는
        **DB 의 변경 횟수를 다시 읽어** 견준다: 다른 프로세스 · 다른 연결이 넣거나 지운 것도 다음
        요청부터 닿는다 (ADR-052 F15b). 읽지 못하면 '바뀌지 않았다' 로 치지 않는다 — `StoreUnread`.

        **저장소를 읽지 못해 실패한 계산은 다음 요청이 다시 시작한다** (ADR-052 F44 · 요청의 앞에서만). 그 실패는 저장소나
        정책이 바뀌어야 풀리는 것이 아니다 — 잠깐의 잠금이면 다시 읽으면 된다. 들고 있으면 누가 쓸 때까지 503 이다.
        """
        with sync_lock:
            try:
                pol = active_policy(policy_dir)
                try:
                    changes = repo.changes
                except Exception as exc:
                    raise StoreUnread("%s: %s" % (type(exc).__name__, exc)) from exc
            except Exception:
                if quiet:
                    return
                raise
            with cond:
                rec = live["sweep"]
                if pol.version != CTX["policy"].version:
                    CTX["policy"] = pol
                read_again = rec["state"] == "실패" and rec["store_unread"] and not quiet
                if rec["policy"].version != pol.version or rec["changes"] != changes or read_again:
                    _start_generation(changes)

    def _in_step(request: Request):
        # 화면 파일(/ · /app.js)은 정책과 무관하다 — 정책이 깨져도 화면은 떠서 이유를 보여 줘야 한다.
        if not request.url.path.startswith("/api/"):
            yield
            return
        try:
            _sync()
        except StoreUnread as exc:
            # 저장소가 바뀌었는지 알 수 없다(다른 프로세스가 DB 를 잠갔다 등). 모르는 채로 지금 계산을
            # 답으로 내지 않는다 (ADR-052 F15b).
            raise HTTPException(
                503, "저장소의 변경 횟수를 읽지 못했습니다 (%s) — 저장소가 바뀌었는지 알 수 없어 답하지 "
                     "않습니다. 다시 요청하면 다시 읽습니다" % exc)
        except ValueError as exc:
            # 띄워 둔 채 승인된 정책이 안전 하한을 어긴다. 옛 정책으로 조용히 답하지 않는다 —
            # 시작할 때와 같은 문장으로 멈춘다 (ADR-052 F3 · F15).
            raise HTTPException(503, str(exc))
        except Exception as exc:
            # 정책 파일이 깨졌거나 지금 읽을 수 없다(승인 도중일 수도 있다). 이유 없는 500 도,
            # 옛 정책으로 내는 답도 아니다.
            raise HTTPException(
                503, "승인된 정책을 읽지 못했습니다 (%s: %s) — 정책 파일을 확인하거나 "
                     "`otai policy rollback` 으로 다른 정책을 골라 주세요. 다시 요청하면 다시 읽습니다"
                     % (type(exc).__name__, exc))
        try:
            yield
        finally:
            _sync(quiet=True)

    def _sweep_now() -> Dict[str, Any]:
        """지금 세대의 **끝난** 전수 계산. 안 끝났거나 실패했으면 503 으로 상태와 할 일을 말한다.

        빈 목록으로 답하면 '할 일 없음' · '노출 없음' 으로 읽힌다 — 이 제품이 가장 피하려는 답이다.
        """
        with cond:
            cond.wait_for(lambda: live["sweep"]["state"] != "계산 중", timeout=SWEEP_WAIT_SECONDS)
            rec = live["sweep"]
        if rec["state"] == "실패" and rec["store_unread"]:
            # 읽지 못한 자산을 빼고 답하지 않는다 (ADR-052 F44). 다음 요청의 `_sync` 가 다시 계산을 시작한다.
            raise HTTPException(
                503, "전수 계산이 저장소를 읽지 못해 멈췄습니다: %s — 읽지 못한 자산을 빼고 답하지 않습니다. "
                     "다시 요청하면 다시 읽고 계산합니다" % rec["error"])
        if rec["state"] == "실패":
            raise HTTPException(
                503, "전수 계산에 실패했습니다: %s — 원인을 고치면(그 자산을 고쳐 넣거나 지우면) "
                     "다시 계산합니다" % rec["error"])
        if rec["state"] != "완료":
            raise HTTPException(
                503, "전수 계산 중입니다 — 자산 %d/%d. 끝나기 전에는 목록을 내지 않습니다. "
                     "잠시 뒤 다시 요청해 주세요 (진행 상태: /api/ops)" % (rec["done"], rec["total"]))
        return rec

    _first_changes = repo.changes
    with cond:
        _start_generation(_first_changes)

    app = FastAPI(title="OT 자산 취약점 관리", docs_url="/api/docs", redoc_url=None,
                  dependencies=[Depends(_in_step)])
    app.add_middleware(BoundedBody)

    @app.exception_handler(UnknownMethod)
    async def _stored_unknown_method(_request, exc):
        # 이 검사가 생기기 전에 DB 에 들어간 모르는 method (ADR-052 F12). 관측값으로 읽지도,
        # 이유 없는 500 으로 죽지도 않는다 — 어느 자산의 어떤 값인지 말한다.
        return JSONResponse(status_code=503,
                            content={"detail": "저장된 자산을 읽지 못했습니다: %s" % exc})

    @app.exception_handler(StoreReadError)
    async def _store_unread(_request, exc):
        # 저장소가 행을 돌려주지 못했다 (ADR-052 F44). 읽은 것만으로 답하면 읽지 못한 자산이 '없는 자산' 이 된다 —
        # 목록에서 사라지고, 가져오기는 있는 자산을 새 자산으로 보고 덮어쓴다. 이유 없는 500 도 아니다.
        return JSONResponse(status_code=503, content={
            "detail": "저장소를 읽지 못했습니다 (%s) — 읽은 것이 전부인지 알 수 없어 답하지 않습니다. "
                      "다시 요청하면 다시 읽습니다" % exc})

    # ---------------------------------------------------------------- 공통
    def _adv(advisory_id: str):
        for a in advisories:
            if a.advisory_id == advisory_id:
                return a
        raise HTTPException(404, "권고문을 찾지 못했습니다: %s" % advisory_id)

    def _stored_asset(asset_id: str):
        """저장된 자산을 엔진이 읽는 모양으로. 없으면 None. 읽지 못하면 이유 없는 500 이 아니라 자산을 말하는 503 (ADR-052 F23)."""
        try:
            return repo.asset(asset_id)
        except (UnknownMethod, StoreReadError):
            # 위의 처리기들이 503 으로 바꾼다 — 모르는 method 는 자산과 값을(F12), DB 오류는 저장소를 말한다(F44).
            # DB 오류를 아래로 보내면 '그 자산을 고쳐 넣거나 지워 주세요' 라는 틀린 안내가 나간다.
            raise
        except Exception as exc:
            # 검사가 생기기 전에 들어온, 엔진이 읽지 못하는 행 — 고쳐 넣거나 지우면 풀린다
            raise HTTPException(
                503, "저장된 자산 %s 을(를) 읽지 못했습니다 (%s: %s) — 그 자산을 고쳐 넣거나 지워 주세요"
                     % (asset_id, type(exc).__name__, " ".join(str(exc).split())[:200]))

    def _asset(asset_id: str):
        a = _stored_asset(asset_id)
        if a is None:
            raise HTTPException(404, "자산을 찾지 못했습니다: %s" % asset_id)
        return a

    def _when(value, name: str = "as_of", *, required: bool = False) -> str:
        """요청이 준 시점. 안 주면(빈칸 포함) 서버를 띄울 때의 기준 시점이다. 읽을 수 없으면 400 과 이유 (ADR-052 F42).

        명령줄의 `--as-of` 와 같은 함수(`timeline.check_as_of`)로 읽는다 — 화면과 명령줄이 같은 글자를 같은 날로 읽는다.
        요청마다 다른 글자를 그대로 받으면 `_at_cache` 가 그 글자마다 한 벌씩 쌓이기도 한다.

        `required` 면 빈칸도 400 이다. 꼭 줘야 하는 시점(`/api/timeline/diff` 의 `before`)을 비웠을 때 서버의 기준
        시점으로 채우면, 기준 시점을 자기 자신과 견줘 '달라진 것 0건' 이라고 답하게 된다.
        """
        if not required and (value is None or value == ""):
            return CTX["as_of"]
        try:
            return check_as_of(value, name)
        except ValueError as exc:
            raise HTTPException(400, str(exc))

    def _base_only(value, what: str) -> None:
        """서버를 띄울 때의 기준 시점으로만 답하는 요청이 **다른 시점**을 받았으면 400 이다 (ADR-052 F49).

        행동 큐와 렌즈 미리보기는 배경의 전수 계산(그 기준 시점 하나)을 읽는다. 예전에는 `as_of` 를 받고는
        쓰지 않았다 — 2월을 물었는데 9월의 목록이 200 으로 나갔다. 요청마다 그 시점으로 전수 계산을 다시 하는
        쪽(시점 비교가 그렇게 한다 — 느리다)은 고르지 않았다. 말없이 다른 시점으로 답하지 않는 것이 먼저다.
        비워 두거나 서버의 기준 시점과 같은 값을 주면 전처럼 답한다.
        """
        if _when(value) != CTX["as_of"]:
            raise HTTPException(
                400, "%s 은(는) 서버를 띄울 때의 기준 시점(%s)으로만 답합니다 — as_of=%s 로는 답하지 않습니다. 다른 "
                     "시점은 자산별 판정(/api/assets/<id>/findings?as_of=…)이나 시점 비교(/api/timeline/diff?before=…)"
                     "로 보세요" % (what, CTX["as_of"], value))

    def _judging_failed(asset_id: str, exc: Exception) -> HTTPException:
        """저장된 자산을 **판정하다가** 죽었다 — 본문은 읽혔지만 잎 값을 엔진이 읽지 못한다 (ADR-052 F45).
        읽는 단계의 실패(`_stored_asset` · F23)와 같은 답이다: 이유 없는 500 이 아니라 자산과 고치는 길을 말하는 503."""
        return HTTPException(
            503, "저장된 자산 %s 을(를) 판정하지 못했습니다 (%s: %s) — 그 자산을 고쳐 넣거나 지워 주세요"
                 % (asset_id, type(exc).__name__, " ".join(str(exc).split())[:200]))

    def _judges_one_asset(fn):
        """저장된 자산 하나(`asset_id`)를 엔진으로 판정하는 길에 붙인다 — 그 판정이 죽으면 `_judging_failed` 로 답한다.
        이미 이유를 말하는 답(`HTTPException`)과 처리기가 따로 있는 것(모르는 method · 저장소 읽기 실패)은 그대로 둔다."""
        @functools.wraps(fn)
        def judged(*args, **kwargs):
            try:
                return fn(*args, **kwargs)
            except (HTTPException, UnknownMethod, StoreReadError):
                raise
            except Exception as exc:
                if kwargs.get("asset_id") is None:
                    raise
                raise _judging_failed(kwargs["asset_id"], exc) from exc
        return judged

    _at_cache: Dict[str, Tuple[list, object]] = {}

    def _at(as_of_v: str):
        """그 시점에 알려져 있던 권고문과 KEV (ADR-037).

        **`false` 일 때만 뺀다.** 날짜를 모르는 문서는 남는다 — 모르는 것을
        배제하면 영향받는 항목이 조용히 사라진다 (불변 규칙 2 의 시간 축 판).
        1,300건을 매 요청 훑지 않도록 시점별로 한 번만 만든다.
        """
        hit = _at_cache.get(as_of_v)
        if hit is None:
            hit = (visible_at(advisories, indexes, as_of_v), kev_at(kev, as_of_v))
            _at_cache[as_of_v] = hit
        return hit
    _at_cache[as_of] = (BASE_VIS, BASE_KEV)

    def _findings(asset, as_of_v: str, lens="default", use_topo=True):
        """판정 결과. 가망 없는 권고문은 건너뛴다 (ADR-030).

        건너뛴 쌍은 `no_known_match` 로 확정이므로 결과가 달라지지 않는다.
        몇 건을 건너뛰었는지는 `_scanned` 로 따로 셀 수 있다 — 화면에서 '나머지는
        안전' 이 아니라 '나머지는 대상 제품이 아님' 이라고 정확히 말하기 위해서다.
        """
        vis, kv = _at(as_of_v)
        out = []
        for adv, ix, _k in vis:
            if not could_match(asset, ix):
                continue
            d = decide_applicability(asset, adv, as_of=as_of_v,
                                     freshness_days=CTX["policy"].freshness_days)
            it = evaluate_priority(d, asset, kev=kv,
                                   topology=topo if use_topo else None,
                                   lens=lens, policy=CTX["policy"],
                                   lifecycle=_lifecycle(asset, adv))
            out.append((d, it, adv))
        return out

    def _lifecycle(asset, adv):
        """표 13: 제조사 EOL/EOS 가 1차, 자산의 현장 기록이 보조.

        권고문이 이 제품에 대해 `no_fix_planned` 를 선언했으면 사용자가
        'supported' 라고 적었어도 제조사가 이긴다.
        """
        role = publisher_role(adv)[0]
        ids = [p.product_id for p in adv.products]
        return lifecycle_resolve(
            [lifecycle_from_asset(asset.lifecycle_status)]
            + lifecycle_from_advisory(adv, ids, role=role))

    def _priority_rules(asset, d, pol) -> Tuple[str, ...]:
        it = evaluate_priority(d, asset, kev=BASE_KEV, topology=topo,
                               policy=pol)
        return tuple(it.fired_rules)

    def _scanned(asset, as_of_v: Optional[str] = None) -> Dict[str, int]:
        """몇 건을 보고 몇 건을 왜 건너뛰었는지.

        '아직 안 나온 문서' 와 '이 장비 얘기가 아닌 문서' 는 다른 사실이다.
        합쳐 세면 과거 시점에서 "이 문서들이 다루는 제품이 이 장비가 아닙니다"
        라는 화면 설명이 거짓이 된다.
        """
        vis, _kv = _at(as_of_v or CTX["as_of"])
        n = sum(1 for _a, ix, _k in vis if could_match(asset, ix))
        return {"total": len(advisories), "considered": n,
                "not_yet_published": len(advisories) - len(vis),
                "excluded": len(vis) - n}

    def _known_json(adv, as_of_v: str) -> Dict:
        k = known_at(adv, as_of_v)
        return {"existed": k.existed.name.lower(), "reason": k.reason,
                "revision_uncertain": k.revision_uncertain,
                "initial_release_date": k.initial, "current_release_date": k.current}

    def _finding_json(d, it, adv):
        return {
            "advisory_id": adv.advisory_id, "advisory_title": adv.title,
            # 그 시점에 이 문서가 알려져 있었는가 (ADR-037). 과거 `as_of` 로 부르면
            # 개정본만 들고 있는 항목이 그렇지 않은 것과 구별돼야 한다.
            "known_at": _known_json(adv, it.as_of),
            "publisher": adv.publisher_name,
            "status": d.status, "phrase": d.phrase_ko,
            "identity_level": d.identity_level,
            "identity_confidence": round(d.identity_confidence, 2),
            "bucket": it.bucket, "bucket_phrase": it.bucket_phrase,
            "floor_if_confirmed": it.floor_if_confirmed,
            "fired_rules": it.fired_rules,
            "pending": [{"rule": p.rule_id, "floor": p.floor_if_confirmed,
                         "missing": p.missing, "question": p.question}
                        for p in it.pending_escalations],
            "rationale": it.rationale,
            "conditions": d.decisive_conditions,
            "fields": d.fields,
            "next_question": d.next_best_question,
            "cves": list(d.cves[:20]), "n_cves": len(d.cves),
            "kev_cves": it.kev_cves,
            "max_cvss": d.max_cvss, "cvss_vector": d.cvss_vector,
            "raw_expression": d.evidence.get("raw_expression"),
            "advisory_sha256": d.evidence.get("advisory_sha256"),
            "input_hash": d.input_hash, "as_of": d.as_of,
            "rule_version": d.rule_version, "policy_version": it.policy_version,
            "priority_engine_version": it.priority_engine_version,
            "lens_score": round(it.lens_score, 3),
        }

    # ---------------------------------------------------------------- 맥락
    @app.get("/api/context")
    def context():
        return {
            "as_of": CTX["as_of"],
            "advisories": [{"id": a.advisory_id, "title": a.title,
                            "publisher": a.publisher_name,
                            "products": len(a.products),
                            "cves": len({v.cve for v in a.vulnerabilities if v.cve})}
                           for a in advisories],
            "kev": kev.catalog_version if kev else None,
            "attack": attack.version if attack else None,
            "topology": topo.source_path if topo else None,
            "topology_synthetic": bool(topo and topo.provenance.get("synthetic")),
            "topology_warning": topo.provenance.get("warning") if topo else None,
            "policy": CTX["policy"].version,
            "lens_presets": LENS_PRESETS,
            "buckets": BUCKET_PHRASES, "bucket_order": BUCKET_ORDER,
            "phrases": PHRASES,
            "assets": repo.count(),
            # 사용자의 실제 장비가 하나라도 있는가. 없으면 화면이 그렇게 말해야 한다 —
            # 예시 데이터를 실제 인벤토리로 오해하는 것이 이 제품에서 가장 나쁜 오해다.
            "assets_demo": sum(1 for r in repo.list() if r.get("synthetic")),
            "authenticated": False,
            "backend": repo.backend,
        }

    # ---------------------------------------------------------------- 자산
    @app.get("/api/assets")
    def list_assets(factory: str = None, zone: str = None, asset_type: str = None,
                    level: str = None, q: str = None, limit: int = 0):
        rows = repo.list(factory, zone, asset_type, level, q)
        total = len(rows)
        # 고르개처럼 몇 건만 필요한 화면은 limit 을 준다. 총계는 그대로 알려준다 —
        # 몇 건 중 몇 건인지 말하지 않으면 사용자가 전부라고 오해한다.
        if limit and limit > 0:
            rows = rows[:limit]
        return {"items": rows, "total": total, "facets": repo.facets()}

    @app.post("/api/assets")
    def create_asset(body: dict = Body(...)):
        if not body.get("asset_id"):
            raise HTTPException(400, "asset_id 가 필요합니다")
        try:
            repo.put(body, CTX["as_of"])
        except ValueError as exc:                 # 모르는 method (F12) · 엔진이나 목록이 읽지 못하는 본문 (ADR-052 F23)
            raise HTTPException(400, str(exc))
        store.log("import_applied", as_of=CTX["as_of"], actor="web",
                  subject=body["asset_id"], detail={"via": "POST /api/assets"})
        return {"asset_id": body["asset_id"], "level": completeness(body)}

    @app.get("/api/assets/{asset_id}")
    def get_asset(asset_id: str):
        b = repo.body(asset_id)
        if b is None:
            raise HTTPException(404, "자산을 찾지 못했습니다")
        return {"body": b, "level": completeness(b)}

    @app.post("/api/assets/purge-demo")
    def purge_demo():
        """예시 자산을 전부 지운다. 사용자가 넣은 자산은 건드리지 않는다."""
        gone = [r["asset_id"] for r in repo.list() if r.get("synthetic")]
        for aid in gone:
            repo.delete(aid)
        store.log("demo_assets_purged", as_of=CTX["as_of"], actor="web",
                  detail={"count": len(gone)})
        # 저장소가 바뀌었다 — 요청이 끝나면 `_sync` 가 남은 자산으로 다시 계산을 시작한다 (ADR-052 F15).
        return {"deleted": len(gone), "remaining": repo.count(),
                "note": "행동 큐와 노출 목록은 남은 자산으로 다시 계산합니다."}

    @app.delete("/api/assets/{asset_id}")
    def del_asset(asset_id: str):
        if not repo.delete(asset_id):
            raise HTTPException(404, "자산을 찾지 못했습니다")
        return {"deleted": asset_id}

    @app.post("/api/assets/{asset_id}/observations")
    def add_observation(asset_id: str, body: dict = Body(...)):
        """관측을 추가한다. 덮어쓰지 않고 자산 본문을 갱신하며 assertion 을 남긴다."""
        asset = _asset(asset_id)
        field, value = body.get("field"), body.get("value")
        if not field:
            raise HTTPException(400, "field 가 필요합니다")
        updated = apply_answer(asset, field, value, CTX["as_of"])
        cur = repo.body(asset_id) or {}
        merged = _asset_to_body(updated, cur)
        try:
            repo.put(merged, CTX["as_of"])
        except ValueError as exc:                 # 저장소의 문이 본문을 거절했다 — 검사 전에 든 숫자 id 등 (ADR-052 F23)
            try:
                check_body(cur)
            except ValueError:
                # 관측을 더하기 전의 본문부터 문을 지나지 못한다 — 보낸 관측을 고쳐서는 풀리지 않는다 (ADR-052 F45)
                raise HTTPException(
                    400, "%s — 보낸 관측이 아니라 이미 저장된 행이 까닭입니다. 그 자산을 고쳐 넣거나"
                         "(POST /api/assets) 지운 뒤 다시 보내 주세요" % exc)
            raise HTTPException(400, str(exc))
        store.append_assertion(asset_id, field, str(value), as_of=CTX["as_of"],
                               source="web", method="manual")
        return {"body": merged, "level": completeness(merged)}

    @app.get("/api/assets/{asset_id}/findings")
    @_judges_one_asset
    def findings(asset_id: str, as_of: str = None, lens: str = "default",
                 topology: bool = True):
        aov = _when(as_of)
        asset = _asset(asset_id)
        rows = [_finding_json(d, it, adv) for d, it, adv in
                _findings(asset, aov, lens, topology)]
        order = {"affected_confirmed": 0, "affected_likely": 1, "candidate": 2,
                 "insufficient_information": 3, "conflicting_evidence": 4, "stale": 5,
                 "no_known_match": 6, "not_affected_confirmed": 7, "fixed": 8}
        rows.sort(key=lambda r: (order.get(r["status"], 9), r["advisory_id"]))
        vis, _kv = _at(aov)
        q = next_question(asset, [a for a, _i, _k in vis], aov,
                          freshness_days=CTX["policy"].freshness_days)
        # 수명주기는 권고문마다 근거가 다를 수 있다 — 가장 강한 것을 대표로 싣는다
        lv_best = None
        for adv, ix, _k in vis:
            if not could_match(asset, ix):
                continue
            v = _lifecycle(asset, adv)
            if lv_best is None or (v.vendor_confirmed and not lv_best.vendor_confirmed):
                lv_best = v
        # CISA 자산 인벤토리 고우선 속성 (ADR-042). 없으면 미상으로 보인다.
        _net = asset.network
        return {"findings": rows, "scanned": _scanned(asset, aov),
                "addresses": [{"ip": a.ip, "mac": a.mac, "hostname": a.hostname,
                               "vlan": a.vlan, "method": a.method,
                               "observed_at": a.observed_at}
                              for a in _net.addresses],
                "lifecycle": None if lv_best is None else {
                    "state": lv_best.state,
                    "vendor_confirmed": lv_best.vendor_confirmed,
                    "conflicting": lv_best.conflicting,
                    "reason": lv_best.reason,
                    "claims": [{"state": c.state, "source": c.source_id,
                                "role": c.source_role, "basis": c.basis,
                                "structured": c.structured}
                               for c in lv_best.claims]},
                "question": None if q is None else {
                    "field": q.field, "label": q.label, "help": q.help,
                    "kind": q.kind, "options": q.options, "why": q.why,
                    "skippable": q.skippable}}

    # ---------------------------------------------------------------- 마인드맵
    @app.get("/api/assets/{asset_id}/mindmap")
    @_judges_one_asset
    def mindmap(asset_id: str, as_of: str = None):
        """그림 5 — 자산 중심 방사형. 축 7개: 식별·구성요소·취약점·경로·공정영향·조치·증거."""
        aov = _when(as_of)
        asset = _asset(asset_id)
        body = repo.body(asset_id) or {}
        rows = _findings(asset, aov)

        nodes = [{"id": "root", "label": asset_id, "kind": "root"}]
        edges = []

        def branch(bid, label, kind, state="observed"):
            nodes.append({"id": bid, "label": label, "kind": kind})
            edges.append({"source": "root", "target": bid, "state": state})

        def leaf(bid, lid, label, state="observed", detail=""):
            nodes.append({"id": lid, "label": label, "kind": "leaf",
                          "state": state, "detail": detail})
            edges.append({"source": bid, "target": lid, "state": state})

        ident = body.get("identity") or {}
        branch("identity", "식별", "identity",
               "observed" if ident.get("model_raw") else "unknown")
        for k, lab in (("vendor_raw", "제조사"), ("family_raw", "제품군"),
                       ("model_raw", "모델"), ("order_number", "주문번호")):
            leaf("identity", "id_" + k, "%s %s" % (lab, ident.get(k) or "미상"),
                 "observed" if ident.get(k) else "unknown")

        branch("components", "구성요소", "components",
               "observed" if body.get("components") else "unknown")
        for i, c in enumerate(body.get("components") or []):
            v = (c.get("version") or {}).get("raw")
            leaf("components", "c%d" % i, "%s %s" % (c.get("type", "?"), v or "버전 미상"),
                 "observed" if v else "unknown", c.get("evidence_id") or "")

        affected = [r for r in rows if r[0].status in
                    ("affected_confirmed", "affected_likely", "candidate")]
        branch("vulns", "취약점", "vulns", "observed" if affected else "unknown")
        for d, it, adv in rows:
            st = ("observed" if d.status == "affected_confirmed"
                  else "inferred" if d.status in ("affected_likely", "candidate")
                  else "unknown" if d.status in ("insufficient_information", "stale")
                  else "settled")
            leaf("vulns", "v_" + adv.advisory_id, "%s %s" % (adv.advisory_id, d.phrase_ko),
                 st, ", ".join(d.cves[:3]))

        reach = (evaluate_reachability(topo, asset_id, as_of=aov,
                                       max_hops=CTX["policy"].max_hops) if topo else None)
        # 삼진 값은 `is` 로 비교한다. `.value == "true"` 는 `Tri.__bool__` 가드를
        # 지나쳐 문자열을 보는 것이고, 타입이 바뀌면 조용히 거짓이 된다 — 그리고
        # 여기서 거짓은 안전하지 않은 방향이다.
        rstate = ("observed" if reach and reach.verdict is Tri.TRUE
                  else "inferred" if reach and reach.verdict is Tri.UNKNOWN
                  else "unknown")
        branch("paths", "공격 경로", "paths", rstate)
        if reach:
            leaf("paths", "p_verdict", "도달성 %s" % reach.verdict.ko, rstate, reach.reason)
            for i, p in enumerate((reach.confirmed_paths or reach.unconfirmed_paths)[:4]):
                leaf("paths", "p%d" % i, "%d홉 · 확신도 %.2f" % (len(p.hops), p.confidence),
                     "observed" if p.is_confirmed else "inferred", " → ".join(p.nodes))

        ops = body.get("operations") or {}
        branch("impact", "공정 영향", "impact",
               "observed" if ops.get("safety_criticality") else "unknown")
        leaf("impact", "i_safety", "안전 중요도 %s" % (ops.get("safety_criticality") or "미상"),
             "observed" if ops.get("safety_criticality") else "unknown")
        leaf("impact", "i_life", "수명주기 %s" % (body.get("lifecycle_status") or "미상"),
             "observed" if body.get("lifecycle_status") else "unknown")

        branch("action", "조치", "action")
        for d, it, adv in rows:
            if it.bucket == "P4":
                continue
            leaf("action", "a_" + adv.advisory_id,
                 "%s %s" % (it.bucket, BUCKET_PHRASES.get(it.bucket, "")),
                 "observed" if it.fired_rules else "inferred",
                 ", ".join(it.fired_rules) or (it.floor_if_confirmed or ""))

        branch("evidence", "증거", "evidence")
        seen = set()
        for d, it, adv in rows:
            sha = str(d.evidence.get("advisory_sha256") or "")[:12]
            if sha and sha not in seen:
                seen.add(sha)
                leaf("evidence", "e_" + sha, "%s %s…" % (adv.advisory_id, sha),
                     "observed", str(d.evidence.get("current_release_date") or ""))
        for c in body.get("components") or []:
            if c.get("evidence_id"):
                leaf("evidence", "ev_" + c["evidence_id"], c["evidence_id"], "observed",
                     c.get("observed_at") or "")

        return {"nodes": nodes, "edges": edges,
                "legend": {"observed": "확인", "inferred": "추론",
                           "unknown": "정보 부족", "settled": "해당 없음"}}

    # ---------------------------------------------------------------- 취약점
    @app.get("/api/vulnerabilities/{advisory_id}")
    @_judges_one_asset
    def vulnerability(advisory_id: str, asset_id: str = None, as_of: str = None):
        aov = _when(as_of)
        adv = _adv(advisory_id)
        out: Dict[str, Any] = {
            "advisory_id": adv.advisory_id, "title": adv.title,
            "publisher": adv.publisher_name, "publisher_category": adv.publisher_category,
            "released_at": adv.current_release_date, "sha256": adv.sha256,
            "products": len(adv.products),
            "vulnerabilities": [],
        }
        for v in adv.vulnerabilities[:60]:
            score, vector = v.cvss()
            out["vulnerabilities"].append({
                "cve": v.cve, "cvss": score, "vector": vector,
                "kev": bool(kev and v.cve in kev.cve_ids),
                "status": list(v.product_status),
                "remediations": [{"category": r.get("category"),
                                  "details": (r.get("details") or "")[:300],
                                  "url": r.get("url")} for r in v.remediations[:3]],
            })
        if asset_id:
            asset = _asset(asset_id)
            d = decide_applicability(asset, adv, as_of=aov,
                                     freshness_days=CTX["policy"].freshness_days)
            it = evaluate_priority(d, asset, kev=_at(aov)[1], topology=topo,
                                   policy=CTX["policy"],
                                   lifecycle=_lifecycle(asset, adv))
            out["finding"] = _finding_json(d, it, adv)
            out["known_at"] = _known_json(adv, aov)
        return out

    def _exposure_json(row, f) -> Dict[str, Any]:
        return {
            "kind": f.kind, "code": f.code, "asset_id": f.asset_id,
            "zone": row["zone"], "factory": row["factory"], "level": row["level"],
            "title": f.title, "why": f.why, "what_to_do": f.what_to_do,
            "bucket": f.bucket, "floor_if_confirmed": f.floor_if_confirmed,
            "checks": [{"name": c.name, "value": str(c.value.name).lower(),
                        "evidence": c.evidence} for c in f.checks],
            "missing": list(f.missing),
            "evidence": list(f.evidence),
            "cwe": f.cwe,
            "also_raises_cve": f.also_raises_cve,
        }

    @app.get("/api/exposures")
    def exposures(asset_id: str = None):
        """표 4 의 노출·구성 위험. 권고문과 무관하게 존재한다."""
        sweep = _sweep_now()                # 끝난 · 지금 저장소와 정책에 맞는 계산만 (ADR-052 F12 · F15)
        rows = [(r, f) for r, f in sweep["exposures"]
                if not asset_id or r["asset_id"] == asset_id]
        order = {"P0": 0, "P?": 1, "P1": 2, "P2": 3, "P3": 4, "P4": 5}
        rows.sort(key=lambda x: (order.get(x[1].bucket, 9), x[0]["asset_id"]))
        counts: Dict[str, int] = {}
        for _r, f in rows:
            counts[f.bucket] = counts.get(f.bucket, 0) + 1
        return {
            "items": [_exposure_json(r, f) for r, f in rows],
            "counts": counts,
            "questions": [{"asset_id": q.asset_id, "field": q.field,
                           "ask": q.ask, "why": q.why}
                          for q in sweep["questions"]
                          if not asset_id or q.asset_id == asset_id][:200],
            "total_questions": len(sweep["questions"]),
        }

    # ---------------------------------------------------------------- 행동 큐
    # ------------------------------------------------------------ 시간 축
    def _rows_at(as_of_v: str):
        """그 시점 기준 전수 판정. 비교에 쓸 최소 필드만 만든다.

        버킷과 상태만 담는다 — 렌즈 점수를 담으면 부동소수 잡음이 '등급 변경'
        으로 둔갑한다. 등급은 사실이고 점수는 같은 등급 안의 정렬일 뿐이다.
        """
        vis, kv = _at(as_of_v)
        out, fog = [], []
        listing = repo.list()
        unread = _unread_sentence(listing)
        if unread:                          # 그 행을 빼고 비교하지 않는다 (ADR-052 F23)
            raise HTTPException(503, unread + " — 고쳐 넣거나 지우면 다시 비교합니다")
        for row in listing:
            a = _stored_asset(row["asset_id"])
            if a is None:
                continue
            try:
                _rows_of(row, a, vis, kv, as_of_v, out, fog)
            except Exception as exc:        # 그 자산을 판정하다 죽었다 — 빼고 비교하지 않는다 (ADR-052 F45)
                raise _judging_failed(row["asset_id"], exc) from exc
        return out, fog

    def _rows_of(row, a, vis, kv, as_of_v: str, out: list, fog: list) -> None:
        """자산 하나의 그 시점 판정을 `out` · `fog` 에 더한다 (`_rows_at` 의 안쪽)."""
        for adv, ix, k in vis:
            if not could_match(a, ix):
                continue
            d = decide_applicability(a, adv, as_of=as_of_v,
                                     freshness_days=CTX["policy"].freshness_days)
            if d.status == "no_known_match":
                continue
            it = evaluate_priority(d, a, kev=kv, topology=topo,
                                   policy=CTX["policy"],
                                   lifecycle=_lifecycle(a, adv))
            out.append({"asset_id": row["asset_id"], "advisory_id": adv.advisory_id,
                        "bucket": it.bucket, "status": d.status,
                        "zone": row.get("zone"), "title": adv.title})
            if not k.certain:
                fog.append((row["asset_id"], adv.advisory_id))

    #: 종류마다 몇 건까지 실어 보내는가. 전체를 그냥 자르면 이름순으로 잘려서
    #: 뒤쪽 자산이 통째로 사라지고, 화면에서 종류를 골라도 빈 목록이 나온다.
    PER_KIND = 120

    def _sample(changes):
        """종류별로 골고루 담는다. 급한 것(P0·P1)이 먼저 오도록 정렬한다."""
        rank = {"P0": 0, "P?": 1, "P1": 2, "P2": 3, "P3": 4, "P4": 5}
        out, seen = [], {k: 0 for k in CHANGE_ORDER}
        for c in sorted(changes, key=lambda c: (rank.get(c.after or c.before, 9),
                                                c.asset_id, c.advisory_id)):
            if seen.get(c.kind, 0) >= PER_KIND:
                continue
            seen[c.kind] = seen.get(c.kind, 0) + 1
            out.append(c)
        return out

    @app.get("/api/timeline/diff")
    def timeline_compare(before: str, after: str = None):
        """두 시점 사이에 무엇이 달라졌는가.

        **자산은 고정이다.** 합성 자산의 관측 시각을 과거로 고쳐 쓰지 않기 때문에
        (없는 역사를 지어내는 것이다) 앞 시점 열은 '그때의 현장' 이 아니라
        **'그 시점에 알려져 있던 권고문으로 오늘의 자산을 다시 판정한 것'** 이다.
        화면이 이 문장을 그대로 말한다.

        두 번 전수 계산하므로 느리다. 시작할 때 돌리지 않고 눌렀을 때만 돈다.
        배경의 전수 계산은 읽지 않는다 — 저장소를 그때 다시 읽어 판정하고 결과를 기억해 둔다.
        정책이나 저장소가 바뀌면 결과가 달라지므로 기억해 둔 것의 열쇠에 정책 버전과 저장소의
        변경 횟수를 넣는다 (ADR-052 F15 — 그전에는 자산을 넣은 뒤에도 옛 비교를 그대로 냈다).
        """
        before, aft = _when(before, "before", required=True), _when(after, "after")
        if before > aft:
            raise HTTPException(400, "앞 시점이 뒤 시점보다 늦습니다")
        # 이 요청의 `_sync` 가 방금 DB 에서 읽어 견준 수다 (F15b) — 여기서 다시 읽지 않는다. 정책의 판은 잠금 밖에서 읽고
        # 아래 계산은 줄마다 `CTX["policy"]` 를 다시 읽는다 — 계산 도중에 정책이 바뀌면 섞인다 (알려진 결함 F80).
        key = (before, aft, CTX["policy"].version, live["sweep"]["changes"])
        hit = _diff_cache.get(key)
        if hit is not None:
            return hit
        import time as _t
        t0 = _t.perf_counter()
        rows_a, fog_a = _rows_at(before)
        rows_b, fog_b = _rows_at(aft)
        changes = timeline_diff(rows_a, rows_b, uncertain=set(fog_a) | set(fog_b))
        counts = change_counts(changes)
        vis_a, vis_b = _at(before)[0], _at(aft)[0]
        out = {
            "before": before, "after": aft,
            "order": list(CHANGE_ORDER), "counts": counts,
            "advisories": {"before": len(vis_a), "after": len(vis_b),
                           "total": len(advisories)},
            "kev": {"before": len(_at(before)[1].entries) if _at(before)[1] else 0,
                    "after": len(_at(aft)[1].entries) if _at(aft)[1] else 0},
            "uncertain_advisories": sum(1 for _a, _i, k in vis_a if not k.certain),
            "rows": {"before": len(rows_a), "after": len(rows_b)},
            "changes": [{"kind": c.kind, "asset_id": c.asset_id,
                         "advisory_id": c.advisory_id, "before": c.before,
                         "after": c.after, "before_status": c.before_status,
                         "after_status": c.after_status, "why": c.why}
                        for c in _sample(changes)],
            "truncated": max(0, len(changes) - len(_sample(changes))),
            "caveat": "자산은 두 시점 모두 현재 상태입니다. 관측 시각을 과거로 "
                      "고쳐 쓰지 않기 때문에, 앞 시점 열은 '그때의 현장' 이 아니라 "
                      "'그 시점에 알려져 있던 권고문으로 지금의 자산을 다시 판정한 "
                      "것' 입니다.",
            "seconds": round(_t.perf_counter() - t0, 1),
            "policy_version": CTX["policy"].version,
            # 등급의 변화를 말하는 출력이다 — 엔진의 판을 정책의 판 옆에 싣는다 (ADR-052 F19 · F19b)
            "priority_engine_version": PRIORITY_ENGINE_VERSION,
        }
        _diff_cache[key] = out
        return out

    @app.get("/api/actions")
    def actions(bucket: str = None, lens: str = "default", zone: str = None,
                as_of: str = None, topology: bool = True):
        # 적용성 판정은 스윕이 이미 끝냈다. 여기서는 관점(lens)과 경로 반영만
        # 다시 계산한다 — 그 둘은 값이 싸고 요청마다 달라진다.
        _base_only(as_of, "행동 큐")     # 읽을 수 없는 as_of 도, 서버의 기준 시점과 다른 as_of 도 400 이다
        sweep = _sweep_now()
        items = []
        for row, asset, d, adv in sweep["rows"]:
            if zone and row["zone"] != zone:
                continue
            it = evaluate_priority(d, asset, kev=BASE_KEV,
                                   topology=topo if topology else None,
                                   lens=lens, policy=sweep["policy"],
                                   lifecycle=_lifecycle(asset, adv))
            items.append((it, _finding_json(d, it, adv), row))
        ordered = sort_queue([i for i, _, _ in items])
        by_id = {(f["advisory_id"], it.asset_id): (f, r) for it, f, r in items}
        out = []
        for it in ordered:
            key = (it.advisory_id, it.asset_id)
            if key not in by_id:
                continue
            f, r = by_id[key]
            if bucket and it.bucket != bucket:
                continue
            out.append({**f, "asset_id": it.asset_id, "zone": r["zone"],
                        "factory": r["factory"], "level": r["level"]})
        counts: Dict[str, int] = {}
        for it in ordered:
            counts[it.bucket] = counts.get(it.bucket, 0) + 1
        return {"items": out, "counts": counts, "scanned": {
            "assets": sweep["total"], "advisories": len(advisories),
            "pairs": sweep["pairs"], "excluded": sweep["skipped"],
            "evaluated": sweep["evaluated"], "no_match": sweep["no_match"],
            "findings": len(sweep["rows"]), "seconds": sweep["seconds"]}}

    @app.get("/api/actions.csv")
    def actions_csv(bucket: str = None, lens: str = "default", zone: str = None):
        """할 일을 CSV 로 내려준다 (ADR-049).

        **티켓 시스템 연동을 만들지 않는다.** 이걸 Jira·Redmine 에 수동으로 올려
        쓰고, 쓸모가 증명된 뒤에 붙이면 된다 — 먼저 만들면 쓰지도 않는 연동을
        유지하게 된다.

        BOM 을 붙인다. 한국 Excel 은 그래야 UTF-8 CSV 를 제대로 연다.
        """
        import csv as _csv
        import io as _io

        payload = actions(bucket=bucket, lens=lens, zone=zone)
        buf = _io.StringIO()
        w = _csv.writer(buf)
        # 끝의 두 열은 무엇으로 매긴 등급인지다 — 앞의 열 11개는 이름 · 순서 그대로 둔다 (ADR-052 F19b)
        w.writerow(["등급", "자산", "구역", "공장", "식별 완성도", "권고문",
                    "판정", "강제규칙", "KEV", "확정 시 최소", "기준 시점",
                    "정책 버전", "우선순위 엔진"])
        from .safeio import sanitize_csv_row
        for it in payload["items"]:
            # 수식으로 읽힐 수 있는 칸을 무해화한다 — 보고서 CSV 와 같은 규칙 (ADR-052 F4)
            w.writerow(sanitize_csv_row(
                [it.get("bucket", ""), it.get("asset_id", ""),
                 it.get("zone", ""), it.get("factory", ""),
                 it.get("level", ""), it.get("advisory_id", ""),
                 it.get("status_ko") or it.get("status", ""),
                 ", ".join(it.get("fired_rules") or ()),
                 ", ".join((it.get("kev_cves") or ())[:3]),
                 it.get("floor_if_confirmed") or "", CTX["as_of"],
                 it.get("policy_version") or "", it.get("priority_engine_version") or ""]))
        body = "﻿" + buf.getvalue()
        name = "otai-actions-%s.csv" % CTX["as_of"]
        return Response(content=body.encode("utf-8"),
                        media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition":
                                 'attachment; filename="%s"' % name})

    # ---------------------------------------------------------------- 경로
    @app.get("/api/graphs/attack-paths")
    def attack_paths(asset_id: str, as_of: str = None):
        aov = _when(as_of)
        if topo is None:
            return {"available": False, "reason": "토폴로지가 로드되지 않았습니다"}
        node = topo.node_for_asset(asset_id)
        if node is None:
            return {"available": False,
                    "reason": "이 자산은 토폴로지에 없습니다 — 도달 불가로 단정하지 않고 미상으로 둡니다"}
        hops = CTX["policy"].max_hops
        paths = find_paths(topo, node.node_id, as_of=aov, max_hops=hops)
        blocks = blocking_candidates(topo, [node.node_id], as_of=aov, top=5, max_hops=hops)
        # 목록이 전부가 아닐 때만 싣는다 — "paths": [] 가 '경로 없음' 으로 읽히지 않게 (ADR-052 F18)
        note = search_note(paths)
        cut = {} if note is None else {"search": {
            "complete": False, "note": note, "max_hops": hops, "truncated": paths.truncated,
            "unlisted": [{"entry": e, "hops": h} for e, h in paths.unlisted]}}
        return {
            **cut,
            "available": True, "node": node.node_id, "label": node.label,
            "warning": topo.provenance.get("warning"),
            "graph": {
                "nodes": [{"id": n.node_id, "label": n.label, "zone": n.zone,
                           "level": n.purdue_level, "type": n.node_type,
                           "entry": n.is_entry_point, "critical": n.is_critical}
                          for n in sorted(topo.nodes.values(), key=lambda x: x.node_id)],
                "edges": [{"id": e.key, "source": e.src, "target": e.dst,
                           "label": e.label, "state": e.status,
                           "techniques": [t.technique_id for t in attack.for_edge(e)]
                                         if attack else []}
                          for e in sorted(topo.edges, key=lambda x: x.key)],
            },
            "paths": [{"status": p.status, "confidence": p.confidence,
                       "nodes": list(p.nodes), "edges": list(p.edge_keys),
                       "weakest": p.weakest.key if p.weakest else None,
                       "hops": [{"src": h.edge.src, "dst": h.edge.dst,
                                 "label": h.edge.label, "state": h.edge.status,
                                 "caps": sorted(h.caps_after)} for h in p.hops]}
                      for p in paths],
            "blocks": [{"edge": b.edge.key, "cut": b.paths_cut,
                        "legit": b.legitimate_flows_broken,
                        "remaining": b.paths_remaining,
                        **({"at_least": True} if b.at_least else {}),
                        **({"longer_remains": True} if b.longer_remains else {})}
                       for b in blocks],
        }

    # ---------------------------------------------------------------- 증거 비교
    # link_advisories 는 1,303건을 훑는다. 요청마다 다시 하지 않는다.
    _groups: List[Any] = []

    def _linked():
        if not _groups:
            _groups.extend(g for g in link_advisories(advisories)
                           if len(g.advisories) >= 2)
        return _groups

    def _group_summary(gid: int, g) -> Dict[str, Any]:
        comps = compare_products(g)
        cv = compare_cvss(g)
        prov = provenance_table(g)
        cves = list(g.cves)
        return {
            "id": gid,
            "publishers": sorted({p["publisher"] for p in prov}),
            "advisories": [p["advisory_id"] for p in prov],
            "n_advisories": len(prov),
            "n_cves": len(cves),
            "cves_head": cves[:4],
            "n_products": len(comps),
            "n_conflict": sum(1 for c in comps if c.conflicting),
            "n_multivalued": sum(1 for c in comps
                                 if c.multivalued and not c.conflicting),
            "n_disjoint": sum(1 for c in comps if c.disjoint),
            "n_undecidable": sum(1 for c in comps if c.undecidable),
            "cvss": None if cv is None else {
                "value": cv.current.value, "source": cv.current.source_id,
                "role": cv.current.source_role, "conflicting": cv.conflicting},
        }
    @app.get("/api/evidence/compare")
    def evidence_compare():
        """묶음 **목록**만. 충돌이 많은 것부터 — 사람이 볼 이유가 거기 있다."""
        rows = [_group_summary(i, g) for i, g in enumerate(_linked())]
        rows.sort(key=lambda r: (-r["n_conflict"], -r["n_products"], r["id"]))
        return {
            "groups": rows,
            "totals": {
                "groups": len(rows),
                "advisories": len(advisories),
                "conflicts": sum(r["n_conflict"] for r in rows),
                "multivalued": sum(r["n_multivalued"] for r in rows),
                "disjoint": sum(r["n_disjoint"] for r in rows),
                "undecidable": sum(r["n_undecidable"] for r in rows),
                "products": sum(r["n_products"] for r in rows),
                "with_conflict": sum(1 for r in rows if r["n_conflict"]),
            },
        }

    @app.get("/api/evidence/compare/{gid}")
    def evidence_group(gid: int, limit: int = 40):
        """묶음 하나의 상세. 제품 대조는 **충돌부터** 보여준다."""
        groups = _linked()
        if gid < 0 or gid >= len(groups):
            raise HTTPException(404, "그런 묶음이 없습니다")
        g = groups[gid]
        comps = compare_products(g)
        comps = sorted(comps, key=lambda c: (not c.conflicting,
                                             not c.undecidable, c.key))
        out = _group_summary(gid, g)
        out["provenance"] = provenance_table(g)
        out["cves"] = list(g.cves)[:200]
        out["products"] = [{
            "key": c.key,
            "current": c.views["version_range"].current.value,
            "source": c.views["version_range"].current.source_id,
            "role": c.views["version_range"].current.source_role,
            "reason": c.views["version_range"].reason,
            "corroborated": list(c.views["version_range"].corroborated_by),
            "dissenting": [{"value": d.value, "source": d.source_id}
                           for d in c.views["version_range"].dissenting],
            "conflicting": c.conflicting,
            "multivalued": c.multivalued,
            "disjoint": c.disjoint,
            "undecidable": c.undecidable,
            # 실제로 부딪히는 값 쌍만. '채택' 하나만 보이면 논쟁과 무관한 값이 나온다.
            "disputed": [{"a": p[0], "a_src": p[1], "b": p[2], "b_src": p[3]}
                         for p in c.views["version_range"].disputed[:4]],
        } for c in comps[:limit]]
        return out

    # ---------------------------------------------------------------- 정책 렌즈
    @app.post("/api/decisions/preview")
    def decisions_preview(body: dict = Body(default={})):
        lens_a = body.get("lens_a", "default")
        lens_b = body.get("lens_b", "security")
        _base_only(body.get("as_of"), "렌즈 미리보기")

        # 적용성 판정은 스윕이 이미 끝냈다. 렌즈마다 다시 돌면 규모에서 18초씩 더 든다.
        # 여기서 다시 계산하는 것은 **우선순위뿐**이고, 그게 이 화면의 요점이다 —
        # 렌즈를 바꿔도 버킷이 안 움직인다는 것을 보이는 것.
        sweep = _sweep_now()

        def rank(lens):
            items = [evaluate_priority(d, asset, kev=BASE_KEV, topology=topo,
                                       lens=lens, policy=sweep["policy"],
                                       lifecycle=_lifecycle(asset, adv))
                     for _, asset, d, adv in sweep["rows"]]
            return [{"asset_id": i.asset_id, "advisory": i.advisory_id,
                     "bucket": i.bucket, "score": round(i.lens_score, 3)}
                    for i in sort_queue(items)]

        a, b = rank(lens_a), rank(lens_b)
        pos_a = {(r["asset_id"], r["advisory"]): i for i, r in enumerate(a)}
        moved = []
        for i, r in enumerate(b):
            k = (r["asset_id"], r["advisory"])
            if k in pos_a and pos_a[k] != i:
                moved.append({**r, "from": pos_a[k], "to": i})
        return {"lens_a": lens_a, "lens_b": lens_b, "a": a, "b": b,
                "moved": moved,
                "bucket_changed": [r for r in b
                                   if any(x["asset_id"] == r["asset_id"]
                                          and x["advisory"] == r["advisory"]
                                          and x["bucket"] != r["bucket"] for x in a)],
                "presets": LENS_PRESETS}

    # ---------------------------------------------------------------- 온보딩
    # ---------------------------------------------------- 프로젝트 파일 (ADR-038)
    # 사전은 권고문에서 만든다. 저쪽 도구의 스키마를 모르므로, 우리가 아는
    # 식별자와 맞추는 방향으로 읽는다. 사전은 한 번만 만든다.
    _vocab = {"v": None}

    def _vocabulary():
        if _vocab["v"] is None:
            _vocab["v"] = build_vocabulary(advisories)
        return _vocab["v"]

    MAX_UPLOAD = 48 * 1024 * 1024

    MAX_CAPTURE_UPLOAD = 96 * 1024 * 1024

    @app.post("/api/topology/capture")
    def topology_from_capture(body: dict = Body(...)):
        """캡처 파일에서 토폴로지를 만든다.

        **장비에 붙지 않고 네트워크에 아무것도 보내지 않는다** (불변 규칙 6).
        저장은 하지 않는다 — 만든 토폴로지를 돌려주고, 사용자가 내려받아
        레벨·구역을 채운 뒤 `--topology` 로 쓴다.
        """
        import base64
        import tempfile

        name = str(body.get("filename") or "capture.pcap")
        try:
            raw = base64.b64decode(body.get("content_base64") or "", validate=True)
        except Exception:
            raise HTTPException(400, "파일 내용을 읽지 못했습니다 (base64 아님)")
        if not raw:
            raise HTTPException(400, "빈 파일입니다")
        if len(raw) > MAX_CAPTURE_UPLOAD:
            raise HTTPException(
                413, "파일이 %d MB 를 넘습니다. 구간을 잘라서 올려 주세요."
                     % (MAX_CAPTURE_UPLOAD // (1024 * 1024)))

        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "upload.pcap"
            f.write_bytes(raw)
            # 관측 시각은 **캡처 안의 첫 패킷 시각**이다 (ADR-038 에서 고친 것과 같다).
            scan = scan_capture(f)
            doc = capture_topology(scan)

        store.log("capture_scanned", as_of=CTX["as_of"], actor="web",
                  detail={"file": name, "sha256": scan.sha256,
                          "packets": scan.packets, "nodes": len(doc["nodes"]),
                          "edges": len(doc["edges"])})
        prov = doc["provenance"]
        return {
            "filename": name, "sha256": scan.sha256,
            "packets": scan.packets, "window": prov["window"],
            "counters": scan.counters, "warnings": scan.warnings,
            "nodes": doc["nodes"], "edges": doc["edges"],
            "note": prov["note"],
            "topology": doc,
            "known_ports": sorted({e["protocol"] for e in doc["edges"] if e["protocol"]}),
        }

    @app.post("/api/assets/project-file")
    def project_file(body: dict = Body(...)):
        """엔지니어링 프로젝트 파일을 읽어 무엇을 알아봤는지 돌려준다.

        **장비에 붙지 않는다** — 사용자가 준 파일만 읽는다 (불변 규칙 6).
        **기본은 dry-run.** `apply` 를 줘야 자산이 만들어진다 (추측 금지).
        """
        import base64
        import tempfile

        name = str(body.get("filename") or "project.xml")
        raw_b64 = body.get("content_base64") or ""
        try:
            raw = base64.b64decode(raw_b64, validate=True)
        except Exception:
            raise HTTPException(400, "파일 내용을 읽지 못했습니다 (base64 아님)")
        if not raw:
            raise HTTPException(400, "빈 파일입니다")
        if len(raw) > MAX_UPLOAD:
            raise HTTPException(
                413, "파일이 %d MB 를 넘습니다. 하드웨어 구성만 내보내 주세요."
                     % (MAX_UPLOAD // (1024 * 1024)))

        suffix = Path(name).suffix or ".xml"
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / ("upload" + suffix)
            f.write_bytes(raw)
            # 관측 시각은 **브라우저가 보낸 원본 파일의 시각**이다. 임시 파일의
            # mtime 은 방금이라 그걸 쓰면 없는 관측을 기록하게 된다 (ADR-038).
            ms = body.get("last_modified_ms")
            when = None
            if isinstance(ms, (int, float)) and ms > 0:
                import datetime as _dt
                when = _dt.datetime.fromtimestamp(
                    ms / 1000.0, _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            scan = scan_file(f, _vocabulary(), workdir=tmp, mtime=when)
            found = project_devices(scan)
            existing = {r["asset_id"] for r in repo.list()}
            rows, created, bodies = [], 0, {}
            for d in found:
                aid = d.suggested_asset_id()
                dup = aid in existing
                bodies[aid] = project_asset(d, scan)
                rows.append({
                    "asset_id": aid, "order_number": d.order_number,
                    "known_as": d.known_as, "vendor": d.vendor,
                    "version": d.version, "ambiguous": d.ambiguous,
                    "version_candidates": [v.value for v in d.versions],
                    "member": d.member, "path": d.path, "model": d.model,
                    "name": d.name, "same_model_count": d.same_model_count,
                    "action": "duplicate" if dup else "create",
                })
                if not dup:
                    # 저장소의 문이 거절할 장비는 미리보기에서 오류다 — 자산대장 가져오기와 같다 (ADR-052 F46)
                    try:
                        check_body(bodies[aid])
                    except ValueError as exc:
                        rows[-1].update(action="error", message=str(exc))
            if body.get("apply"):
                picked = set(body.get("pick") or [r["asset_id"] for r in rows])
                # 한 묶음으로 넣고 감사 기록은 올리기 직전에 쓴다 — 중간에 실패하면 자산도 기록도 남지 않는다 (ADR-052 F46)
                try:
                    created = repo.put_many(
                        [bodies[row["asset_id"]] for row in rows
                         if row["action"] == "create" and row["asset_id"] in picked], CTX["as_of"],
                        record=lambda n: store.log("project_file_applied", as_of=CTX["as_of"], actor="web",
                                                   detail={"file": name, "sha256": scan.sha256, "created": n}))
                except ValueError as exc:         # 미리보기 뒤에 문이 거절했다 — 아무것도 넣지 않았다
                    raise HTTPException(400, "%s — 아무것도 넣지 않았습니다" % exc)
            else:
                store.log("project_file_scanned", as_of=CTX["as_of"], actor="web",
                          detail={"file": name, "sha256": scan.sha256,
                                  "devices": len(found)})
            return {
                "filename": name, "sha256": scan.sha256,
                "file_mtime": scan.file_mtime,
                "members_read": scan.members_read, "elements": scan.elements,
                "summary": scan.summary(), "warnings": scan.warnings,
                "refused": scan.refused[:20],
                "vocabulary": dict(zip(("order_numbers", "product_names", "vendors"),
                                       _vocabulary().size)),
                "devices": rows, "applied": bool(body.get("apply")),
                "created": created,
                # 화면이 이 문장을 그대로 싣는다. 버전이 '확인' 으로 보이면 안 된다.
                "version_caveat":
                    "프로젝트 파일의 펌웨어는 **설정값**입니다. 장비에서 읽은 값이 "
                    "아니므로 '확인' 으로 쓰지 않고, 실제 버전을 확인할 때까지 "
                    "'가능성 높음' 또는 '정보 부족' 으로 둡니다.",
            }

    @app.post("/api/assets/import")
    def import_csv(body: dict = Body(...)):
        """CSV 를 미리보기 하거나 적용한다 (FR-ASSET-003). 기본은 dry-run."""
        # `csv` 는 CSV 내용을 담은 글자여야 한다 — 글자가 아닌 값 · UTF-8 로 쓸 수 없는 글자(짝 없는 서러게이트)는
        # 임시 파일에 쓰기 전에 이유를 말하며 거절한다 (ADR-052 F23). 그전에는 500 이었다. 없거나 null 이면 0행이다.
        text = body.get("csv")
        if text is None:
            text = ""
        if not isinstance(text, str):
            kind = {bool: "참/거짓", int: "숫자", float: "숫자", list: "목록", dict: "객체"}.get(type(text), type(text).__name__)
            raise HTTPException(400, "csv 는 CSV 내용을 담은 글자여야 합니다 (받은 것: %s)" % kind)
        try:
            text.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise HTTPException(400, "csv 의 %d번째 글자를 UTF-8 로 쓸 수 없습니다 (%s) — 짝이 맞지 않는 "
                                     "서러게이트는 글자가 아닙니다" % (exc.start + 1, exc.reason))
        apply_it = bool(body.get("apply"))
        import tempfile
        # newline="" — 받은 글자를 그대로 쓴다. 기본값이면 Windows 에서 줄바꿈이 다시 바뀐다 (ADR-052 F8).
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False,
                                         encoding="utf-8", newline="") as f:
            f.write(text)
            tmp = f.name
        # 근거 id 는 **올린 내용의 지문**에서 만든다 (ADR-052 F16). 임시 파일 이름에서 만들면 같은 CSV 를
        # 올릴 때마다 자산 본문이 달라지고, 미리보기가 보여 준 id 와 적용해서 저장된 id 가 다르며,
        # 그 id 가 가리키는 파일은 이미 지워져 없다. 같은 지문을 감사 기록에 남겨 id 에서 올린 기록을 찾는다.
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        try:
            rep = build_report(tmp, body.get("mapping"),
                               existing_ids=[r["asset_id"] for r in repo.list()],
                               source_stem="web-" + digest[:12])
        except UnsafeInput as exc:
            raise HTTPException(400, str(exc))
        finally:
            Path(tmp).unlink(missing_ok=True)
        # 저장소의 문이 거절할 행은 **미리보기에서** 오류다 (ADR-052 F46) — '만들 자산' 이라고 보인 행은 적용하면 들어간다.
        # 그전에는 미리보기가 '생성' 이라 한 행에서 적용이 500 으로 죽었고 그 앞의 행만 들어가 있었다.
        for r in rep.results:
            if r.action == "create" and r.asset:
                try:
                    check_body(r.asset)
                except ValueError as exc:
                    r.action, r.message = "error", str(exc)
                    rep.created -= 1
                    rep.errors += 1

        result = {
            "rows": rep.rows, "created": rep.created, "duplicates": rep.duplicates,
            "errors": rep.errors, "unmapped": rep.unmapped_headers,
            "mapping": rep.mapping, "sanitized": rep.sanitized_count,
            "applied": False, "csv_sha256": digest,
            "preview": [{"line": r.line, "asset_id": r.asset_id, "action": r.action,
                         "message": r.message, "asset": r.asset} for r in rep.results],
        }
        if apply_it:
            # 한 묶음으로 넣고 감사 기록은 올리기 직전에 쓴다 — 중간에 실패하면 자산도 기록도 남지 않는다 (ADR-052 F46)
            try:
                n = repo.put_many(
                    [r.asset for r in rep.results if r.action == "create" and r.asset], CTX["as_of"],
                    record=lambda n: store.log("import_applied", as_of=CTX["as_of"], actor="web",
                                               detail={"created": n, "csv_sha256": digest}))
            except ValueError as exc:             # 미리보기 뒤에 문이 거절했다(그 사이 저장소가 바뀌었다) — 아무것도 넣지 않았다
                raise HTTPException(400, "%s — 아무것도 넣지 않았습니다" % exc)
            result["applied"] = True
            result["created"] = n
        else:
            store.log("import_dry_run", as_of=CTX["as_of"], actor="web",
                      detail={"rows": rep.rows, "csv_sha256": digest})
        return result

    # ---------------------------------------------------------------- 운영 콘솔
    @app.get("/api/ops")
    def ops():
        kevp = find_snapshot()
        sweep = live["sweep"]               # 지금 세대의 기록 — 기다리지 않고 상태를 그대로 보여 준다
        return {
            "sources": [
                {"name": "CSAF 권고문", "count": len(advisories), "unit": "건",
                 "detail": "발행처 %d곳 · 대상 제품 %s개 · 고유 CVE %s개"
                           % (len({a.publisher_name for a in advisories}),
                              "{:,}".format(sum(len(a.products) for a in advisories)),
                              "{:,}".format(len(_all_cves))),
                 "used": len(advisories) - _unverified_advs,
                 "used_label": "그중 발행처 권위를 확인한 것",
                 "extra": (("권위 미확인 %d건 · 발행처 %d곳: %s — 값은 보여주되 "
                            "검증된 출처를 이기지 못합니다."
                            % (_unverified_advs, len(_unverified_pubs),
                               ", ".join(_unverified_pubs[:4])))
                           if _unverified_advs else
                           "모든 발행처를 KNOWN_PUBLISHERS 표로 판단했습니다."),
                 "ok": bool(advisories)},

                {"name": "CISA KEV", "count": len(kev.cve_ids) if kev else 0,
                 "unit": "개",
                 "detail": ("카탈로그 %s — CISA 가 실제 악용을 확인한 CVE 전체입니다"
                            % kev.catalog_version) if kev else "미로드",
                 "used": _kev_overlap,
                 "used_label": "그중 우리 권고문 범위와 겹치는 CVE",
                 "extra": "겹친다고 해서 전부 발견이 되는 것은 아닙니다 — "
                          "그 권고문에 해당하는 자산이 있어야 큐에 뜹니다.",
                 "ok": bool(kev)},

                {"name": "ATT&CK ICS", "count": len(attack.techniques) if attack else 0,
                 "unit": "기법",
                 "detail": ("v%s 고정 · 번들에서 색인한 ICS 기법 (폐기 항목 제외)"
                            % attack.version) if attack else "미로드",
                 "used": len(_mapped_techniques) if attack else 0,
                 "used_label": "그중 엣지 타입에 매핑한 기법",
                 "extra": ("매핑: %s. 나머지는 참조용입니다 — 근거 없이 기법을 "
                           "붙이지 않습니다 (표 32)." % ", ".join(_mapped_techniques))
                          if attack else None,
                 "ok": bool(attack)},

                {"name": "토폴로지", "count": len(topo.nodes) if topo else 0,
                 "unit": "노드",
                 "detail": ("엣지 %d개%s" % (len(topo.edges),
                            " · 합성 — 실제 공장 관측이 아닙니다"
                            if topo.provenance.get("synthetic") else ""))
                           if topo else "미로드",
                 "used": len(topo.nodes) if topo else 0,
                 "used_label": "경로 계산에 씁니다",
                 "ok": bool(topo)},
            ],
            "versions": {"policy": CTX["policy"].version,
                         "parser": advisories[0].parser_version if advisories else "-"},
            "assets": repo.count(),
            "sweep": {"state": sweep["state"], "done": sweep["done"],
                      "total": sweep["total"], "pairs": sweep["pairs"],
                      "excluded": sweep["skipped"], "evaluated": sweep["evaluated"],
                      "findings": len(sweep["rows"]), "seconds": sweep["seconds"],
                      "kev_findings": sum(
                          1 for _r, _a, d, _adv in sweep["rows"]
                          if kev and any(c in kev.cve_ids for c in d.cves))},
            "audit": [{"id": r["id"], "as_of": r["as_of"], "action": r["action"],
                       "actor": r["actor"],
                       "authenticated": bool(r["actor_authenticated"]),
                       "subject": r["subject"]}
                      for r in store.events()[-40:]][::-1],
            "authenticated": False,
            "backend": repo.backend,
        }

    # ---------------------------------------------------------------- 정적
    # 기본은 Vite 빌드 결과(`web/dist`)다. 경로는 해시 라우팅이라 서버에
    # catch-all 이 필요 없다 — `/ui/#/asset/plc-01` 은 그냥 `/ui/index.html` 이다.
    # 외부 자원은 여전히 0개다: 번들은 전부 로컬에서 만들어 함께 배포한다.
    #
    # **빌드가 있는지는 요청 때마다 본다.** 앱을 만들 때 한 번 보고 굳히면, 서버를
    # 켠 채 `npm run build` 를 했을 때 `/` 는 `/ui/` 로, `/ui/` 는 `/` 로 보내
    # 끝없이 돈다. `/` 와 `/ui` 가 모듈의 `ui_built()` 하나만 묻는다.

    # `check_dir=False` — 아직 없는 디렉터리로도 만들 수 있고 요청 때 파일을 찾는다.
    _ui_static = StaticFiles(directory=str(DIST), html=True, check_dir=False)

    async def ui(scope, receive, send):
        if scope["type"] == "http" and not ui_built():
            # 빌드가 없으면 /ui 는 404 였다 — README 를 보고 온 사람이 첫 화면에서
            # 막힌다. 폴백(UMD) 화면이 있는 / 로 보낸다. 해시 경로는 그대로 살아남는다.
            await RedirectResponse("/")(scope, receive, send)
            return
        await _ui_static(scope, receive, send)

    app.mount("/ui", ui, name="ui")

    # UMD 판(빌드 없이 도는 폴백)은 /legacy 로 남긴다.
    if (WEB / "vendor").exists():
        app.mount("/vendor", StaticFiles(directory=str(WEB / "vendor")), name="vendor")

    @app.get("/")
    def index():
        if ui_built():
            return RedirectResponse("/ui/")
        return FileResponse(str(WEB / "index.html"))

    @app.get("/legacy")
    def legacy():
        return FileResponse(str(WEB / "index.html"))

    @app.get("/app.js")
    def appjs():
        return FileResponse(str(WEB / "app.js"), media_type="application/javascript")

    @app.get("/app.css")
    def appcss():
        return FileResponse(str(WEB / "app.css"), media_type="text/css")

    return app


def _asset_to_body(asset, base: dict) -> dict:
    """Asset 객체를 부록 C 형식 본문으로 되돌린다."""
    b = dict(base)
    b["asset_id"] = asset.asset_id
    b["asset_type"] = asset.asset_type or b.get("asset_type") or "unknown"
    ident = {k: v for k, v in {
        "vendor_raw": asset.identity.vendor_raw,
        "family_raw": asset.identity.family_raw,
        "model_raw": asset.identity.model_raw,
        "order_number": asset.identity.order_number}.items() if v}
    b["identity"] = ident
    b["components"] = [{
        "type": c.type,
        "version": ({"raw": c.version_raw} if c.version_raw else {"state": "unknown"}),
        "observed_at": c.observed_at, "method": c.method, "evidence_id": c.evidence_id}
        for c in asset.components]
    b["operations"] = asset.operations or {}
    if asset.lifecycle_status:
        b["lifecycle_status"] = asset.lifecycle_status
    if asset.network.declared:
        b["network"] = {
            "services": [{"protocol": p.protocol, "port": p.port, "role": p.role,
                          "encrypted": p.encrypted} for p in asset.network.protocols],
            "remote_access": asset.network.remote_access}
    return b
