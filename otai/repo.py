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

import json
from pathlib import Path
from typing import Dict, List, Optional

from .safeio import InputError, bounded_json_load
from .db import Conn, translate_ddl
from .model import Asset, asset_from_dict, check_component_methods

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
    """자산 폴더(`web --seed`)에 읽지 못하는 파일이 있다. `ValueError` 다 — 한 줄로 파일과 이유를 말한다."""


def _why(exc: Exception) -> str:
    """예외를 한 줄 이유로. 우리 검사가 낸 문장은 그대로, 그 밖의 것은 종류를 붙인다."""
    text = " ".join(str(exc).split())
    return text if isinstance(exc, ValueError) else "%s: %s" % (type(exc).__name__, text)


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
        """
        row = self.conn.one(CHANGE_READ)
        return int(row["n"]) if row else 0

    # ---- 쓰기 -------------------------------------------------------------
    def put(self, body: dict, as_of: str) -> str:
        # 저장소로 들어오는 문은 여기 하나다 (웹 POST · --seed · 프로젝트 파일 · 자산대장).
        # 모르는 method 는 들이지 않는다 — 들어온 뒤에는 읽을 때마다 전수 계산이 멈춘다 (ADR-052 F12).
        check_component_methods(body)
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
            self.conn.execute(CHANGE_BUMP)
        return aid

    def delete(self, asset_id: str) -> bool:
        with self.conn.atomic():
            cur = self.conn.execute("DELETE FROM asset_row WHERE asset_id=?", (asset_id,))
            self.conn.execute(CHANGE_BUMP)
        return (cur.rowcount or 0) > 0

    def import_dir(self, directory, as_of: str) -> int:
        """폴더의 `*.json` 을 전부 자산으로 넣는다. **하나라도 읽지 못하면 아무것도 넣지 않고 멈춘다.**

        그전에는 깨진 파일 · 객체가 아닌 JSON · 넣지 못한 자산을 말없이 건너뛰었고 건너뛴 수도
        남기지 않았다 — 그 장비는 행동 큐에서 조용히 사라진다 (ADR-052 F17). 자산 폴더에 자산이
        아닌 `*.json` 이 놓일 까닭은 없다(이 도구가 쓰는 폴더는 전부 자산 파일뿐이다 — 실측).

        먼저 전부 읽어 보고(파싱 · 자산 본문인가 · method · 엔진이 읽는가), 읽지 못한 파일을
        **전부** 이유와 함께 한 줄로 말한다. 그 뒤에 넣는다.
        """
        directory = Path(directory)
        bodies, problems = [], []
        for p in sorted(directory.glob("*.json")):
            try:
                body = bounded_json_load(p)
                if not isinstance(body, dict):
                    raise ValueError("JSON 객체가 아닙니다 (%s)" % type(body).__name__)
                if not isinstance(body.get("asset_id"), str) or not body["asset_id"]:
                    raise ValueError("asset_id 가 없습니다")
                if not isinstance(body.get("location") or {}, dict):
                    raise ValueError("location 이 객체가 아닙니다")
                try:
                    asset_from_dict(body)         # 모르는 method(F12) 도 여기서 걸린다
                    self._row(body, body["asset_id"], "", "")     # 목록 화면이 읽는 모양
                except ValueError:
                    raise
                except Exception as exc:          # 저장은 되지만 읽을 때마다 전수 계산을 세우는 본문
                    raise ValueError("자산 %s 의 본문을 읽지 못합니다 (%s)" % (body["asset_id"], _why(exc)))
            except Exception as exc:
                problems.append("%s: %s" % (p.name, _why(exc)))
                continue
            bodies.append((p, body))
        if problems:
            shown = problems[:10]
            more = " · 외 %d개" % (len(problems) - len(shown)) if len(problems) > len(shown) else ""
            raise SeedError("자산 폴더 %s 에 읽지 못하는 파일이 %d개 있어 아무것도 넣지 않았습니다 — %s%s"
                            % (directory, len(problems), " · ".join(shown), more))
        for n, (p, body) in enumerate(bodies):
            try:
                self.put(body, as_of)
            except Exception as exc:
                raise SeedError("자산 폴더 %s 의 %s 을(를) 저장소에 넣지 못했습니다 (앞의 %d개는 들어갔습니다) — %s"
                                % (directory, p.name, n, _why(exc))) from exc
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
            b = json.loads(r["body_json"])
            row = self._row(b, r["asset_id"], r["asset_type"], r["updated_as_of"],
                            factory=r["factory"], zone=r["zone_id"])
            if level and row["level"] != level:
                continue
            out.append(row)
        return out

    @staticmethod
    def _row(b: dict, asset_id, asset_type, updated_as_of, *, factory=None, zone=None) -> dict:
        """자산 본문 → 목록 한 줄. `import_dir` 가 넣기 전에 같은 코드로 읽어 본다 (ADR-052 F17)."""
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
