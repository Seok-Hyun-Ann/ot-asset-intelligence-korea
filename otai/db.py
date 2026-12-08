# -*- coding: utf-8 -*-
"""SQLite / PostgreSQL 양쪽을 쓰는 얇은 계층.

ADR-003 은 "DDL 을 PostgreSQL 호환으로 유지하고 동시 쓰기 주체가 둘 이상 생기면
전환한다" 였다. 웹앱이 붙고 PostgreSQL 을 쓸 수 있게 되었으므로 이제 둘 다 지원한다.

  sqlite:  파일 경로 또는 `sqlite:///경로`   — 단일 사용자·폐쇄망·테스트
  postgres: `postgresql://user:pw@host:port/db` — 표 27 의 기본

**append-only 는 두 엔진 모두에서 강제한다.** SQLite 는 트리거의 RAISE(ABORT),
PostgreSQL 은 트리거 함수의 RAISE EXCEPTION 이다. 주석으로만 지킨 규칙은
지켜지지 않는다.
"""
from __future__ import annotations

import re
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable, List, Optional, Sequence

PG_PREFIXES = ("postgresql://", "postgres://")


def is_postgres(dsn: str) -> bool:
    return str(dsn).startswith(PG_PREFIXES)


class StoreReadError(RuntimeError):
    """저장소에서 읽다가 실패했다 — **읽은 것이 전부인지 알 수 없다** (ADR-052 F44).

    DB 가 낸 오류(다른 프로세스의 잠금 · 디스크 · 돌려주지 못하는 행)를 `Conn.query` 가 이 하나로 바꿔 올린다. 그전에는
    그 오류를 삼키고 빈 목록을 돌려줬다 — 자산 12대가 든 저장소가 '자산 0대' 로 읽혔고 빈 행동 큐가 200 으로 나갔다.
    `ValueError` 가 아니다: 입력 오류가 아니고(웹의 400 이 아니다), 그 자산의 본문 탓도 아니다('고쳐 넣으라' 가 아니다).
    """


class Row(dict):
    """sqlite3.Row 와 psycopg dict_row 를 같은 모양으로 쓴다."""
    def __getitem__(self, k):
        if isinstance(k, int):
            return list(self.values())[k]
        return dict.__getitem__(self, k)


class Conn:
    """`?` 자리표시자 하나로 두 엔진을 다 쓴다.

    **연결 하나를 여러 스레드가 같이 쓴다** — 웹의 요청 스레드들과 전수 계산 스레드가 같은 `Repo` · `Store` 를
    쓴다. 그래서 진짜 연결(`_c`)을 만지는 일은 전부 잠금(`_lock`) 하나를 쥐고 한다 (ADR-052 F15c):
    문장 하나(`execute` · `query`)도, 문장 여럿과 commit 으로 된 묶음(`atomic` · `insert_returning_id`)도.
    잠금이 없을 때는 한 스레드의 INSERT 와 commit 사이에 다른 스레드의 문장 · commit · close 가 끼어들었다 —
    SQLite 는 '트랜잭션 안에서 트랜잭션을 시작할 수 없다' 같은 오류를 냈고(실측), 남의 commit 이 반쪽 묶음을
    올렸다. PostgreSQL(psycopg)은 문장 하나하나만 스스로 줄 세운다 — 트랜잭션 블록 사이에 다른 스레드가 보낸
    문장은 그 트랜잭션 안으로 들어간다. 같은 잠금이 두 엔진을 같은 모양으로 지킨다.

    잠금은 다시 들어갈 수 있다(RLock) — 묶음 안에서 `execute` · `query` 를 부른다. 이 잠금을 쥔 채 다른
    잠금을 잡는 곳은 하나다: 자산 저장소의 묶음 안에서 감사 저장소에 한 행을 쓴다(`Repo.put_many` 의 `record` —
    ADR-052 F46). 반대 방향(감사 저장소의 잠금을 쥔 채 자산 저장소를 쓰는 곳)은 없다 — 두 잠금이 서로를 기다리지 않는다.
    """

    def __init__(self, dsn: str):
        self._lock = threading.RLock()
        self._depth = 0                       # 열려 있는 묶음(atomic) 수 — 잠금을 쥔 스레드만 바꾼다
        self.dsn = str(dsn)
        self.pg = is_postgres(self.dsn)
        if self.pg:
            try:
                import psycopg
                from psycopg.rows import dict_row
            except ImportError as exc:
                raise SystemExit(
                    "PostgreSQL 을 쓰려면 psycopg 가 필요합니다:  "
                    "python -m pip install -e \".[web]\"   "
                    "(SQLite 로 쓰려면 --db data/otai.db)  (%s)" % exc)
            self._c = psycopg.connect(self.dsn, autocommit=True, row_factory=dict_row)
        else:
            path = self.dsn[len("sqlite:///"):] if self.dsn.startswith("sqlite:///") else self.dsn
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            self._c = sqlite3.connect(path, check_same_thread=False)
            self._c.row_factory = sqlite3.Row
            # SQLite 는 기본값(recursive_triggers=OFF)에서 충돌 행을 지우고 새로 넣는 삽입(`OR REPLACE`)에
            # 삭제 트리거를 돌리지 않는다 — append-only 트리거를 비켜 간다. 연결마다 켠다 (ADR-052).
            self._c.execute("PRAGMA recursive_triggers = ON")

    # ---- 실행 -----------------------------------------------------------
    def _sql(self, sql: str) -> str:
        return sql.replace("?", "%s") if self.pg else sql

    def execute(self, sql: str, args: Sequence = ()):
        """문장 하나. **쓰는 문장은 `atomic()` 안에서 부른다** — 밖에서 부르면 SQLite 에서는 누군가의 다음
        commit 때 함께 올라간다."""
        with self._lock:
            cur = self._c.cursor()
            cur.execute(self._sql(sql), tuple(args))
            return cur

    def query(self, sql: str, args: Sequence = ()) -> List[Row]:
        """읽는 문장 하나. **읽다가 난 DB 오류는 `StoreReadError` 로 올린다 — 빈 목록으로 바꾸지 않는다** (ADR-052 F44).
        행을 돌려주지 않는 문장(DDL · 쓰기)만 빈 목록이다 — 그런 문장에는 커서의 `description` 이 없다(두 엔진 같다).
        psycopg 는 그런 문장의 `fetchall()` 에 예외를 낸다; 그전에는 그 하나를 넘기려고 모든 예외를 삼켰다."""
        with self._lock:                      # 보내고 받는 것까지 한 번에 — 그 사이에 다른 문장이 끼지 않는다
            try:
                cur = self.execute(sql, args)
                if cur.description is None:
                    return []
                rows = cur.fetchall()
            except self.driver_error as exc:
                raise StoreReadError("%s: %s" % (type(exc).__name__, " ".join(str(exc).split())[:200])) from exc
        return [Row(r) if self.pg else Row({k: r[k] for k in r.keys()}) for r in rows]

    def one(self, sql: str, args: Sequence = ()) -> Optional[Row]:
        rows = self.query(sql, args)
        return rows[0] if rows else None

    def insert_returning_id(self, sql: str, args: Sequence, table: str) -> int:
        if self.pg:
            with self._lock:
                cur = self.execute(sql.rstrip().rstrip(";") + " RETURNING id", args)
                r = cur.fetchone()
            return r["id"] if r else 0
        with self.atomic():                   # 넣기와 commit 이 한 묶음이다
            cur = self.execute(sql, args)
        return cur.lastrowid

    def script(self, sql: str):
        with self._lock:
            if self.pg:
                self._c.execute(sql)
            else:
                self._c.executescript(sql)
            self.commit()

    def commit(self):
        """SQLite 의 commit. 묶음(`atomic`) 안에서는 아무것도 하지 않는다 — 묶음이 끝날 때 한 번 올린다.
        commit 이 실패하면 되돌린다 (`_commit_or_roll_back`)."""
        with self._lock:
            if not self.pg and self._depth == 0:
                self._commit_or_roll_back()

    def _commit_or_roll_back(self):
        """SQLite: commit 하고, **실패하면 되돌린 뒤** 그 예외를 올린다 (ADR-052 F44).

        commit 이 실패해도(`database is locked` — 다른 연결이 읽는 중) SQLite 의 트랜잭션은 열린 채 남는다. 되돌리지
        않으면 호출자는 예외를 받았는데 그 문장들이 같은 연결의 다음 commit 에 함께 올라가고, 그 사이 이 연결의 읽기는
        저장되지 않은 행을 본다. 되돌리기까지 실패하면 그 예외는 버리고 commit 의 예외를 올린다.
        """
        with self._lock:
            try:
                self._c.commit()
            except BaseException:
                try:
                    self._c.rollback()
                except Exception:             # noqa: BLE001 — 올릴 것은 commit 의 예외다
                    pass
                raise

    @contextmanager
    def atomic(self):
        """여러 문장을 **한 묶음**으로 쓴다 — 전부 들어가거나 하나도 들어가지 않는다 (ADR-052 F15b).

        SQLite 는 블록이 끝날 때 commit, 예외로 나가면 rollback 이다 — **commit 이 실패해도 rollback 이다** (ADR-052
        F44). PostgreSQL 연결은
        `autocommit=True` 라 문장마다 따로 커밋된다 — 그래서 여기서는 명시적인 트랜잭션 블록
        (`BEGIN … COMMIT`)을 연다.

        **블록 전체에 잠금을 쥔다** (ADR-052 F15c) — 다른 스레드의 문장 · commit · close 는 이 묶음이 끝난
        뒤에 온다. 묶음 안에서 다시 연 묶음은 바깥 묶음에 합쳐진다(끝은 바깥이 정한다).
        """
        with self._lock:
            if self._depth:
                yield self
                return
            self._depth += 1
            try:
                if self.pg:
                    with self._c.transaction():
                        yield self
                else:
                    try:
                        yield self
                    except BaseException:
                        self._c.rollback()
                        raise
                    self._commit_or_roll_back()
            finally:
                self._depth -= 1

    def close(self):
        with self._lock:                      # 쓰는 중인 묶음이 끝난 뒤에 닫는다 — 쓰는 중에 닫으면 프로세스가 죽었다 (실측)
            self._c.close()

    # ---- 오류 판별 ------------------------------------------------------
    @property
    def integrity_error(self):
        """append-only 위반을 잡을 때 쓰는 예외 타입."""
        if self.pg:
            import psycopg
            return (psycopg.errors.RaiseException, psycopg.errors.IntegrityError)
        return (sqlite3.IntegrityError,)

    @property
    def driver_error(self):
        """이 엔진의 드라이버가 내는 오류의 뿌리 — `query` 가 이것만 `StoreReadError` 로 바꾼다."""
        if self.pg:
            import psycopg
            return (psycopg.Error,)
        return (sqlite3.Error,)


# --------------------------------------------------------------------------
# DDL 방언
# --------------------------------------------------------------------------
def pk(conn: Conn) -> str:
    return "BIGSERIAL PRIMARY KEY" if conn.pg else "INTEGER PRIMARY KEY"


_TRIGGER_RE = re.compile(
    r"CREATE TRIGGER IF NOT EXISTS (\w+)\s*"
    r"BEFORE (UPDATE|DELETE) ON (\w+)\s*"
    r"BEGIN SELECT RAISE\(ABORT,\s*'([^']*)'\s*\);\s*END;",
    re.I | re.S)


def translate_ddl(conn: Conn, ddl: str) -> str:
    """SQLite 로 쓴 DDL 을 PostgreSQL 로 옮긴다.

    append-only 트리거가 핵심이다 — 옮기다 빠뜨리면 불변 규칙 3 이 조용히 사라진다.
    """
    if not conn.pg:
        return ddl

    triggers = _TRIGGER_RE.findall(ddl)
    body = _TRIGGER_RE.sub("", ddl)

    body = body.replace("INTEGER PRIMARY KEY", "BIGSERIAL PRIMARY KEY")
    body = re.sub(r"\bTEXT PRIMARY KEY\b", "TEXT PRIMARY KEY", body)
    body = re.sub(r"--[^\n]*", "", body)          # 주석 제거 (psycopg 다중문 안전)

    out = [body]
    for name, event, table, msg in triggers:
        fn = "fn_" + name
        out.append("""
CREATE OR REPLACE FUNCTION {fn}() RETURNS trigger AS $$
BEGIN RAISE EXCEPTION '{msg}'; END; $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS {name} ON {table};
CREATE TRIGGER {name} BEFORE {event} ON {table}
FOR EACH ROW EXECUTE FUNCTION {fn}();
""".format(fn=fn, name=name, table=table, event=event.upper(),
           msg=msg.replace("'", "''")))
    return "\n".join(out)
