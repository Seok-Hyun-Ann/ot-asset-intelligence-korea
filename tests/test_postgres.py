"""PostgreSQL 에서도 append-only 가 살아남는다 (ADR-027).

`OTAI_TEST_PG` 에 **버려도 되는** DB 의 DSN 을 주면 돈다 (CI 의 postgres 작업).
append-only 라 테스트가 남긴 행을 지울 수 없다 — 그래서 DB 이름에 'test' 가 있어야만 돈다.
"""
import json
import os
import re
import uuid

import pytest

import support
from known_defects import known_defect

pytestmark = pytest.mark.pg
PG = os.environ.get("OTAI_TEST_PG", "")


@pytest.fixture
def pg_dsn():
    if not PG:
        pytest.skip("OTAI_TEST_PG 가 없어 PostgreSQL 테스트를 건너뜁니다")
    from psycopg.conninfo import conninfo_to_dict
    from otai.db import is_postgres
    assert is_postgres(PG), "OTAI_TEST_PG 는 postgresql:// DSN 이어야 합니다"
    # libpq 가 실제로 접속할 DB 이름 — 경로 뒤 조각이 아니라 해석 결과를 본다 (?dbname= 덮어쓰기·경로 없는 DSN)
    dbname = conninfo_to_dict(PG).get("dbname") or ""
    assert re.search(r"(^|_)test(_|$)", dbname), (
        f"버려도 되는 DB 만 씁니다 — 이름이 test 이거나 밑줄로 구분된 test 를 포함해야 합니다 (예: otai_test): {dbname!r}")
    return PG


@pytest.mark.parametrize("sql", ["UPDATE {t} SET id = id", "DELETE FROM {t}"], ids=["update", "delete"])
@pytest.mark.parametrize("table", support.APPEND_ONLY)
def test_pg_append_only_tables_refuse_rewrite(pg_dsn, table, sql):
    from otai.store import Store
    s = Store(pg_dsn)
    try:
        tag = "pg-" + uuid.uuid4().hex[:8]    # 같은 DB 를 다시 써도 겹치지 않게 (테스트 전용 난수)
        s.append_assertion(tag, "firmware", "1.0", support.AS_OF)
        s.record(support.decide("melsec-iqr-fw48"))
        s.log("queue_rendered", as_of=support.AS_OF, subject=tag)   # 등록된 감사 행위만 받는다 (store.ACTIONS)
        s.grant_exception(tag, "ICSA-26-036-02", reason="test", approver="tester",
                          granted_as_of=support.AS_OF, expires_as_of="2026-12-31")
        s.merge_identity(tag, tag + "-b", approver="tester", as_of=support.AS_OF, reason="test")
        before = s.conn.one(f"SELECT COUNT(*) AS c FROM {table}")["c"]
        with pytest.raises(s.conn.integrity_error, match="append-only"):
            s.conn.execute(sql.format(t=table))
        assert s.conn.one(f"SELECT COUNT(*) AS c FROM {table}")["c"] == before
    finally:
        s.close()


@pytest.mark.parametrize("table", support.APPEND_ONLY)
def test_pg_append_only_tables_refuse_upsert(pg_dsn, table):
    """PostgreSQL 에는 INSERT OR REPLACE 가 없다 — 같은 자리는 ON CONFLICT DO UPDATE 이고, 갱신 트리거가 막아야 한다 (ADR-052 F6)."""
    s = support.store_with_rows(pg_dsn)
    try:
        row = s.conn.one(f"SELECT * FROM {table} ORDER BY id DESC LIMIT 1")
        cols = list(row.keys())
        before = s.conn.one(f"SELECT COUNT(*) AS c FROM {table}")["c"]
        with pytest.raises(s.conn.integrity_error, match="append-only"):
            s.conn.execute(f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))}) "
                           "ON CONFLICT (id) DO UPDATE SET id = excluded.id", [row[c] for c in cols])
        assert s.conn.one(f"SELECT COUNT(*) AS c FROM {table}")["c"] == before
        assert s.conn.one(f"SELECT * FROM {table} WHERE id = ?", (row["id"],)) == row
    finally:
        s.close()


def test_pg_web_app_serves_actions(pg_dsn, sandbox, monkeypatch):
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient
    from otai import api
    from otai.repo import Repo
    monkeypatch.setattr(api, "find_bundle", lambda *a, **k: None)
    monkeypatch.setattr(api, "ROOT", sandbox)
    repo = Repo(pg_dsn)
    assert repo.import_dir(sandbox / "fixtures/assets", support.AS_OF) == 12   # 넣은 수로 확인 — 읽지 못하는 파일이 있으면 import_dir 은 아무것도 넣지 않고 멈춘다 (F17 · F17b)
    repo.close()
    app = api.build_app(db=pg_dsn, advisory_paths=[sandbox / support.A1, sandbox / support.A2],
                        as_of=support.AS_OF, topology=sandbox / support.TOPOLOGY,
                        kev_path=sandbox / support.KEV)
    try:
        c = TestClient(app)
        assert c.get("/api/exposures").status_code == 200
        ctx = c.get("/api/context").json()
        assert (ctx["backend"], ctx["assets"]) == ("postgresql", 12)
        r = c.get("/api/actions")
        assert r.status_code == 200, r.text
        assert r.json()["scanned"]["findings"] == 11    # SQLite 골든(tests/golden/api/actions.json)과 같은 입력 → 같은 수
    finally:
        for key in ("repo", "store"):
            if api.CTX.get(key) is not None:
                api.CTX[key].close()


# ── 아래는 **실제 PostgreSQL** 에서만 볼 수 있는 것 — 트랜잭션 · 잠금 · 변경 횟수 (ADR-052 F15b · F15c · F44).
#    0.5단계에서는 서버 없이 흉내 연결로 문장의 순서만 봤다.
@pytest.fixture
def pg_private(pg_dsn):
    """이 테스트만 쓰는 스키마의 DSN. 표가 전부 그 안에 생기고 끝나면 스키마째 지운다 — 같은 DB 를 쓰는 다른 테스트
    (`test_pg_web_app_serves_actions` 는 자산이 정확히 12대여야 한다)와 섞이지 않고, 변경 횟수를 정확한 수로 볼 수 있다."""
    import psycopg
    schema = "t_" + uuid.uuid4().hex[:12]
    with psycopg.connect(pg_dsn, autocommit=True) as c:
        c.execute(f'CREATE SCHEMA "{schema}"')
    try:
        yield pg_dsn + ("&" if "?" in pg_dsn else "?") + "options=-csearch_path%3D" + schema
    finally:
        with psycopg.connect(pg_dsn, autocommit=True) as c:
            c.execute(f'DROP SCHEMA "{schema}" CASCADE')


def _pg_body(asset_id: str) -> dict:
    return {"asset_id": asset_id, "asset_type": "plc", "location": {"factory": "f1", "zone": "z1"}}


def _pg_ids(repo) -> list:
    return sorted(r["asset_id"] for r in repo.list())


def _pg_fresh(dsn: str) -> tuple:
    """다른 연결(다른 프로세스 · 다시 시작한 서버)이 보는 것 — (자산 id, 변경 횟수)."""
    from otai.repo import Repo
    other = Repo(dsn)
    try:
        return _pg_ids(other), other.changes
    finally:
        other.close()


def test_pg_control_a_statement_without_rows_reads_as_no_rows(pg_private):
    """행을 돌려주지 않는 문장을 `query` 로 보내면 빈 목록이다. psycopg 는 그런 문장의 `fetchall()` 에
    `ProgrammingError: the last operation didn't produce records` 를 낸다 — `Conn.query` 가 삼키던 예외의 원래 까닭이다."""
    from otai.db import Conn
    conn = Conn(pg_private)
    try:
        assert conn.query("CREATE TABLE t (a INTEGER)") == [] and conn.one("INSERT INTO t (a) VALUES (1)") is None
        assert [r["a"] for r in conn.query("SELECT a FROM t")] == [1]
    finally:
        conn.close()


def test_pg_a_read_that_fails_is_a_store_read_error(pg_private):
    """읽다가 난 DB 오류는 엔진과 무관하게 `StoreReadError` 하나다 — 웹이 그것을 '저장소를 읽지 못했습니다' 503 으로 답한다.
    PostgreSQL 에서는 오류가 문장을 보내는 순간 나서 삼켜지지 않았다(빈 목록이 되지 않았다) — 다만 종류가 드라이버의 것이라
    웹이 가려내지 못했다. 진짜 오류를 낸다: 다른 연결이 표를 지운다."""
    import psycopg
    from otai.repo import Repo
    r = Repo(pg_private)
    try:
        r.put(_pg_body("pg-a"), support.AS_OF)
        with psycopg.connect(pg_private, autocommit=True) as other:
            other.execute("DROP TABLE asset_row")
        seen = {}
        for name, read in (("list", r.list), ("count", r.count), ("body", lambda: r.body("pg-a"))):
            try:
                seen[name] = ("returned", read())
            except Exception as exc:                # noqa: BLE001
                seen[name] = (type(exc).__name__, "asset_row" in str(exc))
        assert seen == dict.fromkeys(("list", "count", "body"), ("StoreReadError", True)), seen
        assert r.changes == 1                       # 실패한 읽기 뒤에도 연결은 쓸 수 있다
    finally:
        r.close()


def test_pg_control_a_commit_that_fails_rolls_the_bundle_back_and_the_connection_goes_on(pg_private):
    """COMMIT 이 실패하는 묶음(미뤄 둔 제약이 COMMIT 때 걸린다)은 통째로 되돌려지고, 같은 연결의 다음 묶음은 그대로 들어간다.
    SQLite 쪽은 이 일을 `Conn` 이 직접 한다(ADR-052 F44) — PostgreSQL 은 서버가 되돌리고 psycopg 가 블록을 닫는다."""
    import psycopg
    from otai.repo import Repo
    r = Repo(pg_private)
    try:
        r.conn.script("CREATE TABLE deferred_t (k INTEGER, CONSTRAINT deferred_u UNIQUE (k) DEFERRABLE INITIALLY DEFERRED)")
        r.put(_pg_body("pg-seed"), support.AS_OF)
        with pytest.raises(psycopg.errors.UniqueViolation):
            with r.conn.atomic():
                r.put(_pg_body("pg-failed"), support.AS_OF)
                r.conn.execute("INSERT INTO deferred_t (k) VALUES (1)")
                r.conn.execute("INSERT INTO deferred_t (k) VALUES (1)")
                assert _pg_ids(r) == ["pg-failed", "pg-seed"]          # 묶음 안에서는 보인다 — 실패는 COMMIT 에서 난다
        assert (r.conn._depth, _pg_ids(r), r.changes) == (0, ["pg-seed"], 1)
        r.put(_pg_body("pg-next"), support.AS_OF)
        assert _pg_fresh(pg_private) == (["pg-next", "pg-seed"], 2)
    finally:
        r.close()


def test_pg_control_a_bundle_inside_a_bundle_is_one_transaction(pg_private):
    """묶음 안에서 연 묶음(`put` 안의 변경 횟수 · `import_dirs` 안의 `put`)은 바깥 묶음과 **한 트랜잭션**이다 — 바깥이
    실패하면 안쪽이 끝낸 것도 남지 않는다. 묶음 안의 문장 하나가 서버에서 실패해도(0 으로 나누기) 같다."""
    import psycopg
    from otai.repo import Repo
    r = Repo(pg_private)
    try:
        r.put(_pg_body("pg-seed"), support.AS_OF)
        with pytest.raises(RuntimeError, match="바깥"):
            with r.conn.atomic():
                r.put(_pg_body("pg-in-1"), support.AS_OF)
                r.put(_pg_body("pg-in-2"), support.AS_OF)
                raise RuntimeError("바깥 묶음의 실패")
        with pytest.raises(psycopg.errors.DivisionByZero):
            with r.conn.atomic():
                r.put(_pg_body("pg-in-3"), support.AS_OF)
                r.conn.execute("SELECT 1/0")
        assert _pg_fresh(pg_private) == (["pg-seed"], 1)
        with r.conn.atomic():
            r.put(_pg_body("pg-in-4"), support.AS_OF)
            r.delete("pg-seed")
        assert _pg_fresh(pg_private) == (["pg-in-4"], 3)
    finally:
        r.close()


def test_pg_control_a_writer_that_fails_inside_its_bundle_undoes_only_its_own_work(pg_private):
    """연결 하나를 두 스레드가 쓴다(웹의 요청 스레드들). A 는 자산 행을 보내고 변경 횟수를 올리기 직전에 서 있고, 그때 B 의
    쓰기가 묶음 안에서 **서버의 오류로** 실패한다. psycopg 연결은 문장 하나하나만 줄 세운다 — 잠금이 없으면 B 의 문장은 A 의
    트랜잭션 안으로 들어가고 B 의 실패가 A 의 것까지 되돌린다. 지금: B 는 A 가 끝날 때까지 기다리고, A 의 것만 남는다."""
    import threading
    from otai.repo import Repo
    r = Repo(pg_private)
    r.put(_pg_body("pg-seed"), support.AS_OF)
    at_hold, release, log, out = threading.Event(), threading.Event(), [], {}
    real = r.conn.execute

    def execute(sql, args=()):
        me = threading.current_thread().name
        log.append((me, " ".join(sql.split()[:3])))
        if "repo_change SET" in sql:
            if me == "pg-A" and not at_hold.is_set():
                at_hold.set()
                release.wait(20)
            if me == "pg-B":
                return real("SELECT 1/0")           # B: 자산 행을 보낸 뒤 묶음 안에서 서버가 오류를 낸다
        return real(sql, args)

    r.conn.execute = execute

    def write(name, asset_id):
        try:
            out[name] = "returned %s" % r.put(_pg_body(asset_id), support.AS_OF)
        except Exception as exc:                    # noqa: BLE001
            out[name] = "raised %s" % type(exc).__name__

    a = threading.Thread(target=write, args=("A", "pg-A"), name="pg-A", daemon=True)
    b = threading.Thread(target=write, args=("B", "pg-B"), name="pg-B", daemon=True)
    try:
        a.start()
        assert at_hold.wait(10), "A 가 묶음 한가운데에 오지 않았습니다"
        b.start()
        b.join(0.5)
        b_waited, b_touched = b.is_alive(), [what for who, what in log if who == "pg-B"]
        release.set()
        for t in (a, b):
            t.join(20)
        assert [t.name for t in (a, b) if t.is_alive()] == []
    finally:
        release.set()
        del r.conn.execute
        r.close()
    assert (b_waited, b_touched) == (True, [])
    assert out == {"A": "returned pg-A", "B": "raised DivisionByZero"}
    assert _pg_fresh(pg_private) == (["pg-A", "pg-seed"], 2)


@pytest.mark.parametrize("write", ["put", "delete"])
def test_pg_a_write_restores_a_missing_change_count_row(pg_private, write):
    """변경 횟수 행이 없어도 쓰기는 수를 올린다(되살린다) — 그리고 없는 행은 0 이 아니라 '읽지 못했다' 다 (ADR-052 F44)."""
    from otai.repo import Repo
    r = Repo(pg_private)
    try:
        r.put(_pg_body("pg-a"), support.AS_OF)
        with r.conn.atomic():
            r.conn.execute("DELETE FROM repo_change")
        try:
            missing = ("returned", r.changes)
        except Exception as exc:                    # noqa: BLE001
            missing = (type(exc).__name__, "변경 횟수" in str(exc))
        r.put(_pg_body("pg-b"), support.AS_OF) if write == "put" else r.delete("pg-a")
        first = r.conn.one("SELECT n FROM repo_change WHERE name = 'asset_row'")
        r.put(_pg_body("pg-c"), support.AS_OF)
        assert (missing, first and first["n"], _pg_fresh(pg_private)[1]) == (("StoreReadError", True), 1, 2)
    finally:
        r.close()


def _pg_seed_folder(tmp_path, *asset_ids):
    d = tmp_path / "seed"
    d.mkdir()
    for aid in asset_ids:
        (d / f"{aid}.json").write_text(json.dumps(_pg_body(aid)), encoding="utf-8")
    return d


def test_pg_seeding_a_folder_is_one_transaction_and_a_store_failure_is_not_an_input_error(pg_private, tmp_path):
    """`import_dirs` 의 넣기 전체가 PostgreSQL 에서도 **한 트랜잭션**이다 — 두 번째 파일에서 서버가 오류를 내면 첫 파일도 남지
    않고 변경 횟수도 그대로다. 그 실패는 입력 오류가 아니다(`SeedStoreError` · 원래 예외가 사슬로 남는다 — ADR-052 F46).
    깨끗한 폴더는 전부 들어가고 파일마다 한 번씩 센다."""
    import psycopg
    from otai.repo import Repo
    d = _pg_seed_folder(tmp_path, "pg-s1", "pg-s2", "pg-s3")
    r = Repo(pg_private)
    try:
        real, calls = r.put, []

        def put(body, as_of):
            calls.append(body["asset_id"])
            if len(calls) == 2:
                r.conn.execute("SELECT 1/0")        # 서버가 내는 오류 — 트랜잭션이 통째로 깨진다
            return real(body, as_of)

        r.put = put
        try:
            r.import_dirs([d], support.AS_OF)
            failed = None
        except Exception as exc:                    # noqa: BLE001
            failed = exc
        del r.put
        assert type(failed).__name__ == "SeedStoreError" and not isinstance(failed, ValueError), repr(failed)
        assert isinstance(failed.__cause__, psycopg.errors.DivisionByZero) and "pg-s2.json" in str(failed)
        assert _pg_fresh(pg_private) == ([], 0)
        assert r.import_dirs([d], support.AS_OF) == 3
        assert _pg_fresh(pg_private) == (["pg-s1", "pg-s2", "pg-s3"], 3)
    finally:
        r.close()


def test_pg_put_many_writes_the_audit_row_inside_the_bundle(pg_private):
    """웹의 적용(자산대장 · 프로젝트 파일)이 쓰는 길: 자산 여럿을 한 묶음으로 넣고, 감사 기록은 **다른 연결**(같은 DB)로 그 묶음을
    올리기 직전에 쓴다. 자산 저장소의 트랜잭션이 열려 있는 동안 감사 연결의 쓰기가 막히지 않고, 기록이나 저장이 실패하면
    자산이 하나도 남지 않는다."""
    import psycopg
    from otai.repo import Repo
    from otai.store import Store
    r, s = Repo(pg_private), Store(pg_private)
    try:
        put_many = getattr(r, "put_many", None)
        assert put_many is not None, "Repo.put_many 가 없습니다"

        def record(n):
            s.log("import_applied", as_of=support.AS_OF, actor="pg-test", detail={"created": n})

        def broken_record(n):
            raise RuntimeError("심은 감사 기록 실패")

        assert put_many([_pg_body("pg-m1"), _pg_body("pg-m2")], support.AS_OF, record=record) == 2
        with pytest.raises(RuntimeError, match="심은 감사 기록 실패"):
            put_many([_pg_body("pg-m3"), _pg_body("pg-m4")], support.AS_OF, record=broken_record)
        with pytest.raises(psycopg.errors.DivisionByZero):      # 자산을 보낸 뒤 그 트랜잭션 안에서 서버가 오류를 낸다
            put_many([_pg_body("pg-m5"), _pg_body("pg-m6")], support.AS_OF, record=lambda n: r.conn.execute("SELECT 1/0"))
    finally:
        events = [json.loads(e["detail_json"])["created"] for e in s.events("import_applied")]
        ids, count = _pg_fresh(pg_private)
        r.close()
        s.close()
    assert (ids, count, events) == (["pg-m1", "pg-m2"], 2, [2])


# ── F64 · PostgreSQL 의 TRUNCATE 는 행 단위 append-only 트리거를 건너뛴다 (알려진 결함 — ADR-052 '남은 알려진 결함')
def _pg_rows_after(dsn: str, table: str, statement: str) -> tuple:
    """표 다섯에 한 행씩 넣은 저장소에서 그 문장을 보낸다. (문장 전의 행 수, 뒤의 행 수, 거부한 오류의 이름 또는 None).
    거부되면 묶음이 되돌려진다 — 행 수는 묶음 밖에서 다시 센다."""
    s = support.store_with_rows(dsn)
    try:
        before = s.conn.one(f"SELECT COUNT(*) AS c FROM {table}")["c"]
        refused = None
        try:
            with s.conn.atomic():
                s.conn.execute(statement.format(t=table))
        except s.conn.driver_error as exc:
            refused = type(exc).__name__
        return before, s.conn.one(f"SELECT COUNT(*) AS c FROM {table}")["c"], refused
    finally:
        s.close()


@known_defect("F64")
@pytest.mark.parametrize("table", support.APPEND_ONLY)
def test_pg_append_only_tables_refuse_truncate(pg_private, table):
    """append-only 는 '행을 고치거나 지울 수 없다' 다. `TRUNCATE` 는 표의 행을 전부 지우는 문장이다 — 거부돼야 하고 행이 남아야 한다.
    지금: 옮겨 만든 트리거가 행 단위(`FOR EACH ROW` · UPDATE · DELETE)뿐이라 PostgreSQL 은 `TRUNCATE` 를 그대로 받아 표를 비운다
    (SQLite 에는 `TRUNCATE` 가 없다). `otai/` 는 `TRUNCATE` 를 보내지 않는다 — DB 에 직접 닿는 사람 · 도구의 길이다.
    (이 테스트만 쓰는 스키마에서 돈다 — 표가 비어도 다른 테스트의 행은 그대로다.)"""
    before, after, refused = _pg_rows_after(pg_private, table, "TRUNCATE {t} CASCADE")
    if before < 1:
        pytest.fail(f"전제 깨짐: {table} 에 넣어 둔 행이 없습니다")
    assert after == before and refused, (table, before, after, refused)


def test_pg_control_delete_is_refused_in_the_same_harness(pg_private):
    """대조군: 같은 방법으로 보낸 `DELETE` 는 다섯 표 모두 거부되고 행이 남는다 — 위 검사는 `TRUNCATE` 만의 구멍을 본다."""
    for table in support.APPEND_ONLY:
        before, after, refused = _pg_rows_after(pg_private, table, "DELETE FROM {t}")
        assert before >= 1 and after == before and refused, (table, before, after, refused)
