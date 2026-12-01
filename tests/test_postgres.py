"""PostgreSQL 에서도 append-only 가 살아남는다 (ADR-027).

`OTAI_TEST_PG` 에 **버려도 되는** DB 의 DSN 을 주면 돈다 (CI 의 postgres 작업).
append-only 라 테스트가 남긴 행을 지울 수 없다 — 그래서 DB 이름에 'test' 가 있어야만 돈다.
"""
import os
import uuid

import pytest

import support

pytestmark = pytest.mark.pg
PG = os.environ.get("OTAI_TEST_PG", "")


@pytest.fixture
def pg_dsn():
    if not PG:
        pytest.skip("OTAI_TEST_PG 가 없어 PostgreSQL 테스트를 건너뜁니다")
    from otai.db import is_postgres
    assert is_postgres(PG), "OTAI_TEST_PG 는 postgresql:// DSN 이어야 합니다"
    dbname = PG.rsplit("/", 1)[-1].split("?", 1)[0]
    assert "test" in dbname, f"버려도 되는 DB 만 씁니다 (이름에 test): {dbname}"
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


def test_pg_web_app_serves_actions(pg_dsn, sandbox, monkeypatch):
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient
    from otai import api
    from otai.repo import Repo
    monkeypatch.setattr(api, "find_bundle", lambda *a, **k: None)
    monkeypatch.setattr(api, "ROOT", sandbox)
    repo = Repo(pg_dsn)
    repo.import_dir(sandbox / "fixtures/assets", support.AS_OF)
    repo.close()
    app = api.build_app(db=pg_dsn, advisory_paths=[sandbox / support.A1, sandbox / support.A2],
                        as_of=support.AS_OF, topology=sandbox / support.TOPOLOGY,
                        kev_path=sandbox / support.KEV)
    try:
        c = TestClient(app)
        assert c.get("/api/exposures").status_code == 200
        assert c.get("/api/context").json()["backend"] != "sqlite"
        assert c.get("/api/actions").status_code == 200
    finally:
        for key in ("repo", "store"):
            if api.CTX.get(key) is not None:
                api.CTX[key].close()
