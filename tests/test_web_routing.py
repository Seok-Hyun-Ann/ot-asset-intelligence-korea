"""회귀: 서버를 켠 채 화면을 빌드해도 첫 화면이 '/ ↔ /ui/' 를 끝없이 돌지 않는다 (2026-12-01 발견)."""
import pytest

import support

FALLBACK = "<!doctype html><title>fallback-umd</title>"
BUILT = "<!doctype html><title>built-vite</title>"
REDIRECTS = (301, 302, 303, 307, 308)


@pytest.fixture
def web(sandbox, tmp_path, monkeypatch):
    from otai import api
    w = tmp_path / "web"
    w.mkdir()
    (w / "index.html").write_text(FALLBACK, encoding="utf-8")
    monkeypatch.setattr(api, "WEB", w)
    monkeypatch.setattr(api, "DIST", w / "dist")
    monkeypatch.setattr(api, "find_bundle", lambda *a, **k: None)
    monkeypatch.setattr(api, "ROOT", sandbox)
    return w


@pytest.fixture
def make_app(sandbox, tmp_path):
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient
    from otai import api

    def make():
        app = api.build_app(db=str(tmp_path / "otai.db"),
                            advisory_paths=[sandbox / support.A1, sandbox / support.A2],
                            as_of=support.AS_OF, topology=None, kev_path=sandbox / support.KEV)
        c = TestClient(app)
        assert c.get("/api/exposures").status_code == 200   # 백그라운드 판정이 끝난 뒤 연결을 닫게
        return c

    yield make
    for key in ("repo", "store"):
        if api.CTX.get(key) is not None:
            api.CTX[key].close()


def build_dist(web):
    (web / "dist" / "assets").mkdir(parents=True)
    (web / "dist" / "index.html").write_text(BUILT, encoding="utf-8")
    (web / "dist" / "assets" / "app.js").write_text("/*built*/", encoding="utf-8")


def walk(client, path, limit=5):
    seen = []
    for _ in range(limit):
        seen.append(path)
        r = client.get(path, follow_redirects=False)
        if r.status_code not in REDIRECTS:
            return r, seen
        path = r.headers["location"]
        assert path not in seen, "리디렉션 순환: " + " -> ".join(seen + [path])
    raise AssertionError("리디렉션이 끝나지 않습니다: " + " -> ".join(seen))


def test_no_dist_serves_fallback(web, make_app):
    c = make_app()
    r = c.get("/", follow_redirects=False)
    assert r.status_code == 200 and "fallback-umd" in r.text
    for path in ("/ui/", "/ui/assets/app.js"):
        r = c.get(path, follow_redirects=False)
        assert r.status_code == 307 and r.headers["location"] == "/"
    r, _ = walk(c, "/ui")
    assert r.status_code == 200 and "fallback-umd" in r.text


def test_dist_at_startup_serves_build(web, make_app):
    build_dist(web)
    c = make_app()
    r = c.get("/", follow_redirects=False)
    assert r.status_code == 307 and r.headers["location"] == "/ui/"
    r = c.get("/ui/", follow_redirects=False)
    assert r.status_code == 200 and "built-vite" in r.text
    r = c.get("/ui/assets/app.js", follow_redirects=False)
    assert r.status_code == 200 and r.text == "/*built*/"
    assert c.get("/ui/nope.js", follow_redirects=False).status_code == 404
    r = c.get("/legacy", follow_redirects=False)
    assert r.status_code == 200 and "fallback-umd" in r.text


def test_build_while_running_does_not_loop(web, make_app):
    c = make_app()
    assert "fallback-umd" in c.get("/", follow_redirects=False).text
    build_dist(web)
    r, hops = walk(c, "/")
    assert r.status_code == 200 and "built-vite" in r.text, hops
    r = c.get("/ui/", follow_redirects=False)
    assert r.status_code == 200 and "built-vite" in r.text
    r = c.get("/ui/assets/app.js", follow_redirects=False)
    assert r.status_code == 200 and r.text == "/*built*/"
