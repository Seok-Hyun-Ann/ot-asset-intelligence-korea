from __future__ import annotations

import difflib
from pathlib import Path

import pytest

import support

GOLDEN = Path(__file__).resolve().parent / "golden"


def pytest_addoption(parser):
    parser.addoption(
        "--update-golden", action="store_true", default=False,
        help="tests/golden 의 기대 출력을 지금 결과로 다시 쓴다. 쓴 뒤 git diff 로 확인하고 "
             "커밋 메시지에 이유를 적는다.")


def pytest_sessionstart(session):
    """다른 clone 의 otai 를 가져오면 엉뚱한 코드를 검사한다 — 멈춘다."""
    import otai
    where = Path(otai.__file__).resolve().parents[1]
    if where != support.REPO:
        pytest.exit(f"다른 위치의 otai 를 가져왔습니다: {where}\n"
                    f"이 저장소({support.REPO})의 가상환경에서 `python -m pytest` 로 실행하세요.",
                    returncode=4)


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    """커밋된 입력만 담은 임시 작업 폴더로 cwd 를 옮긴다 — 자동 탐색이 다른 파일을 줍지 못한다."""
    root = support.make_sandbox(tmp_path / "w")
    monkeypatch.chdir(root)
    return root


@pytest.fixture
def golden(request):
    """golden(name, actual_bytes) — tests/golden/<name> 과 바이트 비교."""
    update = request.config.getoption("--update-golden")

    def check(name: str, actual: bytes) -> None:
        path = GOLDEN / name
        if update:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(actual)
            return
        if not path.exists():
            pytest.fail(f"골든 파일이 없습니다: tests/golden/{name} — "
                        "`python -m pytest --update-golden` 으로 만든 뒤 diff 를 확인해 커밋하세요")
        expected = path.read_bytes()
        if actual != expected:
            diff = "".join(difflib.unified_diff(
                expected.decode("utf-8", "replace").splitlines(True),
                actual.decode("utf-8", "replace").splitlines(True),
                fromfile=f"golden/{name}", tofile="지금 결과", n=2))
            pytest.fail(f"골든과 다릅니다: tests/golden/{name}\n{diff[:6000]}")
    return check


@pytest.fixture
def make_client(sandbox, tmp_path, monkeypatch):
    """커밋된 입력만으로 웹앱을 만든다. make(assets_dir=None, kev_path=None) — 기본은 fixtures/assets 12대 · 커밋된 KEV 스냅샷."""
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient
    from otai import api
    from otai.repo import Repo

    monkeypatch.setattr(api, "find_bundle", lambda *a, **k: None)   # ATT&CK 자동 탐색 끄기
    monkeypatch.setattr(api, "ROOT", sandbox)                       # 정책 자동 탐색 — data/policy 없음

    def make(assets_dir=None, kev_path=None):
        db = str(tmp_path / "otai.db")       # *.db 여야 감사 DB 가 otai-audit.db 로 따로 생긴다
        repo = Repo(db)
        repo.import_dir(assets_dir or sandbox / "fixtures/assets", support.AS_OF)
        repo.close()
        app = api.build_app(db=db, advisory_paths=[sandbox / support.A1, sandbox / support.A2],
                            as_of=support.AS_OF, topology=sandbox / support.TOPOLOGY,
                            kev_path=kev_path or sandbox / support.KEV)
        c = TestClient(app)
        ready = c.get("/api/exposures")                     # 백그라운드 판정이 끝날 때까지 기다린다
        if ready.status_code != 200:
            # assert 가 아니다 — strict xfail(raises=AssertionError)은 픽스처 준비 중의 AssertionError 도 '알려진 결함' 으로
            # 받아, 웹앱이 뜨지 못한 것을 xfailed 로 감춘다(F26 · F29 의 테스트가 이 픽스처를 쓴다).
            pytest.fail(f"전제 깨짐: 웹앱이 준비되지 않았습니다 — /api/exposures {ready.status_code} {ready.text[:200]}")
        return c

    yield make
    for key in ("repo", "store"):           # Windows 는 열린 SQLite 파일을 지우지 못한다
        if api.CTX.get(key) is not None:
            api.CTX[key].close()


@pytest.fixture
def client(make_client):
    return make_client()
