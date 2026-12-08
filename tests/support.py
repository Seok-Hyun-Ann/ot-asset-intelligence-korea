"""테스트 공용 도구 — 커밋된 입력만 쓰는 밀폐 작업 폴더, 같은 프로세스 CLI 실행, 출력 정규화.

pytest 가 tests/ 를 sys.path 에 넣으므로 테스트에서 `import support` 로 읽는다.
otai 는 함수 안에서만 import 한다 — conftest 의 '다른 clone' 검사가 먼저 돌게.
"""
from __future__ import annotations

import contextlib
import io
import json
import re
import shutil
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
AS_OF = "2026-09-11"

ASSET_IDS = (
    "melsec-iqr-eol-remote", "melsec-iqr-family-only", "melsec-iqr-fw48",
    "melsec-iqr-fw49", "melsec-iqr-fwunknown", "melsec-iqr-lowrisk",
    "melsec-iqr-partial", "melsec-iqr-patched", "melsec-iqr-r08pcpu",
    "melsec-iqr-stale", "plc-l2-014", "s7-1518-mfp-v316",
)
MELSEC_IDS = tuple(a for a in ASSET_IDS if a.startswith("melsec-"))

A1 = "data/csaf/cisa/2026/icsa-26-036-02.json"   # Mitsubishi MELSEC iQ-R — 자유 문자열 범위 '<=48'
A2 = "data/csaf/cisa/2026/icsa-26-071-04.json"   # Siemens 재게시 — vers: 범위 + model_numbers
KEV = "data/kev/2026.09.10/known_exploited_vulnerabilities.json"
TOPOLOGY = "fixtures/topology/purdue-62443-reference.json"
SITE = "fixtures/topology/site-fixtures.json"
CSV_SAMPLE = "fixtures/csv/assets-sample.csv"

# 커밋된 입력 전부 (`git ls-files data fixtures`, 2026-12-01). **디렉터리를 글롭하지 않는다** —
# fetch_advisories.py 를 돌린 트리에는 data/ 에 다른 권고문·KEV·ATT&CK 이 섞인다.
TRACKED = (
    A1, A2, KEV,
    "data/controls/kisa-2026-ics.json",
    "data/controls/nist-800-82r3-ot-overlay.json",
    *(f"fixtures/assets/{a}.json" for a in ASSET_IDS),
    CSV_SAMPLE,
    "fixtures/topology/4sics-geeklounge-2015.json",
    "fixtures/topology/4sics-zones.json",
    TOPOLOGY,
    SITE,
)

# 화면이 쓰는 GET API (골든·문구 검사가 함께 쓴다). 값은 예시 자산 12대 기준으로 실측했다.
API_GETS = [
    ("context", "/api/context"),
    ("assets", "/api/assets"),
    ("assets-q-melsec", "/api/assets?q=melsec&limit=3"),
    ("asset-fw48", "/api/assets/melsec-iqr-fw48"),
    ("asset-plc-l2-014", "/api/assets/plc-l2-014"),
    ("findings-fw48", "/api/assets/melsec-iqr-fw48/findings"),
    ("findings-fw48-security", "/api/assets/melsec-iqr-fw48/findings?lens=security"),
    ("findings-eol-remote", "/api/assets/melsec-iqr-eol-remote/findings"),
    ("mindmap-fw48", "/api/assets/melsec-iqr-fw48/mindmap"),
    ("vuln-036-02", "/api/vulnerabilities/ICSA-26-036-02"),
    ("vuln-071-04", "/api/vulnerabilities/ICSA-26-071-04"),
    ("exposures", "/api/exposures"),
    ("timeline-diff", "/api/timeline/diff?before=2026-02-01"),
    ("actions", "/api/actions"),
    ("actions-ops", "/api/actions?lens=ops"),
    ("attack-paths-fw48", "/api/graphs/attack-paths?asset_id=melsec-iqr-fw48"),
    ("attack-paths-plc-l2-014", "/api/graphs/attack-paths?asset_id=plc-l2-014"),
    ("evidence-compare", "/api/evidence/compare"),
    ("ops", "/api/ops"),
]

APPEND_ONLY = ("assertion", "decision", "event", "exception", "identity_link")
ABSENT = object()


def asset_path(asset_id: str) -> str:
    return f"fixtures/assets/{asset_id}.json"


def make_sandbox(root: Path) -> Path:
    """커밋된 입력만 같은 상대 경로로 복사한다. `empty/` 는 --data 자리(정책 자동 탐색 차단)."""
    for rel in TRACKED:
        src = REPO / rel
        if not src.is_file():
            raise FileNotFoundError(f"커밋된 입력이 없습니다: {rel}")
        dst = root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
    (root / "empty").mkdir(parents=True, exist_ok=True)
    return root


@dataclass
class CliResult:
    rc: object      # int, 또는 SystemExit("메시지") 의 메시지
    out: str
    err: str


def run_cli(*argv) -> CliResult:
    """`otai.cli.main` 을 같은 프로세스에서 부른다.

    main() 은 sys.stdout 에 `.buffer` 가 있으면 UTF-8 로 다시 감싼다. StringIO 에는 `.buffer` 가
    없어 감싸지 않으므로 pytest 캡처와 부딪히지 않는다 (capsys 로 받으면 두 번째 호출에서
    'I/O operation on closed file' 이 난다 — 2026-12-01 실측).
    """
    from otai import cli
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = cli.main([str(a) for a in argv])
        except SystemExit as exc:
            rc = exc.code
    return CliResult(rc, out.getvalue(), err.getvalue())


def norm_text(text: str) -> bytes:
    """줄바꿈만 LF 로."""
    return text.replace("\r\n", "\n").encode("utf-8")


def norm_paths(text: str) -> bytes:
    """경로를 되읊는 출력(report·render·topology·import·bundle): 구분자 \\ → / , 줄바꿈 LF."""
    return text.replace("\r\n", "\n").replace("\\", "/").encode("utf-8")


_SIZE = re.compile(r"\(\d+(?:\.\d+)?\s*(?:B|KB|MB)\)")


def mask_sizes(text: str) -> str:
    """'(32.2KB)' 같은 파일 크기 표기를 가린다 — xlsx·zip 크기는 압축 라이브러리 판에 따라 다를 수 있다."""
    return _SIZE.sub("(<size>)", text)


def fixed_keys(root: Path):
    """테스트 전용 Ed25519 키 (고정 시드 — 비밀이 아니다). keygen 은 무작위라 쓰지 않는다.

    `--key`·`--pub` 는 32바이트 원시 파일이고, 개인키 파일은 시드 그 자체다.
    """
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    keys = root / "keys"
    keys.mkdir(parents=True, exist_ok=True)
    seed = bytes(range(32))
    pub = ed25519.Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    (keys / "signing.key").write_bytes(seed)
    (keys / "signing.pub").write_bytes(pub)
    return keys / "signing.key", keys / "signing.pub"


def kev_file(base: Path, entries) -> Path:
    """합성 KEV 스냅샷을 쓴다. entries = [(CVE, dateAdded), ...]."""
    doc = {"title": "test", "catalogVersion": "2099.01.01",
           "dateReleased": "2099-01-01T00:00:00.0000Z", "count": len(entries),
           "vulnerabilities": [
               {"cveID": cve, "vendorProject": "test", "product": "test",
                "vulnerabilityName": "test", "dateAdded": added, "shortDescription": "",
                "requiredAction": "", "dueDate": "", "knownRansomwareCampaignUse": "Unknown",
                "notes": "", "cwes": []}
               for cve, added in entries]}
    p = base / "2099.01.01" / "known_exploited_vulnerabilities.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(doc), encoding="utf-8")
    return p


def load_body(rel: str) -> dict:
    return json.loads((REPO / rel).read_text(encoding="utf-8"))


def site_topology(tmp: Path, conduits_complete=ABSENT, *, drop_conduits: bool = False):
    """site-fixtures.json 의 conduits_complete 를 바꿔 자산대장 → 토폴로지를 만든다 (ADR-050).

    drop_conduits=True 는 구역 간 연결 목록을 비운다. 예시 프로파일에는 연결이 2개 적혀 있어서
    conduits_complete 를 참으로 줘도 12대 모두 '미상' 이 나온다 (2026-12-01 실측) — '아니오' 가
    나올 수 있는 조건을 만들어야 '아니오' 를 잘못 내는지 검사할 수 있다.
    """
    from otai.site import from_assets, load_site
    from otai.topology import load_topology
    doc = load_body(SITE)
    if conduits_complete is ABSENT:
        doc["site"].pop("conduits_complete", None)
    else:
        doc["site"]["conduits_complete"] = conduits_complete
    if drop_conduits:
        doc["conduits"] = []
    sp = tmp / "site.json"
    sp.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    topo_doc, _ = from_assets([load_body(asset_path(a)) for a in ASSET_IDS], load_site(sp))
    tp = tmp / "topology.json"
    tp.write_text(json.dumps(topo_doc, ensure_ascii=False), encoding="utf-8")
    return load_topology(tp)


def decide(asset_id: str, advisory: str = A1):
    """적용성 판정 (입력은 저장소 안 파일을 직접 가리킨다 — 자동 탐색 없음)."""
    from otai.applicability import decide_applicability
    from otai.csaf import load_advisory
    from otai.model import load_asset
    return decide_applicability(load_asset(REPO / asset_path(asset_id)),
                                load_advisory(REPO / advisory), AS_OF)


def priority_item(asset_id: str, with_topology: bool = False, kev=None, **kw):
    """A1(ICSA-26-036-02) 기준 행동 큐 항목. KEV 는 커밋된 스냅샷을 명시한다 (kev= 로 바꿀 수 있다)."""
    from otai.kev import load_kev
    from otai.model import load_asset
    from otai.priority import evaluate_priority
    from otai.topology import load_topology
    asset = load_asset(REPO / asset_path(asset_id))
    topo = load_topology(REPO / TOPOLOGY) if with_topology else None
    return evaluate_priority(decide(asset_id), asset, kev=kev if kev is not None else load_kev(REPO / KEV), topology=topo, **kw)


def store_with_rows(db_path: Path):
    """append-only 다섯 표에 정상 경로로 한 행씩 넣은 Store (SQLite 파일 또는 DSN)."""
    from otai.store import Store
    s = Store(str(db_path))
    s.append_assertion("t-a1", "firmware", "1.0", AS_OF)
    s.record(decide("melsec-iqr-fw48"))
    s.log("queue_rendered", as_of=AS_OF)   # 감사 행위는 store.ACTIONS 에 등록된 이름만 받는다 (실제로 큐를 그린 것은 아니다)
    s.grant_exception("t-a1", "ICSA-26-036-02", reason="test", approver="tester",
                      granted_as_of=AS_OF, expires_as_of="2026-12-31")
    s.merge_identity("t-a1", "t-a2", approver="tester", as_of=AS_OF, reason="test")
    return s
