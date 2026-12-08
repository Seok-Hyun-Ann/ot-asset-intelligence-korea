"""지금 열린 알려진 결함 — **올바른 동작**을 검사한다. 지금 코드는 어기므로 strict xfail 이다.

F25~F40 가운데 남은 것(0.5단계를 마무리하며 찾았다)과 F53~F85(0.5단계를 실행 · 검토하며 찾아 2026-12-08 에 올렸다 — 파일의
뒤쪽)이다. 사용자 결정(2026-12-02)대로 다음 묶음(0.5b)에서 고친다 (ADR-052 '남은 알려진 결함'). PostgreSQL 에서만 볼 수 있는
F64 의 테스트는 test_postgres.py 에 있다.
고치면 그 테스트가 통과(XPASS)하고 strict 라서 실패로 알린다 → known_defect 표시와 known_defects.KNOWN_DEFECTS
항목을 같은 커밋에서 지우고, 테스트는 test_defect_regressions.py 로 옮겨 회귀 테스트로 남긴다.
결함마다 표시 없는 대조군을 둔다 — 검사가 공허하지 않다는 것을 지금 코드로 보인다.

전제가 깨진 경우(테스트가 엉뚱한 이유로 실패하는 경우)는 pytest.fail 로 알린다 —
xfail(raises=AssertionError) 에 걸리지 않아 '실패' 로 보인다.
"""
import ast
import csv
import io
import json
import re
from pathlib import Path

import pytest

import support
from known_defects import KNOWN_DEFECTS, known_defect
from support import A1, AS_OF, ASSET_IDS, KEV, REPO, TOPOLOGY, asset_path, run_cli
from otai.logic import Tri
# 회귀 테스트의 도구를 이름으로 빌려 쓴다 (test_* 는 가져오지 않는다 — 가져오면 여기서도 한 번 더 돈다)
from test_defect_regressions import (EOL, F47_SHAPES, FW48, FW49, SHORT, _approve, _decide_status,  # noqa: F401
                                     _f17b_folder, _f17b_stopped, _f17b_web_seed, _f18_load, _f18_reach, _f18_topology,
                                     _f23_legacy, _f23_state, _o9_one_line, _o9_process, _o9b_write, _real_copy,
                                     _stored_unreadable_row, _stuck_policy_dir, web)


def test_known_defect_registry_matches_markers():
    """표(KNOWN_DEFECTS)와 표시가 빠짐없이 맞는다 — tests/ 의 모든 파일에서 `known_defect("Fxx")` 호출을 찾는다
    (데코레이터든 `pytest.param(..., marks=...)` 든). 표에만 있고 테스트가 없는 항목은 여기서 실패한다.
    표에 없는 번호를 붙이면 이 테스트까지 오지 못한다 — 그 파일을 읽을 때 `known_defect` 가 표에서 사유를 찾다
    KeyError 로 수집을 멈춘다. 어느 쪽이든 실행 전체가 실패한다."""
    marked = set()
    for py in sorted(Path(__file__).parent.glob("*.py")):
        for node in ast.walk(ast.parse(py.read_text(encoding="utf-8"))):
            if (isinstance(node, ast.Call) and getattr(node.func, "id", None) == "known_defect" and node.args
                    and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
                marked.add(node.args[0].value)
    assert marked == set(KNOWN_DEFECTS)


def _adr_open_list() -> str:
    text = (REPO / "docs" / "DECISIONS.md").read_text(encoding="utf-8")
    start = text.index("### 남은 알려진 결함")
    return text[start:text.index("#### 테스트로 올리지 못한 열린 것", start)]


def test_the_documents_name_exactly_the_open_defects():
    """문서가 표와 어긋나지 않는다 — ADR-052 '남은 알려진 결함' 의 항목(`- **Fnn**`)이 표의 번호와 **같고**, 그 절 · README ·
    docs/VERIFICATION.md 가 말하는 열린 결함의 수가 표의 크기와 같다. 결함을 고쳐 표에서 지우면 문서도 같은 커밋에서 고친다
    (0.5단계의 문서는 '열린 결함 16개(F25~F40)' 라고 적은 채 그 뒤의 변화를 따라가지 못했다)."""
    section = _adr_open_list()
    assert set(re.findall(r"(?m)^- \*\*(F\d+)\*\*", section)) == set(KNOWN_DEFECTS)
    says = "열린 결함은 **%d개**" % len(KNOWN_DEFECTS)
    assert says in section, says
    for doc in ("README.md", "docs/VERIFICATION.md"):
        text = (REPO / doc).read_text(encoding="utf-8")
        assert "열린 결함은 %d개" % len(KNOWN_DEFECTS) in text.replace("*", ""), doc
        assert "16개" not in text and "이 표가 빈 뒤에" not in text, doc


STAGE_1_FALSE_SAFE = ("F53", "F55", "F56", "F57", "F58", "F59", "F85")


def test_the_stage_1_gate_names_the_false_safe_defects():
    """1단계를 시작하는 조건을 적는 곳마다 같은 조건을 적는다 — 거짓 안전 아홉 개(표의 일곱과 테스트로 올리지 못한 열린 것
    (가) 12 · 13)를 고친 뒤(2026-12-08 사용자 결정 — 그 전 조건은 '표가 비고 (가) 가 전부 닫힌 뒤' 였다). 표의 일곱은 표에
    아직 있어야 한다 — 고쳐서 표에서 지우면 이 문장들도 같은 커밋에서 고친다."""
    import known_defects
    assert set(STAGE_1_FALSE_SAFE) <= set(KNOWN_DEFECTS)
    for name, text in (("known_defects.py", known_defects.__doc__), ("ADR-052", _adr_open_list()),
                       ("README.md", (REPO / "README.md").read_text(encoding="utf-8")),
                       ("docs/VERIFICATION.md", (REPO / "docs/VERIFICATION.md").read_text(encoding="utf-8"))):
        flat = " ".join(text.replace("*", "").split())
        assert "1단계" in flat and "거짓 안전 아홉 개를 고친 뒤" in flat and "(가) 12 · 13" in flat, name
        assert all(fid in flat for fid in STAGE_1_FALSE_SAFE), name


def _script(sandbox: Path, path: Path, *argv) -> tuple:
    """scripts/ 의 스크립트 하나를 실제 프로세스로 돌린다(작업 폴더 = sandbox · 패키지 = 이 저장소). (종료 코드, 표준 출력, 표준 오류)."""
    import os
    import subprocess
    import sys
    env = {**os.environ, "PYTHONPATH": str(REPO), "PYTHONUTF8": "1"}
    p = subprocess.run([sys.executable, "-X", "utf8", str(path), *map(str, argv)], cwd=sandbox, env=env,
                       capture_output=True, timeout=300)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


# ── F25 · 우선순위 지문이 등급을 가르는 입력 일부를 담지 않는다 — 자산의 안전 중요도 · 수명주기 · 통신 정보 · 소스 충돌 신호
def _f25_item(body: dict, **kw):
    """A1 기준 행동 큐 항목 — 참조 토폴로지(topology= 로 바꿀 수 있다) · 기준 시점까지의 KEV. body 는 자산 본문(dict)."""
    from otai.applicability import decide_applicability
    from otai.csaf import load_advisory
    from otai.kev import load_kev
    from otai.model import asset_from_dict
    from otai.priority import evaluate_priority
    from otai.timeline import kev_at
    from otai.topology import load_topology
    asset = asset_from_dict(body)
    decision = decide_applicability(asset, load_advisory(REPO / A1), as_of=AS_OF)
    kw.setdefault("topology", load_topology(REPO / TOPOLOGY))
    return evaluate_priority(decision, asset, kev=kev_at(load_kev(REPO / KEV), AS_OF), **kw)


def _f25_grade(it) -> tuple:
    return it.bucket, tuple(it.fired_rules), it.floor_if_confirmed


def _f25_end_of_life():
    from otai.lifecycle import LifecycleView
    return LifecycleView(state="end_of_life", winner=None, claims=(), conflicting=False, reason="")


def _f25_set(*keys_and_value):
    """본문의 칸 하나를 바꾸는 함수 — _f25_set("operations", "safety_criticality", "low")."""
    *keys, value = keys_and_value

    def change(body):
        target = body
        for k in keys[:-1]:
            target = target.setdefault(k, {})
        target[keys[-1]] = value
    return change


F25_CHANGES = {
    # 이름 → (자산, 본문을 바꾸는 함수, evaluate_priority 에 더 주는 인자). 고치기 전 실측(스크래치): 지문 같음 · 등급 다름 —
    # fw48 [H02,H03] → [H02] · eol-remote P1 [H04] → P3 · fwunknown P3 → P? (둘) · fwunknown P3 → P1 [H05]
    "safety-criticality": (FW48, _f25_set("operations", "safety_criticality", "low"), {}),
    "network-services": (EOL, _f25_set("network", {"services": [{"protocol": "modbus_tcp", "port": 502, "role": "server",
                                                                  "encrypted": False}]}), {}),
    "lifecycle-status": ("melsec-iqr-fwunknown", _f25_set("lifecycle_status", "eol"), {}),
    "lifecycle-view": ("melsec-iqr-fwunknown", None, {"lifecycle": "end_of_life"}),
    "source-conflict": ("melsec-iqr-fwunknown", None, {"source_conflict": True}),
}


@known_defect("F25")
@pytest.mark.parametrize("change", sorted(F25_CHANGES))
def test_f25_an_input_that_moves_the_bucket_moves_the_priority_hash(change):
    """`priority_input_hash` 는 '이 등급이 어떤 입력에서 나왔나' 의 지문이다 — 등급을 바꾸는 입력이 바뀌면 지문도 바뀐다.
    지금: 우선순위 엔진이 읽는 자산의 칸(안전 중요도 · 수명주기 · 통신 정보)과 `source_conflict` · `lifecycle` 인자가 지문에 없다."""
    import copy
    asset_id, edit, extra = F25_CHANGES[change]
    base = support.load_body(asset_path(asset_id))
    body = copy.deepcopy(base)
    if edit:
        edit(body)
    if extra.get("lifecycle") == "end_of_life":
        extra = {**extra, "lifecycle": _f25_end_of_life()}
    before, after = _f25_item(base), _f25_item(body, **extra)
    if _f25_grade(before) == _f25_grade(after):
        pytest.fail(f"전제 깨짐: 바꿔도 등급이 같습니다 {_f25_grade(before)}")
    assert before.priority_input_hash != after.priority_input_hash, (change, _f25_grade(before), _f25_grade(after))


def test_f25_control_the_hash_already_follows_the_inputs_it_holds():
    """대조군: 같은 입력이면 같은 지문이고, 지문에 이미 든 입력(토폴로지)을 바꾸면 지문이 바뀐다 — 비교가 공허하지 않다."""
    body = support.load_body(asset_path(FW48))
    a, b, c = _f25_item(body), _f25_item(body), _f25_item(body, topology=None)
    assert a.priority_input_hash == b.priority_input_hash != c.priority_input_hash


# ── F26 · 웹의 행동 큐 · 자산별 판정이 우선순위 지문을 싣지 않는다 — 엔진의 판만 싣는다
def _f26_items(c, where: str) -> list:
    if where == "actions":
        return c.get("/api/actions").json()["items"]
    return c.get(f"/api/assets/{FW48}/findings").json()["findings"]


def _f26_has_hash(item) -> bool:
    return re.fullmatch(r"[0-9a-f]{64}", str(item.get("priority_input_hash", ""))) is not None


@known_defect("F26")
@pytest.mark.parametrize("where", ["actions", "findings"])
def test_f26_web_priority_items_carry_the_priority_hash(client, where):
    """웹의 우선순위 항목도 `queue --json` 처럼 등급 옆에 그 입력의 지문을 싣는다(칸 이름도 같다 — F19 의 규칙: 같은 것은 같은
    이름으로). 지금: 엔진의 판(`priority_engine_version`)과 적용성 지문(`input_hash`)만 싣고 우선순위 지문은 없다."""
    items = _f26_items(client, where)
    if not items or not all(i.get("priority_engine_version") for i in items):
        pytest.fail(f"전제 깨짐: 항목이 없거나 엔진의 판이 없습니다 ({len(items)}건)")
    assert [i.get("advisory_id") for i in items if not _f26_has_hash(i)] == []


def test_f26_control_the_command_line_queue_carries_the_priority_hash(sandbox):
    """대조군: 명령줄 `queue --json` 은 항목마다 지문을 싣는다 — 같은 검사가 통과한다."""
    r = run_cli("queue", "--assets", "fixtures/assets", "--advisory", A1, "--kev", KEV, "--topology", TOPOLOGY,
                "--as-of", AS_OF, "--data", "empty", "--json")
    items = json.loads(r.out)
    assert r.rc == 0 and items and all(_f26_has_hash(i) for i in items)


# ── F27 · 감사 기록이 명령줄 import · zeek 의 입력을 경로로만, controls 의 토폴로지를 있다/없다로만 적는다
def _sha256_of(path: Path) -> str:
    import hashlib
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _f27_zeek_logs(sandbox: Path) -> Path:
    """최소 Zeek 로그(JSON lines conn.log 세 줄) — 저장소에 견본 로그가 없어 만든다."""
    logs = sandbox / "zlogs"
    logs.mkdir()
    rows = [{"ts": 1757500000.0 + i, "id.orig_h": "10.0.0.1", "id.orig_p": 50000 + i, "id.resp_h": "10.0.0.2",
             "id.resp_p": 502, "proto": "tcp", "service": "modbus"} for i in range(3)]
    # 바이트로 쓴다 — write_text 는 Windows 에서 줄 끝을 CRLF 로 바꿔, 같은 로그의 지문이 OS 마다 달라진다
    (logs / "conn.log").write_bytes(("\n".join(json.dumps(r) for r in rows) + "\n").encode("utf-8"))
    return logs / "conn.log"


def _f27_import(sandbox: Path, *apply):
    return (["import", "--csv", support.CSV_SAMPLE, "--out", "out/assets", "--as-of", AS_OF, *apply],
            "import_applied" if apply else "import_dry_run", [_sha256_of(sandbox / support.CSV_SAMPLE)])


def _f27_zeek(sandbox: Path):
    return ["zeek", "--logs", "zlogs", "--as-of", AS_OF], "zeek_logs_read", [_sha256_of(_f27_zeek_logs(sandbox))]


def _f27_controls(sandbox: Path):
    from otai.topology import load_topology
    return (["controls", "--asset", asset_path(FW48), "--advisory", A1, "--topology", TOPOLOGY, "--as-of", AS_OF,
             "--data", "empty"], "controls_evidence_listed",
            [_sha256_of(sandbox / TOPOLOGY), load_topology(sandbox / TOPOLOGY).sha256])


F27_CASES = {
    # 이름 → 명령을 만드는 함수: (argv, 남아야 하는 감사 행위, 그 기록에 있어야 하는 지문 후보 — 하나면 된다)
    "import-dry-run": _f27_import,
    "import-apply": lambda sb: _f27_import(sb, "--apply"),
    "zeek": _f27_zeek,
    "controls-topology": _f27_controls,
}


def _f27_logged(sandbox: Path, make) -> tuple:
    """명령을 --store 와 함께 돌리고 (그 감사 행위의 기록 글자 — subject · detail · correlation_id, 있어야 하는 지문들) 을
    돌려준다. 지문을 어느 칸에 적을지는 고칠 때 정한다(번들 검증은 correlation_id 에 적는다) — 세 칸을 다 읽는다."""
    from otai.store import Store
    argv, action, digests = make(sandbox)
    r = run_cli(*argv, "--store", "audit.db")
    if r.rc != 0:
        pytest.fail(f"전제 깨짐: {argv[0]} 실패 rc={r.rc} {r.err[-200:]}")
    s = Store(str(sandbox / "audit.db"))
    try:
        rows = s.events(action)
    finally:
        s.close()
    if not rows:
        pytest.fail(f"전제 깨짐: 감사 기록에 {action} 이 없습니다")
    return " ".join("%s %s %s" % (e["subject"] or "", e["detail_json"], e["correlation_id"] or "") for e in rows), digests


@known_defect("F27")
@pytest.mark.parametrize("case", sorted(F27_CASES))
def test_f27_the_audit_record_names_the_input_by_its_content(sandbox, case):
    """감사 기록은 '무엇을 읽었나' 를 내용의 지문으로 적는다 — 캡처 · 사이트 프로파일 · 구역 선언 · 웹 가져오기처럼.
    지금: 명령줄 import 는 원본 경로만, zeek 는 로그 폴더 경로와 행 수만, controls 는 토폴로지를 true/false 로만 적는다.
    (지문은 파일 바이트의 sha256 이든 토폴로지 내용의 지문이든 하나면 된다 — 어느 쪽을 적을지는 고칠 때 정한다.)"""
    text, digests = _f27_logged(sandbox, F27_CASES[case])
    assert any(d in text for d in digests), text[:300]


def test_f27_control_the_topology_command_records_the_site_profile_digest(sandbox):
    """대조군: `topology --site` 의 감사 기록은 사이트 프로파일 파일의 sha256 을 적는다 — 같은 검사가 통과한다."""
    def make(sb):
        return (["topology", "--assets", "fixtures/assets", "--site", support.SITE, "--as-of", AS_OF,
                 "--out", "out/t.json"], "topology_built", [_sha256_of(sb / support.SITE)])
    text, digests = _f27_logged(sandbox, make)
    assert any(d in text for d in digests), text[:300]


# ── F28 · 보고서가 정책의 판을 '규칙 버전' 이라고 적고 규칙의 판(RULE_VERSION)은 싣지 않는다
def _f28_report(fmt: str) -> tuple:
    """`report` 를 그 형식으로 쓰고 (본문 글자 · 칸 목록) 을 돌려준다. 칸 목록은 표의 행마다 칸의 글자 — csv · xlsx 만."""
    r = run_cli("report", "--assets", "fixtures/assets", "--advisory", A1, "--kev", KEV, "--topology", TOPOLOGY,
                "--as-of", AS_OF, "--data", "empty", "--out", f"out/report.{fmt}")
    if r.rc != 0:
        pytest.fail(f"전제 깨짐: report 실패 rc={r.rc} {r.err[-200:]}")
    path = Path("out") / f"report.{fmt}"
    if fmt == "csv":
        rows = list(csv.reader(io.StringIO(path.read_text(encoding="utf-8-sig"))))
        return "\n".join(",".join(r) for r in rows), rows
    if fmt == "xlsx":
        from openpyxl import load_workbook
        wb = load_workbook(path)
        rows = [["" if v is None else str(v) for v in row] for ws in wb.worksheets for row in ws.iter_rows(values_only=True)]
        return "\n".join(" ".join(r) for r in rows), rows
    html = path.read_text(encoding="utf-8")
    return " ".join(re.sub(r"<[^>]+>", " ", html).split()), []


def _f28_policy_version() -> str:
    from otai.policy import DEFAULT_POLICY
    return DEFAULT_POLICY.version


def _f28_rule_label_holds_the_policy(text: str, rows: list, fmt: str) -> list:
    """'규칙' 이라는 이름표가 정책의 판을 가리키는 자리. csv 는 '규칙 버전' 열의 값, 나머지는 '규칙(버전) <정책 판>' 의 이웃 —
    사이의 공백 · 문장부호(`규칙: policy/…` · `규칙 버전 = policy/…`)는 무엇이든 같은 것으로 본다(부호만 바꿔 통과하지 못한다)."""
    pv = _f28_policy_version()
    if fmt == "csv":
        head = rows[0] if rows else []
        col = head.index("규칙 버전") if "규칙 버전" in head else None
        return [] if col is None else [r[col] for r in rows[1:] if len(r) > col and r[col] == pv]
    joined = " ".join(" ".join(r) for r in rows) if rows else text
    return re.findall(r"규칙(?:\s*버전)?[^0-9A-Za-z가-힣]{0,4}" + re.escape(pv), joined)


@known_defect("F28")
@pytest.mark.parametrize("fmt", ["html", "csv", "xlsx"])
def test_f28_the_report_carries_the_rule_version(sandbox, fmt):
    """보고서는 판정 카드를 만든 규칙의 판(`RULE_VERSION`)을 싣는다 — 감사인이 다시 돌려 맞춰 볼 때 필요하다. 지금: 어디에도 없다."""
    from otai.applicability import RULE_VERSION
    text, _rows = _f28_report(fmt)
    assert RULE_VERSION in text


@known_defect("F28")
@pytest.mark.parametrize("fmt", ["html", "csv", "xlsx"])
def test_f28_the_report_does_not_call_the_policy_version_the_rule_version(sandbox, fmt):
    """정책의 판(`policy/…`)은 정책의 판이라고 적는다 — 지금: 보고서 셋이 그 값을 '규칙 버전'(HTML 부제는 '규칙')이라고 적는다.
    `queue` 는 '정책=' · 정적 화면은 '정책' · 할 일 CSV 는 '정책 버전' 이라고 한다."""
    text, rows = _f28_report(fmt)
    if _f28_policy_version() not in text:
        pytest.fail("전제 깨짐: 보고서에 정책의 판이 없습니다")
    assert _f28_rule_label_holds_the_policy(text, rows, fmt) == []


@pytest.mark.parametrize("fmt", ["html", "csv", "xlsx"])
def test_f28_control_the_report_carries_the_engine_version(sandbox, fmt):
    """대조군: 보고서 셋은 우선순위 엔진의 판을 싣는다(F19) — 같은 읽기로 찾힌다."""
    from otai.priority import PRIORITY_ENGINE_VERSION
    assert PRIORITY_ENGINE_VERSION in _f28_report(fmt)[0]


# ── F29 · 우선순위 등급을 내는 출력 여섯이 엔진의 판을 싣지 않는다
def _f29_script(sandbox: Path, script: str, *argv) -> str:
    """scripts/ 의 스크립트를 실제 프로세스로 돌려 표준 출력을 받는다. demo.py 는 sandbox 로 복사해 돌린다 —
    저장소 루트 기준으로 out/demo 에 쓰는 스크립트라 작업 사본을 건드리지 않게."""
    import shutil
    path = REPO / "scripts" / script
    if script == "demo.py":
        (sandbox / "scripts").mkdir(exist_ok=True)
        path = Path(shutil.copy(path, sandbox / "scripts" / script))
    rc, out, err = _script(sandbox, path, *argv)
    if rc != 0:
        pytest.fail(f"전제 깨짐: {script} 실패 rc={rc} {err[-300:]}")
    return out


def _f29_seeded_db(tmp_path: Path, asset_ids=ASSET_IDS) -> Path:
    from otai.repo import Repo
    db = tmp_path / "inv.db"
    r = Repo(str(db))
    try:
        for a in asset_ids:
            r.put(support.load_body(asset_path(a)), AS_OF)
    finally:
        r.close()
    return db


def _f29_ask_server(monkeypatch) -> str:
    """`otai ask` 서버가 판정마다 돌려주는 본문(judge) — 펌웨어 48 의 MELSEC iQ-R 하나를 답으로 넣는다."""
    from otai import server
    from otai.csaf import load_advisory
    from otai.kev import load_kev
    from otai.timeline import kev_at
    monkeypatch.setitem(server.STATE, "advisories", [load_advisory(REPO / A1)])
    monkeypatch.setitem(server.STATE, "kev", kev_at(load_kev(REPO / KEV), AS_OF))
    monkeypatch.setitem(server.STATE, "as_of", AS_OF)
    asset = server.asset_from_json({"asset_id": "t-ask", "answers": {
        "asset_type": "PLC", "identity.vendor_raw": "Mitsubishi Electric", "identity.model_raw": "MELSEC iQ-R Series",
        "firmware": "48"}})
    out = server.judge(asset)
    if not out["judgments"] or not out["judgments"][0].get("bucket"):
        pytest.fail(f"전제 깨짐: ask 판정에 등급이 없습니다 {out['judgments'][:1]}")
    return json.dumps(out, ensure_ascii=False)


def _f29_text(output: str, sandbox: Path, tmp_path: Path, monkeypatch, make_client) -> str:
    if output == "mindmap":
        return make_client().get(f"/api/assets/{FW48}/mindmap").text
    if output == "decisions-preview":
        return make_client().post("/api/decisions/preview", json={}).text
    if output == "policy-preview":
        # 등급이 움직이는 후보(H04 하한 P0 — eol-remote 가 P1 → P0)여야 미리보기가 등급을 보인다
        (sandbox / "f29-candidate.json").write_text('{"hard_rule_floors": {"H04": "P0"}}', encoding="utf-8")
        r = run_cli("policy", "preview", "--candidate", "f29-candidate.json", "--assets", "fixtures/assets",
                    "--advisory", A1, "--topology", TOPOLOGY, "--as-of", AS_OF, "--data", "empty")
        if r.rc != 0:
            pytest.fail(f"전제 깨짐: policy preview 실패 {r.rc} {r.err[-200:]}")
        return r.out
    if output == "ask-server":
        return _f29_ask_server(monkeypatch)
    if output == "demo-script":
        return _f29_script(sandbox, "demo.py")
    return _f29_script(sandbox, "inventory.py", "--db", _f29_seeded_db(tmp_path), "--advisory", "data/csaf/cisa/2026")


F29_OUTPUTS = ["mindmap", "decisions-preview", "policy-preview", "ask-server", "demo-script", "inventory-script"]


@known_defect("F29")
@pytest.mark.parametrize("output", F29_OUTPUTS)
def test_f29_every_output_with_a_priority_bucket_names_the_engine_version(sandbox, tmp_path, monkeypatch, make_client,
                                                                           output):
    """등급을 내는 출력은 그 등급을 매긴 엔진의 판을 싣는다(F19 · F19b 의 규칙). 지금: 마인드맵(조치 잎) · 렌즈 비교 ·
    `policy preview` · `ask` 서버 · `scripts/demo.py` · `scripts/inventory.py` 에 없다."""
    from otai.priority import PRIORITY_ENGINE_VERSION
    text = _f29_text(output, sandbox, tmp_path, monkeypatch, make_client)
    if not re.search(r"P[0-4?]", text):
        pytest.fail(f"전제 깨짐: {output} 에 등급이 없습니다")
    assert PRIORITY_ENGINE_VERSION in text


def test_f29_control_the_web_action_queue_names_the_engine_version(client):
    """대조군: 웹 행동 큐(F19)는 판을 싣는다 — 같은 검사가 통과한다."""
    from otai.priority import PRIORITY_ENGINE_VERSION
    assert PRIORITY_ENGINE_VERSION in client.get("/api/actions").text


# ── F31 · 모양이 틀린 입력이 한 줄 입력 오류가 아니라 추적 출력으로 나온다 (토폴로지 · 자산 · 권고문 · KEV · 사이트 프로파일)
def _f31_doc(sandbox: Path, name: str, rel: str, change) -> str:
    doc = support.load_body(rel)
    change(doc)
    return _o9b_write(sandbox, name, doc)


def _f31_paths(topology: str):
    return ["paths", "--topology", topology, "--target", "cell-press", "--as-of", AS_OF, "--data", "empty"]


def _f31_decide(asset=asset_path(FW48), advisory=A1):
    return ["decide", "--asset", asset, "--advisory", advisory, "--as-of", AS_OF, "--data", "empty"]


F31_SHAPES = {
    # 이름 → (입력 파일을 만들고 명령을 돌려주는 함수, 그 한 줄이 말해야 하는 것 — 여럿이면 하나면 된다).
    # 고치기 전: KeyError · AttributeError · TypeError 추적 출력(16~22줄) · 종료 코드 1.
    # 자산은 파일 이름 **또는 자산 id** 다 — 자산을 읽는 함수(asset_from_dict)는 경로를 모르고, 같은 자리의 거부(F12 의 모르는
    # 확인 방법)가 자산 id 로 말한다. 고칠 때 어느 쪽을 고를지 테스트가 정하지 않는다. id 칸이 없는 자산은 그 칸 이름이다.
    "topology-node-without-node_id": (lambda sb: _f31_paths(_f31_doc(sb, "f31-t1.json", TOPOLOGY, lambda d: d["nodes"][0].pop("node_id"))), "f31-t1.json"),
    "topology-is-a-list": (lambda sb: _f31_paths(_o9b_write(sb, "f31-t2.json", "[]")), "f31-t2.json"),
    "topology-edge-requires-a-number": (lambda sb: _f31_paths(_f31_doc(sb, "f31-t3.json", TOPOLOGY, lambda d: d["edges"][0].__setitem__("requires", 5))), "f31-t3.json"),
    "asset-without-asset_id": (lambda sb: _f31_decide(asset=_f31_doc(sb, "f31-a1.json", asset_path(FW48), lambda d: d.pop("asset_id"))), ("f31-a1.json", "asset_id")),
    "asset-components-is-text": (lambda sb: _f31_decide(asset=_f31_doc(sb, "f31-a2.json", asset_path(FW48), lambda d: d.__setitem__("components", "x"))), ("f31-a2.json", FW48)),
    "advisory-without-document": (lambda sb: _f31_decide(advisory=_f31_doc(sb, "f31-v1.json", A1, lambda d: d.pop("document"))), "f31-v1.json"),
    "advisory-is-a-list": (lambda sb: _f31_decide(advisory=_o9b_write(sb, "f31-v2.json", "[]")), "f31-v2.json"),
    "kev-is-a-list": (lambda sb: ["queue", "--assets", "fixtures/assets", "--advisory", A1, "--kev", _o9b_write(sb, "f31-k1.json", "[]"),
                                  "--as-of", AS_OF, "--data", "empty"], "f31-k1.json"),
    "site-profile-is-a-list": (lambda sb: ["topology", "--assets", "fixtures/assets", "--site", _o9b_write(sb, "f31-s1.json", "[]"),
                                           "--as-of", AS_OF, "--out", "out/f31.json"], "f31-s1.json"),
}


def _f31_one_line(sandbox: Path, make, name) -> None:
    """입력 오류의 모양(O9): 표준 출력은 비고 · 표준 오류는 한 줄 · 종료 코드 1 · 그 줄이 파일(`name` 이 여럿이면 그 가운데 하나)을
    말하고 추적 출력이 아니다."""
    names = (name,) if isinstance(name, str) else tuple(name)
    rc, out, lines = _o9_one_line(sandbox, make)
    assert (rc, out, len(lines)) == (1, "", 1), (rc, out[:80], lines[-2:])
    assert any(n in lines[0] for n in names) and "Traceback" not in lines[0], lines[0]


@known_defect("F31")
@pytest.mark.parametrize("shape", sorted(F31_SHAPES))
def test_f31_an_input_of_the_wrong_shape_is_one_line_naming_the_file(sandbox, shape):
    """키가 없거나 · 목록 대신 글자이거나 · 최상위가 목록인 입력은 '받을 수 없는 입력' 이다 — O9 의 한 줄 · 종료 코드 1 로 파일을 말한다.
    지금: 읽는 코드가 넘어지며 파이썬 추적 출력이 나온다."""
    make, name = F31_SHAPES[shape]
    _f31_one_line(sandbox, make, name)


def test_f31_control_a_file_that_is_not_json_is_already_one_line(sandbox):
    """대조군: JSON 이 아닌 토폴로지는 이미 한 줄이다(safeio 의 거부) — 같은 검사가 통과한다."""
    _f31_one_line(sandbox, lambda sb: _f31_paths(_o9b_write(sb, "f31-bad.json", "{nope")), "f31-bad.json")


# ── F32 · 없는 입력 파일이 한 줄 입력 오류가 아니라 FileNotFoundError 추적 출력으로 나온다
F32_MISSING = {
    # 이름 → 없는 파일을 가리키는 명령. 고치기 전: FileNotFoundError 추적 출력(22~25줄) · 종료 코드 1
    "topology": _f31_paths("f32-missing.json"),
    "asset": _f31_decide(asset="f32-missing.json"),
    "advisory": _f31_decide(advisory="f32-missing.json"),
    "kev": ["queue", "--assets", "fixtures/assets", "--advisory", A1, "--kev", "f32-missing.json", "--as-of", AS_OF,
            "--data", "empty"],
    "site-profile": ["topology", "--assets", "fixtures/assets", "--site", "f32-missing.json", "--as-of", AS_OF,
                     "--out", "out/f32.json"],
}


@known_defect("F32")
@pytest.mark.parametrize("which", sorted(F32_MISSING))
def test_f32_a_missing_input_file_is_one_line_naming_the_file(sandbox, which):
    """없는 파일도 '받을 수 없는 입력' 이다(`otai --help` 의 종료 코드 1 · 이유 한 줄). 지금: FileNotFoundError 추적 출력이다."""
    _f31_one_line(sandbox, lambda sb: F32_MISSING[which], "f32-missing.json")


def test_f32_control_a_missing_advisory_for_sources_is_already_one_line(sandbox):
    """대조군: `sources` 는 없는 권고문 파일을 이미 추적 출력 없이 말한다 — 종료 코드 1 · 표준 출력 빈칸 · 첫 줄이 그 파일.
    (표준 오류는 두 줄이다 — 둘째 줄은 권고문을 받는 방법의 안내. '한 줄' 까지는 보지 않는다 · 그래서 `_f31_one_line` 을 쓰지 않는다.)"""
    rc, out, lines = _o9_one_line(sandbox, lambda sb: ["sources", "--advisory", "f32-missing.json"])
    assert rc == 1 and out == "" and lines and "f32-missing.json" in lines[0] and "Traceback" not in "".join(lines)


# ── F33 · 받을 수 없는 값을 말없이 받아 종료 코드 0 으로 지나간다
def _f33_observed_at_soon(sandbox: Path):
    """참조 토폴로지의 첫 엣지(internet → vpn-gw)의 근거에서 **관측 시각만** `"soon"` 으로 — 다른 근거 칸(method · confidence)은
    그대로 둔다. 엔진은 이 칸을 읽는다(`paths._freshness`): 날짜로 읽히지 않으면 말없이 '관측 시각 없음' 으로 치고 확신도만 깎는다."""
    return _f31_paths(_f31_doc(sandbox, "f33-soon.json", TOPOLOGY,
                               lambda d: d["edges"][0]["evidence"].__setitem__("observed_at", "soon")))


def _f33_advisory_without_tracking(sandbox: Path):
    return _f31_decide(advisory=_f31_doc(sandbox, "f33-no-tracking.json", A1, lambda d: d["document"].pop("tracking")))


def _f33_site_profile_without_site(sandbox: Path):
    return ["topology", "--assets", "fixtures/assets", "--site", _o9b_write(sandbox, "f33-no-site.json", "{}"),
            "--as-of", AS_OF, "--out", "out/f33.json"]


F33_SILENT = {
    # 이름 → (명령을 만드는 함수, 표준 오류의 **한 줄**이 말해야 하는 파일, 같은 줄에 있어야 하는 낱말 — 하나면 된다).
    # 고치기 전: 종료 코드 0 · 표준 오류 빈칸. 낱말은 그 줄이 '이 값' 을 말하는지 본다(칸 이름 · 값 · 우리말 이름).
    "edge-observed-at-soon": (_f33_observed_at_soon, "f33-soon.json", ("observed_at", "soon", "관측")),
    "advisory-without-tracking": (_f33_advisory_without_tracking, "f33-no-tracking.json", ("tracking", "날짜", "문서 id", "문서의 id")),
    "site-profile-without-site": (_f33_site_profile_without_site, "f33-no-site.json", ("site", "사이트")),
}


def _f33_edge_value_is_read(sandbox: Path) -> bool:
    """전제: `"soon"` 을 적은 그 칸을 엔진이 실제로 읽는다 — 멀쩡한 토폴로지와 표준 출력이 다르다(확신도가 달라진다).
    아무 코드도 읽지 않는 칸을 고르면 올바르게 고쳐도 이 테스트는 빨간 채로 남는다(처음 판이 그랬다 — `valid_from`)."""
    base = _o9_process(sandbox, *_f31_paths(TOPOLOGY))
    soon = _o9_process(sandbox, *_f33_observed_at_soon(sandbox))
    return base[0] == 0 and bool(base[1]) and soon[1] != base[1]


@known_defect("F33")
@pytest.mark.parametrize("case", sorted(F33_SILENT))
def test_f33_a_value_that_cannot_be_read_is_not_accepted_in_silence(sandbox, case):
    """읽을 수 없는 값을 말없이 받지 않는다 — 표준 오류에 그 값이나 파일을 말한다(추적 출력이 아니다). 멈출지 경고하고 갈지는
    고칠 때 정한다(`--as-of` 는 어느 명령이든 멈춘다 — ADR-052 F42 가 `paths --as-of banana` 갈래를 고쳤고 그 테스트는
    test_defect_regressions.py 에 있다). 지금: 종료 코드 0 · 표준 오류 빈칸으로 지나간다 — 엣지 근거의 `observed_at: "soon"` 은
    날짜가 아닌데 받고(관측 시각이 없는 것으로 친다), tracking 없는 권고문과 site 키 없는 프로파일도 받는다.
    표준 오류의 **같은 한 줄**이 그 파일과 그 값(칸)을 말해야 한다 — 다른 일로 파일 이름이 한 번 나오는 것으로는 통과하지 않는다."""
    make, culprit, words = F33_SILENT[case]
    if case == "edge-observed-at-soon" and not _f33_edge_value_is_read(sandbox):
        pytest.fail("전제 깨짐: 엣지 근거의 observed_at 을 바꿔도 paths 의 출력이 같습니다 — 엔진이 읽지 않는 칸입니다")
    rc, out, err = _o9_process(sandbox, *make(sandbox))
    lines = [ln for ln in err.splitlines() if ln.strip()]
    said = [ln for ln in lines if culprit in ln and any(w in ln.replace(culprit, "") for w in words)]
    assert said and "Traceback" not in err, (rc, lines[-2:])


def test_f33_control_decide_already_refuses_an_as_of_that_is_not_a_date(sandbox):
    """대조군: `decide --as-of banana` 는 이미 한 줄로 멈춘다(O9b) — 같은 검사가 통과한다."""
    rc, out, err = _o9_process(sandbox, "decide", "--asset", asset_path(FW48), "--advisory", A1, "--as-of", "banana",
                               "--data", "empty")
    lines = [ln for ln in err.splitlines() if ln.strip()]
    assert rc == 1 and lines and "banana" in lines[0] and "Traceback" not in err


# ── F34 · 웹 CSV 가져오기의 mapping 이 '열 이름 → 필드' 표가 아니면 400 이 아니라 500 이다
F34_MAPPINGS = {"text": "x", "list": [1], "number-value": {"a": 5}}


@known_defect("F34")
@pytest.mark.parametrize("shape", sorted(F34_MAPPINGS))
def test_f34_csv_import_refuses_a_mapping_that_is_not_a_column_table_with_a_400(web, shape):
    """`mapping` 은 `{열 이름: 필드 이름 또는 null}` 이다 — 아니면 이유와 함께 400 이고 웹은 그대로 선다(F23 의 문과 같다).
    지금: 500(그 요청만)."""
    c = web()
    r = c.post("/api/assets/import", json={"csv": "a,b\n1,2", "mapping": F34_MAPPINGS[shape]})
    assert r.status_code == 400 and "mapping" in r.text, (r.status_code, r.text[:200])
    assert _f23_state(c) == {"assets": 200, "context": 200, "actions": 200, "exposures": 200, "stored": 12}


def test_f34_control_a_column_table_mapping_is_read(web):
    """대조군: 표 모양의 mapping 은 받는다 — 빈 표 · null · 열 하나를 필드에 잇는 표."""
    c = web()
    got = [c.post("/api/assets/import", json={"csv": "a,b\n1,2", "mapping": m}).status_code
           for m in ({}, None, {"a": "asset_id"})]
    assert got == [200, 200, 200]


# ── F35 · README 가 실제 장비를 커밋된 예시 폴더에 쓰는 예시를 보인다 (project --apply --out fixtures/assets)
# `--out fixtures/assets` 의 다른 표기(`--out=…` · `./fixtures/assets` · 따옴표 · 끝의 `/`)도 같은 것이다. `fixtures/assets-scale`
# 같은 다른 폴더는 아니다.
F35_OUT_INTO_EXAMPLES = re.compile(r"""--out(?:\s+|=)["']?(?:\./)?fixtures/assets(?![\w-])""")


def test_f35_control_the_readme_pattern_reads_every_spelling_of_that_folder():
    """대조군: 그 정규식이 같은 폴더의 다른 표기를 다 잡고, 다른 폴더 · 읽기만 하는 인자는 잡지 않는다."""
    hit = ["--out fixtures/assets", "--out=fixtures/assets", "--out ./fixtures/assets", '--out "fixtures/assets"',
           "--out  fixtures/assets/", "--apply --out fixtures/assets  # 주석"]
    miss = ["--out fixtures/assets-scale", "--out out/assets", "--assets fixtures/assets", "--seed fixtures/assets",
            "--out fixtures/assets_2"]
    assert [s for s in hit if not F35_OUT_INTO_EXAMPLES.search(s)] == [] and [s for s in miss if F35_OUT_INTO_EXAMPLES.search(s)] == []


@known_defect("F35")
def test_f35_the_readme_does_not_write_real_equipment_into_the_committed_examples():
    """엔지니어링 프로젝트 파일 · 자산대장 · 질문 답에서 만든 자산은 실제 설비 정보다 — 커밋된 예시 폴더(`fixtures/assets`)가 아니라
    git 이 무시하는 자리에 쓴다(ADR-052 F24 의 결정). 지금: README 의 `project … --apply --out fixtures/assets` 예시."""
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    assert [ln.strip() for ln in readme.splitlines() if F35_OUT_INTO_EXAMPLES.search(ln)] == []


def test_f35_control_the_readme_already_sends_imports_and_ask_to_out_assets():
    """대조군: 자산대장 가져오기 예시와 `ask` 의 저장 자리는 이미 `out/assets` 다 — 같은 읽기가 찾는다."""
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    assert re.search(r"import --csv .*--out out/assets", readme) and "`out/assets/<id>.json`" in readme


# ── F38 · scripts/inventory.py 가 읽지 못하는 저장된 행을 실제 자산으로 세고, 판정 단계에서 추적 출력으로 멈춘다
F38_UNREAD_WORDS = ("읽지 못", "읽을 수 없", "읽지 않", "읽히지 않", "오류", "error")   # '읽지 못한 행' 이라고 말하는 낱말


def _f38_inventory(sandbox: Path, tmp_path: Path, *, unreadable: bool) -> tuple:
    """fw48(합성) 하나 — unreadable=True 면 읽지 못하는 행 x-legacy 를 더한 DB 로 inventory.py 를 돌린다. (rc, 표준 출력, 표준 오류).
    전제(깨지면 pytest.fail): 저장소의 목록이 fw48 은 그냥, x-legacy 는 `error` 를 달아 내놓는다 — 스크립트가 받는 것이 그 표시다."""
    from otai.repo import Repo
    db = tmp_path / "inv.db"
    r = Repo(str(db))
    try:
        r.put(support.load_body(asset_path(FW48)), AS_OF)
        if unreadable:
            _f23_legacy("components-is-a-string")(r)
        marked = {row["asset_id"]: bool(row.get("error")) for row in r.list()}
    finally:
        r.close()
    if marked != ({FW48: False, "x-legacy": True} if unreadable else {FW48: False}):
        pytest.fail(f"전제 깨짐: 저장소의 목록이 읽지 못하는 행을 표시하지 않습니다 {marked}")
    return _script(sandbox, REPO / "scripts" / "inventory.py", "--db", db, "--advisory", "data/csaf/cisa/2026")


@known_defect("F38")
def test_f38_inventory_reports_an_unreadable_row_as_unread_and_does_not_count_it_as_real(sandbox, tmp_path):
    """목록이 읽지 못하는 행(`error` 칸 — F23)을 실제 장비로 세지 않고, **읽지 못했다고** 그 행을 이름으로 말하고, 추적 출력으로
    멈추지 않는다. 지금: 그 행을 'L0 · 제조사 미상 · 펌웨어 미상' 인 장비처럼 적고 '실제 인벤토리 1개' 로 센 뒤, 판정 단계에서
    AttributeError 추적 출력으로 멈춘다. (이름이 나오는 것만으로는 모자라다 — 지금도 장비 목록에 이름은 나온다.)"""
    rc, out, err = _f38_inventory(sandbox, tmp_path, unreadable=True)
    if "등록된 자산" not in out:
        pytest.fail(f"전제 깨짐: inventory.py 가 자산 절까지 가지 못했습니다 rc={rc} {err[-300:]}")
    real = re.search(r"실제 인벤토리 (\d+)개", out)
    said = [ln.strip() for ln in (out + "\n" + err).splitlines() if "x-legacy" in ln and any(w in ln for w in F38_UNREAD_WORDS)]
    assert "Traceback" not in err and said, (rc, [ln for ln in out.splitlines() if "x-legacy" in ln], err[-300:])
    assert real is None or real.group(1) == "0", real.group(0)


def test_f38_control_inventory_runs_to_the_end_on_readable_rows(sandbox, tmp_path):
    """대조군: 읽을 수 있는 행만 있으면 끝까지 돌고 합성 자산을 실제 인벤토리로 세지 않는다."""
    rc, out, err = _f38_inventory(sandbox, tmp_path, unreadable=False)
    assert rc == 0 and "Traceback" not in err and "합성 자산 1개 / 실제 인벤토리 0개" in out and "한 줄 요약" in out, err[-300:]


# ── F39 · scripts/inventory.py 가 승인된 정책을 명령을 돌린 폴더의 ./data 가 아니라 저장소 루트의 data 에서 읽는다
def _f39_inventory(sandbox: Path, tmp_path: Path) -> str:
    """스크립트를 **다른 폴더**(패키지가 놓인 자리)에 두고 sandbox 에서 돌린다 — 그 폴더의 data 에는 정책이 없다.
    DB 에는 fw49 하나(기준 시점 17~22일 전 관측 — 신선도 10일이면 '정보 오래됨')."""
    import shutil
    home = tmp_path / "package-home" / "scripts"
    home.mkdir(parents=True)
    script = Path(shutil.copy(REPO / "scripts" / "inventory.py", home / "inventory.py"))
    from otai.repo import Repo
    db = tmp_path / "inv.db"
    r = Repo(str(db))
    try:
        r.put(support.load_body(asset_path(FW49)), AS_OF)
    finally:
        r.close()
    rc, out, err = _script(sandbox, script, "--db", db, "--advisory", "data/csaf/cisa/2026")
    if rc != 0:
        pytest.fail(f"전제 깨짐: inventory.py 실패 {rc} {err[-300:]}")
    return out


@known_defect("F39")
def test_f39_inventory_judges_with_the_policy_of_the_folder_it_runs_in(sandbox, tmp_path):
    """판정 명령은 --data 가 없으면 명령을 돌린 폴더의 `./data` 정책을 쓴다(F14c). 같은 폴더에서 돌린 inventory 도 같은 정책으로
    센다. 지금: 스크립트가 놓인 저장소 루트의 data 를 읽어, 같은 폴더의 `decide` 가 '정보 오래됨' 이라는 fw49 를 '비영향 확인' 으로 센다."""
    _approve(sandbox, "data", freshness_days=SHORT)
    if _decide_status() != (0, "stale"):
        pytest.fail(f"전제 깨짐: ./data 의 정책이 decide 에 닿지 않습니다 {_decide_status()}")
    out = _f39_inventory(sandbox, tmp_path)
    assert re.search(r"^\s*stale\b", out, re.M), out[-600:]


def test_f39_control_without_an_approved_policy_inventory_counts_fw49_as_fresh(sandbox, tmp_path):
    """대조군: 어디에도 승인된 정책이 없으면 fw49 는 '비영향 확인' 이고 'stale' 줄이 없다 — 위 검사가 정책을 가려낸다."""
    out = _f39_inventory(sandbox, tmp_path)
    assert re.search(r"^\s*not_affected_confirmed\b", out, re.M) and not re.search(r"^\s*stale\b", out, re.M), out[-600:]


# ── F40 · web --seed 에 자산 파일이 하나도 없는 폴더를 주면 '자산 0건' 으로 빈 저장소의 서버를 띄운다
@known_defect("F40")
def test_f40_seed_from_a_folder_with_no_asset_files_stops_and_names_it(sandbox, tmp_path, monkeypatch):
    """없는 폴더(F17b)와 같다 — 빈 행동 큐는 '할 일 없음' 으로 읽힌다. 자산 파일이 없는 폴더는 그 폴더를 말하고 멈춘다(빈 저장소로
    띄우려면 --seed 를 주지 않는다). 지금: '자산 0건' 이라고 말하고 띄운다.
    (F17b 의 대조군 `test_f17b_control_an_empty_folder_still_loads_nothing_and_says_so` 가 지금 동작을 적어 두었다 — 고칠 때 그 대조군을 뗀다.)"""
    (tmp_path / "f40-empty").mkdir()
    _f17b_stopped(_f17b_web_seed(sandbox, tmp_path, monkeypatch, tmp_path / "f40-empty"), "f40-empty")


def test_f40_control_a_folder_with_an_asset_file_seeds(sandbox, tmp_path, monkeypatch):
    """대조군: 자산 파일이 하나라도 있으면 넣고 띄운다."""
    d = _f17b_folder(tmp_path, "f40-one", a=("t-one", "plc"))
    rc, out, started, stored = _f17b_web_seed(sandbox, tmp_path, monkeypatch, d)
    assert (rc, started, stored) == (0, 1, {"t-one": "plc"}), (rc, out)


# ══ 0.5단계 뒤(post-B6)에 올린 것 — F53~ : 실행 중 찾은 것(X1~X21)과 검토가 남긴 것 (ADR-052 '남은 알려진 결함') ══
def _vex_advisory(folder: Path, name: str, *, second_cve_not_affected=False, only_cve_not_affected=False,
                  second_product=None) -> Path:
    """A1(MELSEC · `<=48` · 수정 버전 49) 을 고쳐 만든 합성 권고문.
    second_cve_not_affected — 둘째 CVE 가 같은 제품을 known_not_affected 로 선언한다(첫 CVE 는 known_affected 그대로).
    only_cve_not_affected — 하나뿐인 CVE 가 그 제품을 known_not_affected 로 선언한다(범위와 수정 버전의 글은 그대로).
    second_product — (제품 이름의 뒷부분, 범위): 같은 제품명 아래 둘째 제품 항목을 더한다(`… web server: <=20`)."""
    import copy
    doc = support.load_body(A1)
    first = doc["vulnerabilities"][0]
    if second_cve_not_affected:
        other = copy.deepcopy(first)
        other.update(cve="CVE-2099-0001", product_status={"known_not_affected": ["CSAFPID-0001"]}, remediations=[])
        doc["vulnerabilities"].append(other)
    if only_cve_not_affected:
        first["product_status"] = {"known_not_affected": ["CSAFPID-0001"]}
    if second_product:
        tail, rng = second_product
        branch = doc["product_tree"]["branches"][0]["branches"][0]
        twin = copy.deepcopy(branch["branches"][0])
        twin["name"] = rng
        twin["product"] = {"name": "Mitsubishi Electric MELSEC iQ-R Series R08/16/32/120PCPU %s: %s" % (tail, rng),
                           "product_id": "CSAFPID-0002"}
        branch["branches"].append(twin)
        first["product_status"]["known_affected"].append("CSAFPID-0002")
    path = folder / name
    path.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    return path


def _decide_body(body: dict, advisory_path: Path):
    from otai.applicability import decide_applicability
    from otai.csaf import load_advisory
    from otai.model import asset_from_dict
    return decide_applicability(asset_from_dict(body), load_advisory(advisory_path), AS_OF)


def _fw_body(version: str) -> dict:
    body = support.load_body(asset_path(FW49))
    body["components"][0]["version"] = {"raw": version}
    return body


# ── F53 · (거짓 안전) 한 CVE 의 known_not_affected 선언이 같은 권고문의 다른 CVE 의 영향 범위를 이긴다
@known_defect("F53")
def test_f53_a_not_affected_declaration_for_one_cve_does_not_clear_another_cve(tmp_path):
    """권고문에 CVE 가 둘이다 — 첫째는 이 제품의 `<=48` 을 known_affected 로, 둘째는 같은 제품을 known_not_affected 로 선언한다.
    버전 48 인 장비는 첫째 CVE 의 영향 범위 **안**이다. 그러면 이 (자산, 권고문) 의 판정은 '비영향 확인' 일 수 없다.
    지금: `_vex_status` 가 권고문의 모든 CVE 의 상태를 합쳐, 둘째 CVE 의 선언 하나로 '비영향 확인' 이 된다 — 같은 카드가
    "버전 48 가 영향 범위 <=48 에 포함됩니다" 라고 말하면서."""
    adv = _vex_advisory(tmp_path, "f53.json", second_cve_not_affected=True)
    alone = _decide_body(_fw_body("48"), REPO / A1)
    if alone.status != "affected_confirmed":
        pytest.fail(f"전제 깨짐: 원래 권고문에서 버전 48 은 '적용 확인' 이어야 합니다 {alone.status}")
    d = _decide_body(_fw_body("48"), adv)
    assert d.status != "not_affected_confirmed", (d.status, d.decisive_conditions)


def test_f53_control_a_declaration_for_the_only_cve_still_confirms_not_affected(tmp_path):
    """대조군: 하나뿐인 CVE 가 그 제품을 known_not_affected 로 선언하면 '비영향 확인' 이다 — 선언을 읽는 길은 살아 있다."""
    adv = _vex_advisory(tmp_path, "f53-control.json", only_cve_not_affected=True)
    d = _decide_body(_fw_body("49"), adv)
    assert d.status == "not_affected_confirmed" and any("known_not_affected" in c for c in d.decisive_conditions)


# ── F54 · '비영향 확인' 카드가 "비영향 확인으로 쓰지 않습니다" 라는 문장 · 빠진 칸 · 질문을 그대로 싣는다
@known_defect("F54")
def test_f54_a_not_affected_card_does_not_carry_the_gap_text_that_denies_it(tmp_path):
    """제품이 known_not_affected 로 선언돼 있고 버전(48.1)이 영향 범위 끝(48)과 수정 버전(49) 사이다. 판정을 '비영향 확인' 으로 내려면
    그 카드에 '확인하지 못한 칸'(`fields.missing`)과 다음 질문이 남아 있으면 안 된다 — 카드가 스스로 어긋난다. (선언이 이기는지
    틈이 이기는지는 고칠 때 정한다 — 틈이 이겨 '정보 부족' 이 되면 그 글이 남는 것이 옳다.)
    지금: 상태는 '비영향 확인' 인데 "말하지 않은 것을 '비영향 확인' 으로 쓰지 않습니다" · 빠진 칸 · 질문이 그대로다."""
    adv = _vex_advisory(tmp_path, "f54.json", only_cve_not_affected=True)
    d = _decide_body(_fw_body("48.1"), adv)
    if not any("사이" in m for m in _decide_body(_fw_body("48.1"), REPO / A1).fields["missing"]):
        pytest.fail("전제 깨짐: 원래 권고문에서 48.1 은 범위 끝과 수정 버전 사이여야 합니다")
    contradicts = d.status == "not_affected_confirmed" and (d.fields["missing"] or d.next_best_question)
    assert not contradicts, (d.status, d.fields["missing"], d.next_best_question)


def test_f54_control_outside_the_gap_the_not_affected_card_is_clean(tmp_path):
    """대조군: 수정 버전 이상(49)이면 같은 선언의 카드에 빠진 칸도 질문도 없다."""
    adv = _vex_advisory(tmp_path, "f54-control.json", only_cve_not_affected=True)
    d = _decide_body(_fw_body("49"), adv)
    assert (d.status, d.fields["missing"], d.next_best_question) == ("not_affected_confirmed", [], None)


# ── F55 · (거짓 안전) 안전 중요도를 모르는 노드를 H02 가 '안전 중요 자산이 아니다' 로 읽는다
def _f55_queue(sandbox: Path, criticality) -> dict:
    """E(진입점) → T(자산 fw48) 한 홉 · 관측 · 제어 쓰기 근거 있음. T 의 `safety_criticality` 만 바꿔 `queue --json` 의 항목을 낸다.
    criticality 가 ABSENT 면 그 칸을 적지 않는다."""
    path = _f18_topology(sandbox, [("E", "T")], name="f55.json")
    doc = json.loads(path.read_text(encoding="utf-8"))
    for n in doc["nodes"]:
        if n["node_id"] == "T":
            n.pop("safety_criticality", None)
            if criticality is not support.ABSENT:
                n["safety_criticality"] = criticality
    path.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    r = run_cli("queue", "--assets", asset_path(FW48), "--advisory", A1, "--kev", KEV, "--topology", "f55.json",
                "--as-of", AS_OF, "--data", "empty", "--json")
    if r.rc != 0:
        pytest.fail(f"전제 깨짐: queue 실패 rc={r.rc} {r.err[-300:]}")
    [item] = json.loads(r.out)
    return item


def _f55_h02(item: dict) -> str:
    if "H02" in item["fired_rules"]:
        return "fired"
    return "held" if "H02" in [p["rule_id"] for p in item["pending_escalations"]] else "off"


@known_defect("F55")
@pytest.mark.parametrize("criticality", [support.ABSENT, None, "unknown", "medium"],
                         ids=["not-written", "null", "unknown", "medium"])
def test_f55_a_node_whose_criticality_is_not_known_does_not_switch_h02_off(sandbox, criticality):
    """H02(무인증 원격 쓰기가 중요 자산에 도달)의 전제 '중요 자산' 은 노드의 안전 중요도에서 온다. 그 칸을 **적지 않았거나**
    `null` · `"unknown"` 이면 모르는 것이다 — 모르는 것은 '아니오' 가 아니다(불변 규칙: 미상을 거짓으로 접지 않는다). H02 는
    발화하거나 보류('확정 시 P0')여야 하고, 말없이 꺼지면 안 된다. `"medium"` 은 자산 쪽 전제(`_safety_impact`)가 이미
    '판단 보류' 로 읽는 값이다 — 같은 값을 노드 쪽만 '아니오' 로 읽는다.
    지금: `priority._reaches_critical` 이 `"high"` 가 아닌 것을 전부 "이 자산은 안전 중요 자산이 아닙니다"(FALSE)로 읽어 H02 가 꺼진다.
    (고치면 `test_f41_control_a_device_not_declared_critical_does_not_get_h02[…-not-mentioned]` 가 실패한다 — 그 대조군은 지금의
    동작을 적어 둔 것이다. 그때 그 두 매개변수의 기대를 '보류' 로 고쳐 쓴다. `declared-not-critical` 쪽은 그대로다.)"""
    if _f55_h02(_f55_queue(sandbox, "high")) != "fired":
        pytest.fail("전제 깨짐: 안전 중요('high')로 적으면 H02 가 발화해야 합니다")
    item = _f55_queue(sandbox, criticality)
    assert _f55_h02(item) != "off", (item["bucket"], item["fired_rules"], item["pending_escalations"])


@pytest.mark.parametrize("criticality", ["low", "none"])
def test_f55_control_a_node_declared_not_critical_switches_h02_off(sandbox, criticality):
    """대조군: '중요하지 않다' 고 **적은** 노드에서는 H02 가 서지도 보류되지도 않는다 — 위 검사는 적은 것과 모르는 것을 가른다."""
    assert _f55_h02(_f55_queue(sandbox, criticality)) == "off"


# ── F56 · (거짓 안전) 사이트 프로파일의 구역에 is_critical 을 적지 않으면 그 구역의 장비가 '안전 중요 아님(low)' 으로 적힌다
def _f56_site_nodes(tmp_path: Path, edit) -> dict:
    """예시 사이트 프로파일의 구역 선언을 edit(zone) 로 고친 뒤 자산대장 → 토폴로지를 만든다. {node_id: safety_criticality}.
    자산은 안전 중요도를 적지 않은 것으로 맞춘다 — 구역의 값만 남는다."""
    from otai.site import from_assets, load_site
    doc = support.load_body(support.SITE)
    for z in doc["zones"]:
        edit(z)
    sp = tmp_path / "f56-site.json"
    sp.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    bodies = [support.load_body(asset_path(a)) for a in ASSET_IDS]
    for b in bodies:
        (b.get("operations") or {}).pop("safety_criticality", None)
    topo_doc, _ = from_assets(bodies, load_site(sp))
    return {n["node_id"]: n.get("safety_criticality") for n in topo_doc["nodes"] if n.get("asset_id")}


@known_defect("F56")
def test_f56_a_zone_without_is_critical_does_not_make_its_devices_known_low(tmp_path):
    """구역 선언에 `is_critical` 칸이 **없으면** 그 구역의 안전 중요도는 적지 않은 것이다("빈칸은 미확인"). 그 구역의 장비 노드에
    `"low"`(중요하지 않다고 **안다**)를 적으면 안 된다 — H02 가 그 장비에서 말없이 꺼진다.
    지금: `site.load_site` 가 없는 칸을 `false` 로 읽고 `from_assets` 가 `"low"` 로 적는다."""
    nodes = _f56_site_nodes(tmp_path, lambda z: z.pop("is_critical", None))
    if not nodes:
        pytest.fail("전제 깨짐: 자산 노드가 하나도 만들어지지 않았습니다")
    assert [n for n, sc in sorted(nodes.items()) if sc in ("low", "none")] == [], nodes


def test_f56_control_a_zone_that_says_true_or_false_is_written_as_said(tmp_path):
    """대조군: `is_critical` 을 적으면 적은 대로다 — true 는 high, false 는 low."""
    high = _f56_site_nodes(tmp_path, lambda z: z.update(is_critical=True))
    low = _f56_site_nodes(tmp_path, lambda z: z.update(is_critical=False))
    assert high and set(high.values()) == {"high"} and set(low.values()) == {"low"}, (high, low)


# ── F57 · (거짓 안전) 일치한 제품마다 다른 부품을 견주는데 '확정 근거로 쓸 수 있는가' 는 그 가운데 한 부품만 본다
def _f57_decide(tmp_path: Path, **web_server):
    """권고문: 같은 제품명 아래 제품 항목 둘 — 펌웨어 `<=48` · 웹 서버 `<=20`. 자산: 펌웨어 49(직접 확인 · 범위 밖) + 웹 서버 부품.
    웹 서버 부품의 칸을 web_server 로 준다."""
    adv = _vex_advisory(tmp_path, "f57.json", second_product=("web server", "<=20"))
    body = _fw_body("49")
    part = {"type": "web_server", "version": {"raw": "21"}, "method": "manual", "observed_at": "2026-08-20T09:00:00Z",
            "evidence_id": "ev-f57"}
    part.update(web_server)
    body["components"].append(part)
    return _decide_body(body, adv)


F57_NOT_OBSERVED = {
    # 웹 서버 부품의 버전 21 은 범위 밖이지만 확정 근거가 아니다 — 실제 장비는 20 이하(영향 범위 안)일 수 있다
    "set-in-a-project-file": {"method": "project"},
    "method-left-empty": {"method": None},
    "observed-long-ago": {"observed_at": "2020-01-01T00:00:00Z"},
}


@known_defect("F57")
@pytest.mark.parametrize("case", sorted(F57_NOT_OBSERVED))
def test_f57_a_claimed_or_stale_version_of_another_matched_part_does_not_confirm_not_affected(tmp_path, case):
    """'비영향 확인' 은 **견준 부품 전부**가 관측값이고 신선할 때만 낸다(F7 · F12 · 신선도). 권고문의 제품 둘이 서로 다른 부품을
    가리키면 두 부품의 버전이 다 판정에 들어간다 — 그 가운데 하나가 설정값이거나(`project`) 확인 방법이 비었거나 오래됐으면
    확정할 수 없다.
    지금: `is_claimed` 와 신선도 검사가 `deciding`(비교가 모두 '아니오' 일 때는 첫 제품의 부품) 하나만 본다 — 웹 서버 부품의
    버전이 설정값이어도 '비영향 확인' 이다."""
    d = _f57_decide(tmp_path, **F57_NOT_OBSERVED[case])
    if "<=20" not in str(d.evidence.get("raw_expression")):
        pytest.fail(f"전제 깨짐: 웹 서버 제품이 견주어지지 않았습니다 {d.evidence.get('raw_expression')}")
    assert d.status != "not_affected_confirmed", (d.status, d.decisive_conditions)


def test_f57_control_two_observed_fresh_parts_outside_their_ranges_confirm_not_affected(tmp_path):
    """대조군: 두 부품이 다 직접 확인한 신선한 값이고 둘 다 범위 밖이면 '비영향 확인' 이다. 웹 서버가 범위 안(20)이면 '적용 확인' 이다
    — 둘째 제품의 범위가 정말 견주어진다."""
    assert _f57_decide(tmp_path).status == "not_affected_confirmed"
    assert _f57_decide(tmp_path, version={"raw": "20"}).status == "affected_confirmed"


# ── F58 · (거짓 안전 쪽) 현재 정책의 policy.json 이 없으면 말없이 기본 정책으로 판정한다
def _policy_decide(sandbox: Path, data: str):
    """`decide` 로 fw49(신선도 10일이면 '정보 오래됨' · 기본 365일이면 '비영향 확인')를 판정한다. (종료 코드, 상태 또는 None, 표준 오류)."""
    rc, out, err = _o9_process(sandbox, "decide", "--asset", asset_path(FW49), "--advisory", A1, "--as-of", AS_OF, "--json",
                               "--data", data)
    return rc, (json.loads(out)["status"] if rc == 0 and out.strip() else None), err


def _strict_policy(sandbox: Path, data: str = "pol") -> str:
    """신선도 10일 정책을 승인해 둔다 — 그 정책이 닿는 것을 확인하고 정책 id 를 돌려준다."""
    _approve(sandbox, data, freshness_days=SHORT)
    rc, status, err = _policy_decide(sandbox, data)
    if (rc, status) != (0, "stale"):
        pytest.fail(f"전제 깨짐: 승인한 정책이 decide 에 닿지 않습니다 {(rc, status)} {err[-200:]}")
    return (sandbox / data / "policy" / "current").read_text(encoding="utf-8").strip()


@known_defect("F58")
def test_f58_a_current_policy_whose_file_is_gone_is_not_replaced_by_the_default_in_silence(sandbox):
    """`current` 가 가리키는 정책의 `policy.json` 이 없다(지워졌거나 옮기다 빠졌다). 승인된 정책을 **읽지 못한 것**이다 — 멈추거나,
    적어도 그 정책을 못 읽어 기본 정책을 쓴다고 말해야 한다(`active_policy` 의 원칙: 조용히 쓰지도 조용히 기본값으로 바꾸지도 않는다).
    지금: 종료 코드 0 · 표준 오류 빈칸 · 기본 정책(365일)으로 판정해 '정보 오래됨' 이 '비영향 확인' 이 된다."""
    cur = _strict_policy(sandbox)
    (sandbox / "pol" / "policy" / cur / "policy.json").unlink()
    rc, status, err = _policy_decide(sandbox, "pol")
    assert rc != 0 or cur in err, (rc, status, err[-200:])


def test_f58_control_with_nothing_approved_the_default_policy_is_used(sandbox):
    """대조군: 승인된 것이 아예 없는 폴더(`current` 없음)에서는 기본 정책이다 — 그것은 약속된 동작이다."""
    assert _policy_decide(sandbox, "empty")[:2] == (0, "not_affected_confirmed")


# ── F59 · (거짓 안전 쪽) 적어 준 --data 가 없는 폴더이거나 정책 자리를 읽을 수 없으면 말없이 기본 정책으로 판정한다
def _f59_typo(sandbox: Path) -> str:
    _strict_policy(sandbox)
    return "pol-typo"                               # 승인은 pol 에 했고 명령에는 없는 폴더를 적었다


def _f59_policy_is_a_file(sandbox: Path) -> str:
    (sandbox / "polfile").mkdir()
    (sandbox / "polfile" / "policy").write_text("폴더가 있어야 할 자리의 파일", encoding="utf-8")
    return "polfile"


F59_PLACES = {"folder-that-does-not-exist": _f59_typo, "policy-place-is-a-file": _f59_policy_is_a_file}


@known_defect("F59")
@pytest.mark.parametrize("command", ["decide", "policy-show"])
@pytest.mark.parametrize("place", sorted(F59_PLACES))
def test_f59_an_explicit_data_folder_that_cannot_hold_a_policy_is_not_read_as_no_policy(sandbox, place, command):
    """`--data` 를 **적어 준** 사람은 그 폴더의 정책으로 판정하려는 것이다. 그 폴더가 없거나(오타) 정책 자리(`<data>/policy`)가
    폴더가 아니면 '승인된 정책이 없다' 가 아니라 '읽을 수 없다' 다 — 멈추거나, 적어도 그 폴더를 짚어 말해야 한다.
    지금: 종료 코드 0 · 표준 오류 빈칸 · 기본 정책. 신선도 10일 정책을 승인해 둔 사람이 폴더 이름을 틀리면 '정보 오래됨' 대신
    '비영향 확인' 을 받는다. (`--data` 를 적지 않았을 때 ./data 가 없는 것은 결함이 아니다 — 아래 대조군.)"""
    data = F59_PLACES[place](sandbox)
    if command == "decide":
        rc, _status, err = _policy_decide(sandbox, data)
    else:
        rc, _out, err = _o9_process(sandbox, "policy", "show", "--data", data)
    assert rc != 0 or data in err, (rc, err[-200:])


def test_f59_control_without_the_flag_a_missing_default_folder_is_the_default_policy(sandbox):
    """대조군: `--data` 를 주지 않았고 `./data/policy` 가 없으면 기본 정책으로 판정한다(승인한 적이 없는 설치)."""
    rc, out, err = _o9_process(sandbox, "decide", "--asset", asset_path(FW49), "--advisory", A1, "--as-of", AS_OF, "--json")
    assert rc == 0 and json.loads(out)["status"] == "not_affected_confirmed" and not (sandbox / "data" / "policy").exists()


# ── F62 · scripts/inventory.py 가 안전 하한을 어기는 정책에서 한 줄이 아니라 추적 출력으로 멈춘다
def _f62_inventory(sandbox: Path, tmp_path: Path, *, stuck: bool):
    """inventory.py 를 따로 둔 폴더에서 돌린다. stuck=True 면 어기는 정책을 **두 자리 모두**(명령을 돌린 폴더의 ./data · 스크립트 옆의
    data)에 둔다 — 스크립트가 어느 쪽을 읽든(F39) 어기는 정책을 만난다."""
    import shutil
    home = tmp_path / ("package-home-stuck" if stuck else "package-home")
    (home / "scripts").mkdir(parents=True)
    script = Path(shutil.copy(REPO / "scripts" / "inventory.py", home / "scripts" / "inventory.py"))
    if stuck:
        made = _stuck_policy_dir(sandbox)                       # sandbox/pol/policy
        for dest in (sandbox / "data" / "policy", home / "data" / "policy"):
            shutil.copytree(made, dest)
    from otai.repo import Repo
    db = home / "inv.db"
    r = Repo(str(db))
    try:
        r.put(support.load_body(asset_path(FW49)), AS_OF)
    finally:
        r.close()
    return _script(sandbox, script, "--db", db, "--advisory", "data/csaf/cisa/2026")


@known_defect("F62")
def test_f62_inventory_stops_in_one_line_on_a_policy_below_the_safety_floor(sandbox, tmp_path):
    """승인된 정책이 안전 하한을 어기면 판정 명령은 이유 한 줄로 멈춘다(F3). `scripts/inventory.py` 도 같은 정책을 읽으므로 같은
    모양으로 멈춘다 — 추적 출력이 아니다. 지금: `active_policy` 의 `ValueError` 가 추적 출력으로 나온다(멈추므로 거짓 안전은 아니다)."""
    rc, out, err = _f62_inventory(sandbox, tmp_path, stuck=True)
    lines = [ln for ln in err.splitlines() if ln.strip()]
    assert rc != 0 and "Traceback" not in err and len(lines) == 1 and "aaaaaaaaaaaa" in lines[0], (rc, lines[-3:])


def test_f62_control_the_decide_command_already_stops_in_one_line_on_that_policy(sandbox, tmp_path):
    """대조군: 같은 어기는 정책에서 `decide` 는 한 줄로 멈추고, 정책이 없으면 inventory 는 끝까지 돈다."""
    rc, out, err = _f62_inventory(sandbox, tmp_path, stuck=False)
    assert rc == 0 and "Traceback" not in err, err[-300:]
    _stuck_policy_dir(sandbox)
    rc, status, err = _policy_decide(sandbox, "pol")
    lines = [ln for ln in err.splitlines() if ln.strip()]
    assert rc == 1 and len(lines) == 1 and "aaaaaaaaaaaa" in lines[0], (rc, lines)


# ── F63 · Windows 에서 표준 오류를 파일 · 파이프로 받으면 이유 문장이 UTF-8 이 아니다
def _raw_process(sandbox: Path, *argv) -> tuple:
    """`python -m otai …` 를 **인코딩을 정해 주지 않고** 돌린다(PYTHONUTF8 · PYTHONIOENCODING · -X utf8 없음) — 사용자가
    `otai … 2> err.txt` 로 받는 그대로다. (종료 코드, 표준 출력 바이트, 표준 오류 바이트)."""
    import os
    import subprocess
    import sys
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONUTF8", "PYTHONIOENCODING")}
    env["PYTHONPATH"] = str(REPO)
    p = subprocess.run([sys.executable, "-m", "otai", *map(str, argv)], cwd=sandbox, env=env, capture_output=True, timeout=120)
    return p.returncode, p.stdout, p.stderr


def _is_utf8(raw: bytes) -> bool:
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


@known_defect("F63", condition=__import__("sys").platform == "win32")
def test_f63_a_redirected_error_line_is_utf8_like_the_output(sandbox):
    """표준 출력은 어디로 받든 UTF-8 이다(`cli.main` 이 감싼다). 입력 오류의 이유 한 줄(표준 오류)도 같은 인코딩이어야 한다 — 받아 둔
    파일을 UTF-8 로 열면 읽혀야 한다. 지금(Windows): 표준 오류는 감싸지 않아 시스템 코드 페이지(cp949)로 나가고, 그 코드 페이지에
    없는 글자(—)는 `\\u2014` 로 바뀐다. (다른 OS 에서는 기본이 UTF-8 이라 이 테스트가 그냥 통과한다 — 표시는 Windows 에만 붙는다.)"""
    rc, _out, err = _raw_process(sandbox, "decide", "--asset", asset_path(FW49), "--advisory", A1, "--as-of", "banana")
    if rc == 0 or not err.strip():
        pytest.fail(f"전제 깨짐: 입력 오류로 멈추지 않았습니다 rc={rc}")
    assert _is_utf8(err) and "\\u2014" not in err.decode("utf-8", "replace"), err[:120]


def test_f63_control_redirected_output_is_already_utf8(sandbox):
    """대조군: 같은 방법으로 받은 표준 출력은 UTF-8 이고 한국어가 그대로다."""
    rc, out, _err = _raw_process(sandbox, "decide", "--asset", asset_path(FW49), "--advisory", A1, "--as-of", AS_OF)
    assert rc == 0 and _is_utf8(out) and "비영향 확인" in out.decode("utf-8")


# ── F65 · 실패한 번들 롤백이 감사 기록에 '롤백했다' 로 남는다
def _events(sandbox: Path, *actions, db="audit.db") -> list:
    from otai.store import Store
    s = Store(str(sandbox / db))
    try:
        return [(e["action"], e["subject"], json.loads(e["detail_json"] or "{}")) for a in actions for e in s.events(a)]
    finally:
        s.close()


@known_defect("F65")
def test_f65_a_bundle_rollback_that_failed_is_not_logged_as_a_rollback(sandbox):
    """없는 번들로 되돌리라고 하면 `bundle-rollback` 은 '실패' · 종료 코드 1 이고 `current` 는 그대로다. 감사 기록도 그렇게 말해야
    한다 — 일어나지 않은 롤백이 '롤백했다'(`bundle_rolled_back`)로 남으면 기록으로 무엇이 적용돼 있는지 따질 수 없다. 다른 행위로
    적거나(검증 · 적용의 거부는 `bundle_rejected`), 같은 행위에 실패를 기계가 읽을 수 있게 적는다(`ok: false` — `policy rollback` 이 그렇게 한다).
    지금: `bundle_rolled_back` · 실패 표시 없음(사유 문장만)."""
    r = run_cli("bundle-rollback", "--data", "bundles", "--to", "no-such-bundle", "--as-of", AS_OF, "--store", "audit.db")
    if r.rc != 1 or "실패" not in r.out:
        pytest.fail(f"전제 깨짐: 없는 번들의 롤백이 실패하지 않았습니다 rc={r.rc} {r.out}")
    logged = _events(sandbox, "bundle_rolled_back", "bundle_rejected")
    if not logged:
        pytest.fail("전제 깨짐: 그 시도가 감사 기록에 없습니다")
    assert [e for e in logged if e[0] == "bundle_rolled_back" and e[2].get("ok") is not False] == [], logged


def test_f65_control_a_failed_policy_rollback_is_logged_with_ok_false(sandbox):
    """대조군: 같은 모양의 `policy rollback` 은 실패를 `ok: false` 로 적는다 — 위 검사가 받아들이는 모양이 이미 있다."""
    _approve(sandbox, "pol", freshness_days=SHORT)
    r = run_cli("policy", "rollback", "--to", "aaaaaaaaaaaa", "--data", "pol", "--as-of", AS_OF, "--store", "audit.db")
    assert r.rc == 1 and _events(sandbox, "policy_rolled_back") == [("policy_rolled_back", "aaaaaaaaaaaa", {"ok": False})]


# ── F71 · policy 명령이 후보 정책을 받아들이지 않을 때의 종료 코드가 까닭에 따라 다르다 (JSON 이 아니면 1 · 그 밖은 2)
def _f71_candidates(sandbox: Path) -> dict:
    (sandbox / "f71-not-json.json").write_text("{not json", encoding="utf-8")
    (sandbox / "f71-below-floor.json").write_text(json.dumps({"freshness_days": 9999}), encoding="utf-8")
    return {"not-json": "f71-not-json.json", "missing-file": "f71-missing.json", "below-floor": "f71-below-floor.json"}


def _f71_refusal(sandbox: Path, action: str, candidate: str) -> tuple:
    extra = ["--assets", "fixtures/assets", "--advisory", A1] if action == "preview" else []
    rc, out, err = _o9_process(sandbox, "policy", action, "--candidate", candidate, "--data", "pol", "--as-of", AS_OF, *extra)
    lines = [ln for ln in err.splitlines() if ln.strip()]
    if rc == 0 or out or len(lines) != 1 or (sandbox / "pol").exists():
        pytest.fail(f"전제 깨짐: 한 줄로 거절하지 않았습니다 rc={rc} {lines[-2:]}")
    return rc


@known_defect("F71")
@pytest.mark.parametrize("action", ["approve", "preview"])
def test_f71_policy_refuses_every_unusable_candidate_with_the_same_exit_code(sandbox, action):
    """`policy approve` · `preview` 가 후보 정책을 받아들이지 않는 까닭은 여럿이지만(파일이 없다 · JSON 이 아니다 · 안전 하한을 어긴다)
    스크립트가 보는 것은 종료 코드 하나다 — 같은 명령의 같은 종류의 거부는 같은 코드여야 한다. 어느 코드로 맞출지(1 인지 2 인지)는
    고칠 때 정한다. 지금: JSON 이 아닌 파일만 1 이고(`safeio` 의 거부를 `main` 이 받는다) 나머지는 2 다."""
    names = _f71_candidates(sandbox)
    codes = {name: _f71_refusal(sandbox, action, path) for name, path in names.items()}
    assert len(set(codes.values())) == 1, codes


def test_f71_control_two_of_the_refusals_already_share_a_code(sandbox):
    """대조군: 없는 파일과 안전 하한을 어기는 파일은 지금도 같은 코드(2)다."""
    names = _f71_candidates(sandbox)
    assert {_f71_refusal(sandbox, "approve", names[n]) for n in ("missing-file", "below-floor")} == {2}


# ── F83 · 정책 자리(<data>/policy)가 폴더가 아니라 파일이면 policy approve 가 추적 출력으로 죽는다
@known_defect("F83")
def test_f83_approve_refuses_in_one_line_when_the_policy_place_is_a_file(sandbox):
    """`--data` 가 파일을 가리키면 한 줄로 거절한다(F52). 그 아래 `policy` 자리가 파일이어도 같아야 한다 — 쓸 수 없는 자리다.
    지금: `FileExistsError` 추적 출력."""
    data = _f59_policy_is_a_file(sandbox)
    (sandbox / "f83.json").write_text(json.dumps({"freshness_days": SHORT}), encoding="utf-8")
    rc, out, err = _o9_process(sandbox, "policy", "approve", "--candidate", "f83.json", "--data", data, "--as-of", AS_OF)
    lines = [ln for ln in err.splitlines() if ln.strip()]
    assert rc != 0 and "Traceback" not in err and len(lines) == 1 and "policy" in lines[0], (rc, lines[-2:])
    assert (sandbox / data / "policy").is_file()


def test_f83_control_a_data_path_that_is_a_file_is_already_one_line(sandbox):
    """대조군: `--data` 자체가 파일이면 지금도 한 줄 · 종료 코드 2 다."""
    (sandbox / "f83-file").write_text("x", encoding="utf-8")
    (sandbox / "f83.json").write_text(json.dumps({"freshness_days": SHORT}), encoding="utf-8")
    rc, out, err = _o9_process(sandbox, "policy", "approve", "--candidate", "f83.json", "--data", "f83-file", "--as-of", AS_OF)
    assert rc == 2 and "Traceback" not in err and len([ln for ln in err.splitlines() if ln.strip()]) == 1


# ── F84 · policy rollback 이 폴더 이름(id)과 그 안의 정책 내용이 맞는지 보지 않는다 — current 의 id 가 쓰이는 정책을 가리키지 않는다
def _f84_show_version(sandbox: Path) -> str:
    r = run_cli("policy", "show", "--data", "pol")
    m = re.search(r"활성 정책 policy/([0-9a-f]{12})", r.out)
    if r.rc != 0 or not m:
        pytest.fail(f"전제 깨짐: policy show 실패 rc={r.rc} {r.out[:80]} {r.err[-200:]}")
    return m.group(1)


def _f84_current(sandbox: Path) -> str:
    return (sandbox / "pol" / "policy" / "current").read_text(encoding="utf-8").strip()


@known_defect("F84")
def test_f84_after_a_rollback_the_current_id_names_the_policy_in_force(sandbox):
    """정책의 id 는 내용의 sha256 앞 12자다(`approve` 가 그 이름의 폴더를 만든다) — `current` 의 id 와 감사 기록의 id 로 '지금 어느
    정책인가' 를 따진다. 손으로 만든 폴더(이름은 id 모양이지만 내용의 지문이 아니다)로 되돌리면 그 연결이 끊긴다: 되돌리기를
    거절하거나, 되돌린 뒤에도 `current` 의 id 가 쓰이는 정책의 판과 같아야 한다.
    지금: `롤백` · 종료 코드 0 · `current` 는 손으로 만든 이름인데 `policy show` 는 다른 판(내용의 지문)을 말한다."""
    _approve(sandbox, "pol", freshness_days=SHORT)
    hand = sandbox / "pol" / "policy" / "0123456789ab"
    hand.mkdir()
    (hand / "policy.json").write_text(json.dumps({"freshness_days": 364}), encoding="utf-8")
    run_cli("policy", "rollback", "--to", "0123456789ab", "--data", "pol", "--as-of", AS_OF)
    assert _f84_show_version(sandbox) == _f84_current(sandbox)


def test_f84_control_after_an_approval_the_current_id_names_the_policy_in_force(sandbox):
    """대조군: `approve` 가 만든 것은 폴더 이름 = 내용의 지문이고, 그리로 되돌려도 그렇다."""
    _approve(sandbox, "pol", freshness_days=SHORT)
    first = _f84_current(sandbox)
    _approve(sandbox, "pol", freshness_days=SHORT + 1)
    assert _f84_show_version(sandbox) == _f84_current(sandbox) != first
    r = run_cli("policy", "rollback", "--to", first, "--data", "pol", "--as-of", AS_OF)
    assert r.rc == 0 and _f84_show_version(sandbox) == _f84_current(sandbox) == first


# ── F60 · 자산의 synthetic 을 bool() 로 읽는다 — 글자 "false" 가 참이 되어 '예시 지우기' 가 실제 자산을 지운다
def _f60_purge(c, synthetic) -> tuple:
    """synthetic 칸만 그 값으로 바꾼 실제 자산 t-real 을 넣고 '예시 지우기' 를 누른다. (넣기의 상태 코드, 그 뒤 t-real 이 남았는가)."""
    body = _real_copy("t-real")
    body["synthetic"] = synthetic
    posted = c.post("/api/assets", json=body)
    purged = c.post("/api/assets/purge-demo")
    if purged.status_code != 200:
        pytest.fail(f"전제 깨짐: 예시 지우기 실패 {purged.status_code} {purged.text[:200]}")
    return posted.status_code, c.get("/api/assets/t-real").status_code == 200


@known_defect("F60")
@pytest.mark.parametrize("value", ["false", "False", "0", "no"])
def test_f60_a_string_in_the_synthetic_field_does_not_get_a_real_asset_purged(web, value):
    """`synthetic` 은 참/거짓 칸이다. 글자 `"false"` 는 '예시가 아니다' 라고 적으려던 것이다(F1 과 같은 모양) — 그 본문을 거절하거나
    (오타는 오류), 받았다면 '예시 지우기' 가 그 자산을 지우지 않아야 한다.
    지금: 200 으로 받고, 목록이 `bool("false")` → 참으로 읽어 '예시 지우기' 가 그 실제 자산을 지운다."""
    c = web([FW48])
    status, survived = _f60_purge(c, value)
    assert status == 400 or survived, (status, survived)


def test_f60_control_a_real_asset_survives_the_purge_and_an_example_does_not(web):
    """대조군: `synthetic: false` 인 자산은 남고 예시(`true`)는 지워진다."""
    c = web([FW48])
    assert _f60_purge(c, False) == (200, True)
    assert c.get(f"/api/assets/{FW48}").status_code == 404


# ── F61 · 요청의 apply 를 bool() 로 읽는다 — 글자 "false" 가 '적용' 이 된다
def _f61_csv(c, sandbox: Path, apply):
    return c.post("/api/assets/import", json={"csv": (sandbox / support.CSV_SAMPLE).read_text(encoding="utf-8"),
                                              "apply": apply})


def _f61_project(c, sandbox: Path, apply):
    import base64
    from test_defect_regressions import F46_PROJECT
    return c.post("/api/assets/project-file", json={
        "filename": "line1.xml", "content_base64": base64.b64encode(F46_PROJECT.encode("utf-8")).decode("ascii"),
        "last_modified_ms": 1785542400000, "apply": apply})


F61_DOORS = {"csv-import": _f61_csv, "project-file": _f61_project}


def _f61_stored(c) -> int:
    return c.get("/api/assets").json()["total"]


@known_defect("F61")
@pytest.mark.parametrize("door", sorted(F61_DOORS))
def test_f61_apply_given_as_the_string_false_does_not_apply(web, sandbox, door):
    """가져오기의 기본은 미리보기이고 `apply` 를 줘야 쓴다. `"apply": "false"` 는 '쓰지 말라' 는 뜻이다 — 400 으로 거절하거나
    미리보기로 답해야 하고, 저장소에 쓰면 안 된다. 지금: `bool("false")` → 참 — 자산이 들어간다."""
    c = web([FW48])
    before = _f61_stored(c)
    r = F61_DOORS[door](c, sandbox, "false")
    assert r.status_code in (200, 400) and _f61_stored(c) == before, (r.status_code, before, _f61_stored(c))


@pytest.mark.parametrize("door", sorted(F61_DOORS))
def test_f61_control_false_previews_and_true_applies(web, sandbox, door):
    """대조군: 참/거짓으로 주면 false 는 쓰지 않고 true 는 쓴다."""
    c = web([FW48])
    before = _f61_stored(c)
    assert F61_DOORS[door](c, sandbox, False).status_code == 200 and _f61_stored(c) == before
    assert F61_DOORS[door](c, sandbox, True).status_code == 200 and _f61_stored(c) > before


# ── F66 · 진입점이 하나도 없는 토폴로지에서 웹의 공격 경로가 "paths": [] 를 '끝까지 찾았다' 는 모양으로 낸다
def _web_on(web, sandbox: Path, edges, entries):
    """참조 토폴로지 자리에 합성 토폴로지(표적 T = 자산 fw48)를 놓고 웹앱을 띄운다."""
    made = _f18_topology(sandbox, edges, entries=entries, name="web-topology.json")
    (sandbox / TOPOLOGY).write_bytes(made.read_bytes())
    return web([FW48])


def _attack_paths(c) -> dict:
    r = c.get(f"/api/graphs/attack-paths?asset_id={FW48}")
    if r.status_code != 200 or not r.json().get("available"):
        pytest.fail(f"전제 깨짐: 공격 경로 응답 {r.status_code} {r.text[:200]}")
    return r.json()


@known_defect("F66")
def test_f66_no_entry_point_is_not_an_empty_path_list_that_reads_as_none(web, sandbox):
    """이 응답의 약속(F18): `search` 칸이 없으면 목록이 전부다 — `"paths": []` 는 '경로 없음' 이다. 진입점이 하나도 선언되지 않은
    토폴로지(캡처에서 만든 것이 그렇다)에서는 **찾기를 시작할 곳이 없었던 것**이지 경로가 없는 것이 아니다(판정도 '모름' 이다) —
    응답이 그렇다고 말해야 한다(`search` 칸이든 다른 칸이든).
    지금: `"paths": []` · `search` 없음 — 화면은 '경로 없음' 으로 읽는다."""
    c = _web_on(web, sandbox, [("E", "T")], entries=())
    j = _attack_paths(c)
    if j["paths"] != []:
        pytest.fail(f"전제 깨짐: 진입점이 없는데 경로가 나왔습니다 {j['paths']}")
    said = {k: v for k, v in j.items() if k not in ("available", "node", "label", "warning", "graph", "paths", "blocks") and v}
    assert said, sorted(j)


def test_f66_control_with_an_entry_point_that_cannot_reach_the_empty_list_is_the_whole_answer(web, sandbox):
    """대조군: 진입점이 있고 거기서 닿는 길이 정말 없으면 `"paths": []` 가 답 전부다(`search` 없음) — 그 약속은 그대로다.
    그리고 판정이 '모름' 인 것은 진입점이 없을 때뿐이다."""
    from otai.logic import Tri
    assert _f18_reach(_f18_load(sandbox, [("E", "T")], entries=(), name="f66-a.json")).verdict is Tri.UNKNOWN
    c = _web_on(web, sandbox, [("T", "X")], entries=("E",))
    j = _attack_paths(c)
    assert j["paths"] == [] and "search" not in j


# ── F79 · 웹의 공격 경로 응답이 진입점에서 나갔다가 되돌아오는 경로를 다른 경로와 가르지 않는다
PATH_KEYS = {"status", "confidence", "nodes", "edges", "weakest", "hops"}      # 지금 경로마다 싣는 칸


@known_defect("F79")
def test_f79_the_web_marks_a_route_that_leaves_the_entry_point_and_returns(web, sandbox):
    """표적이 진입점이고 거기서 나갔다가 되돌아오는 경로(T → A → T)는 '다른 진입점에서 오는 경로' 가 아니다 — 명령줄(`paths` ·
    `controls`)은 그렇다고 적는다(F47 · F48). 웹의 응답도 그 경로에 표시를 실어야 화면이 같은 말을 할 수 있다(칸의 이름은 고칠 때 정한다).
    지금: 그 경로의 칸은 다른 경로와 같은 여섯뿐이다."""
    edges, entries = F47_SHAPES["S1-loop"]
    c = _web_on(web, sandbox, edges, entries)
    loops = [p for p in _attack_paths(c)["paths"] if len(p["nodes"]) > 1 and p["nodes"][0] == p["nodes"][-1]]
    if len(loops) != 1:
        pytest.fail(f"전제 깨짐: 되돌아오는 경로가 하나가 아닙니다 {loops}")
    assert {k: v for k, v in loops[0].items() if k not in PATH_KEYS and v}, sorted(loops[0])


def test_f79_control_the_engine_knows_which_route_returns(sandbox):
    """대조군: 엔진은 그 경로를 안다(`AttackPath.loops_back`) — 웹이 싣지 않을 뿐이다. 다른 진입점에서 오는 경로는 되돌아오는 경로가 아니다."""
    from otai.paths import find_paths
    edges, entries = F47_SHAPES["S1-loop"]
    loop = find_paths(_f18_load(sandbox, edges, entries=entries, name="f79-a.json"), "T", as_of=AS_OF, max_hops=5)
    other = find_paths(_f18_load(sandbox, [("E", "T")], entries=("E", "T"), name="f79-b.json"), "T", as_of=AS_OF, max_hops=5)
    assert sorted(p.loops_back for p in loop) == [False, True] and [p.loops_back for p in other] == [False, False]


# ── F67 · 주소의 확인 방법(network.addresses[].method)은 어휘 검사를 받지 않는다
def _f67_body(method) -> dict:
    body = _real_copy("t-addr")
    body["network"] = {"addresses": [{"ip": "10.0.0.5", "method": method}]}
    return body


def _f67_refused(body) -> bool:
    from otai.repo import check_body
    try:
        check_body(body)
    except ValueError:
        return True
    return False


@known_defect("F67")
@pytest.mark.parametrize("method", ["OCR", "pcap", "Capture", "caputre"])
def test_f67_an_unknown_address_method_is_refused_like_an_unknown_component_method(method):
    """부품의 `method` 는 아는 값만 받는다(F12 — "오타는 오류"). 주소의 `method`(출처 — `capture` · `import` …)는 같은 이름의 칸인데
    무엇이든 받는다: 기획서의 옛 어휘(`OCR` · `pcap`)도 오타도 그대로 저장된다. 판정에는 쓰이지 않지만 '이 주소를 어떻게 알았나' 를
    보이는 칸이다. 지금: 저장소의 문이 통과시킨다. (0.5b 에서 '검사하지 않는다' 로 정하면 이 항목은 결정으로 닫는다 — 그때는
    기획서의 안내가 그렇게 말해야 한다.)"""
    assert _f67_refused(_f67_body(method))


def test_f67_control_known_address_methods_pass_and_an_unknown_component_method_is_refused():
    """대조군: 이 도구가 쓰는 주소의 출처(`capture` · `import`)와 빈칸은 통과하고, 부품의 모르는 `method` 는 거절된다."""
    assert [_f67_refused(_f67_body(m)) for m in ("capture", "import", None)] == [False, False, False]
    body = _real_copy("t-comp")
    body["components"][0]["method"] = "OCR"
    assert _f67_refused(body)


# ── F68 · Repo() 가 열 때마다 DB 에 쓴다 — 읽기 전용 저장소는 열리지 않는다
def _f68_open_read_only(db: Path, monkeypatch) -> list:
    """이미 만들어 둔 SQLite 저장소를 **쓰기를 막은 연결**로 열어 목록을 읽는다(`PRAGMA query_only` — 파일 권한에 기대지 않아
    OS · 사용자에 상관없이 같다). 열지 못하면 AssertionError."""
    import sqlite3
    real = sqlite3.connect

    def connect(*a, **k):
        con = real(*a, **k)
        con.execute("PRAGMA query_only = ON")
        return con

    monkeypatch.setattr(sqlite3, "connect", connect)
    from otai.repo import Repo
    try:
        r = Repo(str(db))
    except Exception as exc:                                        # noqa: BLE001
        raise AssertionError(f"읽기 전용 저장소를 열지 못했습니다 — {type(exc).__name__}: {exc}") from exc
    try:
        return sorted(row["asset_id"] for row in r.list())
    finally:
        r.close()


def _f68_store(tmp_path: Path) -> Path:
    from otai.repo import Repo
    db = tmp_path / "f68.db"
    r = Repo(str(db))
    try:
        r.put(support.load_body(asset_path(FW48)), AS_OF)
    finally:
        r.close()
    return db


@known_defect("F68")
def test_f68_a_store_that_already_exists_opens_for_reading_without_a_write(tmp_path, monkeypatch):
    """이미 만들어진 저장소를 읽기만 하려면 쓸 권한이 없어도 열려야 한다(읽기 전용 매체 · 백업 사본 · 기획서의 '읽기 전용 비상 모드').
    지금: `Repo()` 가 열 때마다 변경 횟수 행을 넣으려고 써서(`CHANGE_SEED` — F15b), 쓸 수 없는 저장소는 `OperationalError` 로 열리지 않는다."""
    db = _f68_store(tmp_path)
    assert _f68_open_read_only(db, monkeypatch) == [FW48]


def test_f68_control_the_write_block_is_real_and_reading_through_it_works(tmp_path, monkeypatch):
    """대조군: 그 연결은 정말 쓰기를 막고(INSERT 실패) 읽기는 된다 — 위 검사의 실패는 여는 쪽의 쓰기 때문이다."""
    import sqlite3
    db = _f68_store(tmp_path)
    con = sqlite3.connect(str(db))
    try:
        con.execute("PRAGMA query_only = ON")
        assert con.execute("SELECT COUNT(*) FROM asset_row").fetchone()[0] == 1
        with pytest.raises(sqlite3.OperationalError):
            con.execute("INSERT INTO repo_change (name, n) VALUES ('x', 1)")
    finally:
        con.close()


# ── F69 · POST /api/assets 가 모든 ValueError 를 '입력이 틀렸다'(400)로 낸다 — 프로그램 결함도 입력 오류로 보인다
@known_defect("F69")
def test_f69_a_program_defect_while_storing_is_not_answered_as_a_bad_request(web, monkeypatch):
    """400 은 '보낸 본문이 틀렸다' 다. 저장하다 난 **프로그램의** `ValueError`(입력 오류의 갈래 `InputError` · `UnknownMethod` 가
    아닌 것)는 보낸 사람이 고칠 수 없다 — 400 과 날것의 예외 문장으로 답하면 안 된다(명령줄은 그렇게 가른다 — O9).
    지금: `except ValueError` 가 전부 받아 400 이다."""
    from otai.repo import Repo
    c = web([FW48])

    def planted(self, body, as_of):
        raise ValueError("planted-program-defect")

    monkeypatch.setattr(Repo, "put", planted)
    r = c.post("/api/assets", json=_real_copy("t-new"))
    assert r.status_code >= 500 and "planted-program-defect" not in r.text, (r.status_code, r.text[:200])


def test_f69_control_a_body_with_an_unknown_method_is_a_bad_request_with_the_reason(web):
    """대조군: 입력이 틀린 것(모르는 `method`)은 400 과 이유다."""
    c = web([FW48])
    body = _real_copy("t-new")
    body["components"][0]["method"] = "OCR"
    r = c.post("/api/assets", json=body)
    assert r.status_code == 400 and "OCR" in r.text


# ── F76 · 웹 CSV 가져오기: 한 열을 그릇에, 다른 열을 그 그릇 안의 칸에 잇는 mapping 이 500 이다
F76_CSV = "name,model\nabc,R08\n"


@known_defect("F76")
def test_f76_a_mapping_onto_a_field_and_onto_a_field_inside_it_is_not_a_500(web):
    """`mapping` 이 한 열을 `identity`(그릇)에, 다른 열을 `identity.model_raw`(그 안의 칸)에 잇는다 — 표 모양은 맞지만 둘이 부딪친다.
    보낸 사람이 고칠 수 있는 입력이다: 400 과 이유로 거절하거나, 그 행을 오류로 표시한 미리보기로 답한다.
    지금: 그릇을 글자로 덮은 뒤 그 글자에 칸을 쓰려다 `TypeError` — 500 (미리보기 단계라 쓰기는 없다)."""
    c = web([FW48])
    r = c.post("/api/assets/import", json={"csv": F76_CSV, "mapping": {"name": "identity", "model": "identity.model_raw"}})
    assert r.status_code < 500, (r.status_code, r.text[:200])


def test_f76_control_a_mapping_onto_two_separate_fields_previews(web):
    """대조군: 부딪치지 않는 mapping 은 200 미리보기다."""
    c = web([FW48])
    r = c.post("/api/assets/import", json={"csv": F76_CSV, "mapping": {"name": "asset_id", "model": "identity.model_raw"}})
    assert r.status_code == 200 and r.json()["rows"] == 1 and r.json()["applied"] is False


# ── F70 · 자산별 판정 목록이 상태 이름 순서로만 줄을 세운다 — 등급이 보류된 '정보 오래됨' 줄이 P3 후보 줄 아래로 간다
BUCKET_RANK = {"P0": 0, "P?": 1, "P1": 2, "P2": 3, "P3": 4, "P4": 5}       # 행동 큐 · 노출 목록이 쓰는 순서 (api.exposures)


def _f70_client(web, sandbox: Path):
    """자산 하나(t-old)에 권고문 둘: A1(관측이 오래돼 '정보 오래됨' — 강제규칙의 등급이 보류로 남는다 · F13)과, A1 을 고쳐 만든 둘째
    권고문(제품명이 조금 달라 식별이 후보 수준 → '후보' · P3)."""
    doc = support.load_body(A1)
    doc["document"]["tracking"]["id"] = "ICSA-99-000-01"
    name = doc["product_tree"]["branches"][0]["branches"][0]
    name["name"] += " option unit"
    name["branches"][0]["name"] = "<=40"                 # 자산의 48 은 범위 밖 — 후보 수준 식별이라 '후보' 로 남는다
    name["branches"][0]["product"]["name"] = "Mitsubishi Electric %s: <=40" % name["name"]
    (sandbox / support.A2).write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")

    def old_observation(repo):
        body = support.load_body(asset_path(FW48))
        body["asset_id"] = "t-old"
        body["components"][0]["observed_at"] = "2023-01-05T09:00:00Z"
        repo.put(body, AS_OF)

    return web([], prepare=old_observation)


def _f70_rows(c, url: str, key: str) -> list:
    """그 응답의 줄 [(권고문, 상태, 등급)] — 전제(깨지면 pytest.fail): '정보 오래됨'(P3 보다 급한 등급) 한 줄과 '후보'(P3) 한 줄."""
    r = c.get(url)
    if r.status_code != 200:
        pytest.fail(f"전제 깨짐: {url} {r.status_code} {r.text[:200]}")
    rows = [(f["advisory_id"], f["status"], f["bucket"]) for f in r.json()[key]]
    by_status = {status: bucket for _adv, status, bucket in rows}
    if len(rows) != 2 or set(by_status) != {"stale", "candidate"} or by_status["candidate"] != "P3"             or BUCKET_RANK[by_status["stale"]] >= BUCKET_RANK["P3"]:
        pytest.fail(f"전제 깨짐: '정보 오래됨'(P3 보다 급한 등급) 한 줄과 '후보'(P3) 한 줄이어야 합니다 {rows}")
    return rows


@known_defect("F70")
def test_f70_a_held_grade_is_not_listed_below_a_p3_row_of_the_same_asset(web, sandbox):
    """한 자산의 판정 목록은 급한 것이 위다. '정보 오래됨' 줄은 오래되기 전의 강제규칙 등급을 들고 있다(F13 — P0 · P1 · P?) —
    그 줄이 같은 자산의 P3 줄 **아래**에 놓이면 화면의 첫 줄이 가장 급한 일이 아니다.
    지금: 상태 이름의 고정 순서(후보 2 · 정보 부족 3 · … · 정보 오래됨 5)로만 줄을 세운다. `ask` 서버(`server.py`)도 같은 순서를 쓴다."""
    rows = _f70_rows(_f70_client(web, sandbox), "/api/assets/t-old/findings", "findings")
    ranks = [BUCKET_RANK[bucket] for _adv, _status, bucket in rows]
    assert ranks == sorted(ranks), rows


def test_f70_control_the_action_queue_already_puts_the_held_grade_first(web, sandbox):
    """대조군: 같은 두 줄을 행동 큐는 등급 순서로 낸다 — 자산별 목록만 다르다."""
    rows = _f70_rows(_f70_client(web, sandbox), "/api/actions", "items")
    ranks = [BUCKET_RANK[bucket] for _adv, _status, bucket in rows]
    assert ranks == sorted(ranks), rows


# ── F72 · ask 의 저장이 같은 id 의 앞선 저장을 말없이 덮는다
def _f72_save(sandbox: Path, base: str):
    from otai import server
    from otai.model import asset_from_dict
    body = support.load_body(asset_path(base))
    body["asset_id"] = "my-plc"
    try:
        return server.save_asset(asset_from_dict(body))
    except ValueError as exc:
        return exc


@known_defect("F72")
def test_f72_saving_another_device_under_the_same_id_does_not_silently_replace_the_first(sandbox, monkeypatch):
    """`ask` 가 저장한 파일은 사용자의 실제 장비다. 같은 id 로 **다른 장비**를 저장하면 앞의 파일이 흔적 없이 사라진다 — 앞의 것을
    남기거나(다른 이름 · 거절), 덮었다면 덮었다고 돌려줘야 한다(돌려주는 값이 처음 저장과 같으면 부른 쪽이 알 길이 없다).
    지금: 같은 경로를 돌려주고 앞의 내용은 없다."""
    from otai import server
    out = sandbox / "out" / "assets"
    monkeypatch.setitem(server.STATE, "outdir", out)
    first = _f72_save(sandbox, FW48)
    kept = (out / "my-plc.json").read_text(encoding="utf-8")
    second = _f72_save(sandbox, EOL)
    survives = any(p.read_text(encoding="utf-8") == kept for p in out.rglob("*") if p.is_file())
    assert survives or second != first, (first, second, sorted(p.name for p in out.rglob("*")))


def test_f72_control_two_ids_are_two_files(sandbox, monkeypatch):
    """대조군: id 가 다르면 파일이 둘이다."""
    from otai import server
    from otai.model import asset_from_dict
    out = sandbox / "out" / "assets"
    monkeypatch.setitem(server.STATE, "outdir", out)
    for aid in (FW48, EOL):
        server.save_asset(asset_from_dict(support.load_body(asset_path(aid))))
    assert sorted(p.name for p in out.iterdir()) == [f"{EOL}.json", f"{FW48}.json"]


# ── F73 · zeek 의 감사 기록이 로그 폴더를 파이썬 목록의 표기로 적는다 ("[WindowsPath('zlogs')]")
@known_defect("F73")
def test_f73_the_zeek_audit_subject_is_the_folder_not_a_python_list_repr(sandbox):
    """감사 기록의 `subject` 는 사람이 읽고 기계가 견주는 이름이다 — 다른 명령은 경로를 그대로 적는다. `zeek` 은 `--logs` 가 여러
    폴더를 받게 된 뒤로 목록을 `str()` 한 것을 적는다: `[WindowsPath('zlogs')]` — OS 마다 다르고 경로로 읽을 수 없다."""
    _f27_zeek_logs(sandbox)
    r = run_cli("zeek", "--logs", "zlogs", "--as-of", AS_OF, "--store", "audit.db")
    if r.rc != 0:
        pytest.fail(f"전제 깨짐: zeek 실패 rc={r.rc} {r.err[-200:]}")
    [(_action, subject, _detail)] = _events(sandbox, "zeek_logs_read")
    assert "zlogs" in subject and not re.search(r"[\[\]()']|Path", subject), subject


def test_f73_control_the_import_audit_subject_is_the_plain_path(sandbox):
    """대조군: `import` 의 `subject` 는 준 경로 그대로다."""
    r = run_cli("import", "--csv", support.CSV_SAMPLE, "--out", "out/assets", "--as-of", AS_OF, "--store", "audit.db")
    [(_action, subject, _detail)] = _events(sandbox, "import_dry_run")
    assert r.rc == 0 and subject.replace("\\", "/") == support.CSV_SAMPLE


# ── F74 · 토폴로지 엣지의 port 가 글자면 한 줄 입력 오류가 아니라 TypeError 추적 출력이다
def _f74_paths(sandbox: Path, port) -> tuple:
    doc = support.load_body(TOPOLOGY)
    edge = next(e for e in doc["edges"] if e.get("protocol") and e.get("port"))
    edge["port"] = port
    (sandbox / "f74.json").write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    rc, out, err = _o9_process(sandbox, "paths", "--topology", "f74.json", "--target", "cell-press", "--as-of", AS_OF,
                               "--data", "empty")
    return rc, out, [ln for ln in err.splitlines() if ln.strip()]


@known_defect("F74")
@pytest.mark.parametrize("port", ["502", "modbus"], ids=["digits-in-a-string", "a-word"])
def test_f74_an_edge_port_given_as_a_string_is_read_or_refused_in_one_line(sandbox, port):
    """엣지의 `port` 는 숫자 칸이다. 글자로 적힌 값은 읽을 수 있으면 읽고(`"502"`) 아니면 파일과 칸을 말하는 한 줄로 거절한다
    (O9b — 노드의 `purdue_level` · 서비스의 `port` 는 그렇게 한다). 지금: 읽을 때는 그대로 받고, 경로를 그리다
    `Edge.label` 의 `"%d" % port` 에서 `TypeError` 추적 출력으로 죽는다."""
    rc, out, lines = _f74_paths(sandbox, port)
    refused = rc == 1 and out == "" and len(lines) == 1 and "f74.json" in lines[0]
    assert "Traceback" not in " ".join(lines) and (rc == 0 or refused), (rc, lines[-2:])


def test_f74_control_a_numeric_port_draws_the_paths(sandbox):
    """대조군: 숫자면 경로 목록이 나온다."""
    rc, out, lines = _f74_paths(sandbox, 502)
    assert rc == 0 and "경로" in out and lines == []


# ── F75 · report 가 쓴 파일은 기준 시점 때문에 뺀 권고문을 말하지 않는다 — 표준 오류의 한 줄에만 있다
F75_AS_OF = "2026-02-20"            # A1(2026-02-05 공개)은 나와 있고 A2(2026-03-10 공개)는 아직 없는 날


def _f75_report(fmt: str, *advisories) -> tuple:
    r = run_cli("report", "--assets", "fixtures/assets", "--advisory", *advisories, "--kev", KEV, "--as-of", F75_AS_OF,
                "--data", "empty", "--out", f"out/f75.{fmt}")
    if r.rc != 0:
        pytest.fail(f"전제 깨짐: report 실패 rc={r.rc} {r.err[-200:]}")
    path = Path("out") / f"f75.{fmt}"
    if fmt == "xlsx":
        from openpyxl import load_workbook
        text = "\n".join(" ".join("" if v is None else str(v) for v in row)
                         for ws in load_workbook(path).worksheets for row in ws.iter_rows(values_only=True))
    else:
        text = path.read_text(encoding="utf-8-sig")
    return text, r.err


@known_defect("F75")
@pytest.mark.parametrize("fmt", ["csv", "html", "xlsx"])
def test_f75_the_report_file_says_that_advisories_were_left_out_by_the_as_of_date(sandbox, fmt):
    """보고서는 파일만 건네진다(상사 · 감사인). 기준 시점에 아직 나오지 않아 판정에 넣지 않은 권고문이 있으면 **파일이** 그것을
    말해야 한다 — 아니면 준 권고문 전부로 본 결과로 읽힌다. 권고문 둘을 줬는데 하나를 뺀 보고서는 처음부터 하나만 준 보고서와
    **달라야** 한다(무엇을 어떻게 적을지는 고칠 때 정한다). 지금: 두 파일의 글이 같다 — 뺀 것은 표준 오류의 한 줄에만 있다(F49)."""
    both, err = _f75_report(fmt, A1, support.A2)
    if "ICSA-26-071-04" not in err:
        pytest.fail(f"전제 깨짐: A2 를 빼지 않았습니다 {err[-200:]}")
    only, err_only = _f75_report(fmt, A1)
    if err_only:
        pytest.fail(f"전제 깨짐: A1 만 준 보고서가 무언가를 뺐습니다 {err_only[-200:]}")
    assert both != only


@pytest.mark.parametrize("fmt", ["csv", "html", "xlsx"])
def test_f75_control_the_same_inputs_write_the_same_report_text(sandbox, fmt):
    """대조군: 같은 입력이면 보고서의 글이 같다 — 위 검사의 '다르다' 는 뺀 권고문에서만 올 수 있다."""
    assert _f75_report(fmt, A1) == _f75_report(fmt, A1)


# ── F77 · 명령줄의 import --apply · project --apply 가 중간에 실패하면 자산 파일 일부가 남는다
def _fail_on_the_second_asset_file(monkeypatch, out: Path) -> list:
    """`out` 아래에 쓰는 둘째 자산 파일에서 디스크가 가득 찬 것처럼 실패하게 한다. 쓴 순서를 돌려준다."""
    real, written = Path.write_text, []

    def write_text(self, *a, **k):
        if self.parent.resolve() == out.resolve() and self.suffix == ".json":
            written.append(self.name)
            if len(written) == 2:
                raise OSError(28, "No space left on device", str(self))
        return real(self, *a, **k)

    monkeypatch.setattr(Path, "write_text", write_text)
    return written


def _f77_import(sandbox: Path, out: Path) -> list:
    return ["import", "--csv", support.CSV_SAMPLE, "--out", out, "--as-of", AS_OF, "--apply"]


def _f77_project(sandbox: Path, out: Path) -> list:
    from test_defect_regressions import F46_PROJECT
    (sandbox / "line1.xml").write_text(F46_PROJECT, encoding="utf-8")
    return ["project", "--file", "line1.xml", "--advisory", support.A2, "--out", out, "--as-of", AS_OF, "--apply"]


F77_COMMANDS = {"import": _f77_import, "project": _f77_project}


@known_defect("F77")
@pytest.mark.parametrize("command", sorted(F77_COMMANDS))
def test_f77_an_apply_that_fails_halfway_leaves_no_asset_file(sandbox, monkeypatch, command):
    """적용은 전부 들어가거나 하나도 들어가지 않는다(웹은 F46 이 그렇게 했다). 명령줄의 `--apply` 는 자산 파일을 하나씩 쓴다 —
    둘째 파일에서 실패하면 첫째 파일만 남고, 다시 돌리면 그 파일은 '이미 있음' 으로 건너뛴다. 실패한 적용 뒤에 출력 폴더에 새 자산
    파일이 남으면 안 된다. 지금: 첫 파일이 남는다."""
    out = sandbox / "out" / "f77"
    argv = F77_COMMANDS[command](sandbox, out)
    written = _fail_on_the_second_asset_file(monkeypatch, out)
    try:
        r = run_cli(*argv)
        failed = r.rc != 0
    except OSError:
        failed = True
    if len(written) < 2 or not failed:
        pytest.fail(f"전제 깨짐: 둘째 파일에서 실패하지 않았습니다 {written}")
    assert sorted(p.name for p in out.glob("*.json")) == [], sorted(p.name for p in out.glob("*.json"))


@pytest.mark.parametrize("command", sorted(F77_COMMANDS))
def test_f77_control_an_apply_that_succeeds_writes_every_file(sandbox, command):
    """대조군: 실패가 없으면 세 파일이 전부 생긴다."""
    out = sandbox / "out" / "f77"
    r = run_cli(*F77_COMMANDS[command](sandbox, out))
    assert r.rc == 0 and len(list(out.glob("*.json"))) == 3, (r.rc, r.out[-200:], r.err[-200:])


# ── F78 · import 가 출력 폴더의 목록을 읽지 못하면 '이미 있는 자산이 없다' 로 읽고 덮어쓴다
# strict 가 아니다: Python 3.11(Windows · Ubuntu)에서는 재현되지만 GitHub 의 Ubuntu · Python 3.13 에서는 통과했다 — 3.13 의
# Path.glob 은 구현이 바뀌어 이 시험의 방아쇠(목록 읽기 실패)가 같은 자리를 지나지 않는다. 결함은 3.11 에서 그대로다.
@known_defect("F78", strict=False)
def test_f78_an_output_folder_that_cannot_be_listed_is_not_read_as_empty(sandbox, monkeypatch):
    """`import --apply` 는 출력 폴더에 이미 있는 자산을 '중복' 으로 건너뛴다(덮어쓰지 않는다). 그 폴더의 목록을 읽지 못하면(권한 등)
    '이미 있는 것이 없다' 가 아니다 — 멈추고 이유를 말해야 한다(`--seed` 는 F46 이 그렇게 했다).
    지금: `Path.glob` 이 그 오류를 삼켜 빈 목록이 되고, 이미 있던 자산 파일을 새 내용으로 덮어쓴다. (`csvimport.list_profiles` 도
    같은 `glob` 을 쓴다 — 읽지 못한 프로파일 폴더가 '프로파일 없음' 이 된다.)"""
    import os
    out = sandbox / "out" / "f78"
    first = run_cli("import", "--csv", support.CSV_SAMPLE, "--out", out, "--as-of", AS_OF, "--apply")
    files = sorted(out.glob("*.json"))
    if first.rc != 0 or not files:
        pytest.fail(f"전제 깨짐: 첫 적용 실패 rc={first.rc} {first.err[-200:]}")
    mine = files[0]
    mine.write_text('{"asset_id": "%s", "note": "사람이 고쳐 둔 파일"}' % mine.stem, encoding="utf-8")
    kept = mine.read_bytes()
    real = os.scandir

    def scandir(path="."):
        if Path(path).resolve() == out.resolve():
            raise PermissionError(13, "Permission denied", str(path))
        return real(path)

    monkeypatch.setattr(os, "scandir", scandir)
    run_cli("import", "--csv", support.CSV_SAMPLE, "--out", out, "--as-of", AS_OF, "--apply")
    assert mine.read_bytes() == kept


def test_f78_control_a_listable_output_folder_keeps_the_existing_file(sandbox):
    """대조군: 목록을 읽을 수 있으면 이미 있는 파일은 중복으로 건너뛰고 그대로 둔다."""
    out = sandbox / "out" / "f78"
    run_cli("import", "--csv", support.CSV_SAMPLE, "--out", out, "--as-of", AS_OF, "--apply")
    mine = sorted(out.glob("*.json"))[0]
    mine.write_text('{"asset_id": "%s", "note": "사람이 고쳐 둔 파일"}' % mine.stem, encoding="utf-8")
    kept = mine.read_bytes()
    r = run_cli("import", "--csv", support.CSV_SAMPLE, "--out", out, "--as-of", AS_OF, "--apply")
    assert r.rc == 0 and mine.read_bytes() == kept


# ── F80 · 시점 비교가 계산 도중에 바뀐 정책을 섞어 쓴다 — 응답이 말하는 정책의 판과 줄을 만든 정책이 다를 수 있다
F80_DIFF = "/api/timeline/diff?before=2026-02-01"


def _f80_answer(c) -> dict:
    r = c.get(F80_DIFF)
    if r.status_code != 200:
        pytest.fail(f"전제 깨짐: 시점 비교 {r.status_code} {r.text[:200]}")
    return {k: v for k, v in r.json().items() if k != "seconds"}


# strict 가 아니다: 이 PC(Windows · WSL)에서는 매번 재현되지만 GitHub 의 Ubuntu 러너(3.11 · 3.13)에서는 재현되지 않아 통과했다 —
# 비교 도중에 끼어든 요청이 정책을 다시 읽는 때와 배경 전수 계산이 겹치는 때가 실행 환경의 속도에 달려 있다. 결함은 그대로다.
@known_defect("F80", strict=False)
def test_f80_a_policy_change_in_the_middle_of_a_comparison_does_not_mix_two_policies(web, sandbox, monkeypatch):
    """시점 비교의 응답은 `policy_version` 을 싣는다 — 그 줄들이 그 정책으로 만들어졌다는 말이다. 비교를 계산하는 도중에 다른 요청이
    새로 승인된 정책을 읽어 들이면(정책은 요청마다 다시 읽는다 — F15), 계산은 한 정책으로 끝내야 한다(시작할 때의 것이든 새 것이든,
    또는 다시 계산하든). 응답은 그것이 말하는 판의 정책으로 처음부터 계산한 답과 같아야 한다.
    지금: 줄마다 `CTX["policy"]` 를 다시 읽고, 기억해 두는 열쇠의 판은 계산 전에 · 응답의 판은 계산 뒤에 읽는다(잠금 밖) —
    앞 줄은 옛 정책 · 뒤 줄은 새 정책으로 만든 답이 새 정책의 판을 달고 나간다."""
    from otai import api
    c = web([FW49])                                     # 신선도 10일이면 '정보 오래됨' · 기본 365일이면 '비영향 확인'
    loose = _f80_answer(c)
    _approve(sandbox, "data", freshness_days=SHORT)
    strict = _f80_answer(c)
    if loose["policy_version"] == strict["policy_version"] or loose["changes"] == strict["changes"]:
        pytest.fail("전제 깨짐: 두 정책의 비교 결과가 같습니다 — 섞였는지 가릴 수 없습니다")
    back = run_cli("policy", "approve", "--candidate", "default", "--data", "data", "--as-of", AS_OF)
    if back.rc != 0 or _f80_answer(c) != loose:
        pytest.fail(f"전제 깨짐: 기본 정책으로 되돌리지 못했습니다 rc={back.rc} {back.err[-200:]}")
    c.post("/api/assets", json=_real_copy("t-bump"))    # 저장소를 바꿔 기억해 둔 비교를 비운다 — 다음 비교는 새로 계산한다
    c.delete("/api/assets/t-bump")
    real, flipped = api.decide_applicability, []

    def decide_and_flip_once(asset, advisory, *a, **k):
        if not flipped and k.get("as_of") == AS_OF:     # 뒤 시점의 첫 판정 직전에 — 정책이 바뀌고 다른 요청이 그것을 읽어 들인다
            flipped.append(1)
            _approve(sandbox, "data", freshness_days=SHORT)
            c.get("/api/context")
        return real(asset, advisory, *a, **k)

    monkeypatch.setattr(api, "decide_applicability", decide_and_flip_once)
    got = _f80_answer(c)
    monkeypatch.setattr(api, "decide_applicability", real)
    if not flipped:
        pytest.fail("전제 깨짐: 비교 도중에 정책을 바꾸지 못했습니다")
    whole = {loose["policy_version"]: loose, strict["policy_version"]: strict}
    assert got == whole.get(got["policy_version"]), (got["policy_version"], got["counts"], strict["counts"], loose["counts"])


def test_f80_control_without_a_change_in_the_middle_the_comparison_follows_the_policy(web, sandbox):
    """대조군: 도중에 바뀌지 않으면 비교는 승인된 정책을 따라가고 그 판을 싣는다(F15)."""
    c = web([FW49])
    loose = _f80_answer(c)
    _approve(sandbox, "data", freshness_days=SHORT)
    strict = _f80_answer(c)
    assert loose["policy_version"] != strict["policy_version"] and loose["changes"] != strict["changes"]
    assert _f80_answer(c) == strict


# ── F81 · 깨지거나 잘린 gzip Zeek 로그가 '읽지 못한 로그' 로 모이지 않고 추적 출력으로 샌다
def _f81_gz(sandbox: Path, damage: str) -> None:
    import gzip
    plain = _f27_zeek_logs(sandbox).read_bytes() * 40
    (sandbox / "zlogs" / "conn.log").unlink()
    raw = gzip.compress(plain)
    if damage == "truncated":
        raw = raw[:len(raw) // 2]
    elif damage == "corrupt":
        raw = raw[:len(raw) // 2] + bytes([raw[len(raw) // 2] ^ 0xFF]) + raw[len(raw) // 2 + 1:]
    elif damage == "bad-crc":
        raw = raw[:-8] + bytes(b ^ 0xFF for b in raw[-8:-4]) + raw[-4:]
    (sandbox / "zlogs" / "conn.log.gz").write_bytes(raw)


@known_defect("F81")
@pytest.mark.parametrize("damage", ["truncated", "corrupt", "bad-crc"])
def test_f81_a_damaged_gzip_log_is_reported_not_raised(sandbox, damage):
    """`zeek` 은 읽지 못한 로그를 이름과 이유로 모아 말하는 명령이다(`failed_logs`). 깨지거나 잘린 `.gz` 도 읽지 못한 로그다 —
    그 파일을 짚어 말하고(한 줄 거절이든 '읽지 못한 로그' 목록이든) 추적 출력으로 죽지 않는다.
    지금: `EOFError` · `zlib.error` · `BadGzipFile` 이 `scan_logs` 밖으로 샌다."""
    _f81_gz(sandbox, damage)
    rc, out, err = _o9_process(sandbox, "zeek", "--logs", "zlogs", "--as-of", AS_OF)
    assert "Traceback" not in err and "conn.log.gz" in out + err, (rc, err.strip().splitlines()[-1:])


def test_f81_control_a_sound_gzip_log_is_read(sandbox):
    """대조군: 멀쩡한 `.gz` 는 읽는다."""
    _f81_gz(sandbox, "none")
    rc, out, err = _o9_process(sandbox, "zeek", "--logs", "zlogs", "--as-of", AS_OF)
    assert rc == 0 and "Traceback" not in err and "conn" in out, (rc, out[-200:], err[-200:])


# ── F82 · dataclasses.replace 로 만든 토폴로지 사본이 원본의 인접 인덱스를 물려받는다
def _f82_entry(topo) -> str:
    return sorted(n.node_id for n in topo.nodes.values() if n.is_entry_point and topo.out_edges(n.node_id))[0]


@known_defect("F82")
def test_f82_a_copy_made_with_replace_answers_from_its_own_edges(sandbox):
    """`Topology` 는 엣지 목록에서 인접 인덱스를 만들어 `out_edges` · 경로 탐색이 그것을 읽는다. `dataclasses.replace(topo, edges=…)`
    로 엣지를 바꾼 사본은 **자기 엣지**로 답해야 한다 — 엣지를 전부 뺀 사본에서 나가는 연결이 있으면 안 된다.
    지금: 사본이 원본의 인덱스를 그대로 물려받아 뺀 엣지를 돌려준다(내용의 지문은 F22 가 사본마다 다시 만들게 했다 — 인덱스는 아니다).
    `otai/` 안에 그렇게 쓰는 곳은 지금 없다 — 숨은 결함이다('연결을 끊어 본' 사본을 만들기 시작하면 끊기지 않은 그래프로 답한다)."""
    import dataclasses
    from otai.topology import load_topology
    topo = load_topology(sandbox / TOPOLOGY)
    entry = _f82_entry(topo)
    cut = dataclasses.replace(topo, edges=())
    assert cut.edges == () and list(cut.out_edges(entry)) == [], list(cut.out_edges(entry))


def test_f82_control_a_topology_loaded_without_those_edges_has_none(sandbox):
    """대조군: 같은 내용을 파일에서 읽으면(엣지 없이) 나가는 연결이 없고, 원본에는 있다."""
    from otai.topology import load_topology
    topo = load_topology(sandbox / TOPOLOGY)
    entry = _f82_entry(topo)
    doc = support.load_body(TOPOLOGY)
    doc["edges"] = []
    (sandbox / "f82.json").write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    assert list(load_topology(sandbox / "f82.json").out_edges(entry)) == [] and list(topo.out_edges(entry))


# ── F85 · (거짓 안전) 통신 정보의 encrypted 가 글자면 평문도 미상도 아닌 것으로 읽혀 H02 가 꺼진다
def _f85_h02(encrypted) -> str:
    """fw48 의 서비스(Modbus/TCP 서버)의 `encrypted` 만 그 값으로 바꿔 매긴다. 'fired' · 'held' · 'off' · 'refused'(본문을 거절)."""
    from otai.repo import check_body
    body = support.load_body(asset_path(FW48))
    for service in body["network"]["services"]:
        service["encrypted"] = encrypted
    try:
        check_body(body)
        item = _f25_item(body)
    except ValueError:
        return "refused"
    if "H02" in item.fired_rules:
        return "fired"
    return "held" if "H02" in [p.rule_id for p in item.pending_escalations] else "off"


@known_defect("F85")
@pytest.mark.parametrize("value", ["false", "False", "no", "0", 0])
def test_f85_an_encrypted_field_that_is_not_a_boolean_does_not_switch_h02_off(value):
    """`encrypted` 는 참/거짓 칸이고 `null` 이 미상이다. `"false"`(글자)는 '평문이다' 라고 적으려던 것이다 — 거절하거나(오타는 오류 —
    F1 의 불리언 칸들이 그렇다) 받았다면 '암호화돼 있다' 로 읽으면 안 된다: H02(무인증 원격 쓰기가 중요 자산에 도달)가 말없이 꺼진다.
    지금: 저장소의 문도 읽는 쪽도 그대로 받고, `encrypted is False` 도 `is None` 도 아니어서 '평문 제어 서버 노출 없음'(FALSE) —
    P0 [H02 · H03] 이던 장비가 P1 [H03] 이 되고 H02 는 보류로도 남지 않는다."""
    if _f85_h02(False) != "fired":
        pytest.fail("전제 깨짐: 평문 서버(encrypted: false)에서 H02 가 발화해야 합니다")
    assert _f85_h02(value) != "off"


def test_f85_control_booleans_and_null_are_read_as_written():
    """대조군: `false` 는 평문(H02 발화) · `true` 는 암호화(H02 꺼짐) · `null` 은 미상(H02 보류)이다."""
    assert [_f85_h02(v) for v in (False, True, None)] == ["fired", "off", "held"]
