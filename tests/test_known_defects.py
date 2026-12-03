"""지금 열린 알려진 결함 F25~F40 — **올바른 동작**을 검사한다. 지금 코드는 어기므로 strict xfail 이다.

0.5단계를 마무리하며 찾았고, 사용자 결정(2026-12-02)대로 다음 묶음(0.5b)에서 고친다 (ADR-052 '남은 알려진 결함').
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
from test_defect_regressions import (EOL, FW48, FW49, SHORT, _approve, _decide_status, _f17b_folder,  # noqa: F401
                                     _f17b_stopped, _f17b_web_seed, _f18_load, _f18_reach, _f23_legacy, _f23_state,
                                     _o9_one_line, _o9_process, _o9b_write, _real_copy, _stored_unreadable_row, web)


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
    (logs / "conn.log").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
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
    """명령을 --store 와 함께 돌리고 (그 감사 행위의 기록 글자 — subject 와 detail, 있어야 하는 지문들) 을 돌려준다."""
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
    return " ".join("%s %s" % (e["subject"] or "", e["detail_json"]) for e in rows), digests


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
    """'규칙' 이라는 이름표가 정책의 판을 가리키는 자리. csv 는 '규칙 버전' 열의 값, 나머지는 '규칙(버전) <정책 판>' 의 이웃."""
    pv = _f28_policy_version()
    if fmt == "csv":
        head = rows[0] if rows else []
        col = head.index("규칙 버전") if "규칙 버전" in head else None
        return [] if col is None else [r[col] for r in rows[1:] if len(r) > col and r[col] == pv]
    joined = " ".join(" ".join(r) for r in rows) if rows else text
    return re.findall(r"규칙(?: 버전)? " + re.escape(pv), joined)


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
    import os
    import shutil
    import subprocess
    import sys
    path = REPO / "scripts" / script
    if script == "demo.py":
        (sandbox / "scripts").mkdir(exist_ok=True)
        path = Path(shutil.copy(path, sandbox / "scripts" / script))
    env = {**os.environ, "PYTHONPATH": str(REPO), "PYTHONUTF8": "1"}
    p = subprocess.run([sys.executable, "-X", "utf8", str(path), *map(str, argv)], cwd=sandbox, env=env,
                       capture_output=True, timeout=300)
    if p.returncode != 0:
        pytest.fail(f"전제 깨짐: {script} 실패 rc={p.returncode} {p.stderr.decode('utf-8', 'replace')[-300:]}")
    return p.stdout.decode("utf-8", "replace")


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


# ── F30 · '같은 연결을 두 번 지나야 닿는 길' 의 이유가 'max_hops 를 올려도 확인되지 않는다' 고 단정한다
# 표적 T 까지: 같은 연결(U→V)을 두 번 지나야 하는 6홉 길(V→U 가 자격증명을 주고 V→T 가 그것을 요구) + 따로 단순한 8홉 길.
F30_REUSE6 = [("E", "A"), ("A", "U"), ("U", "V"), ("V", "U", {"grants": ["credentials"]}),
              ("V", "T", {"requires": ["credentials"]})]
F30_SIMPLE8 = [("E", "Q1"), ("Q1", "Q2"), ("Q2", "Q3"), ("Q3", "Q4"), ("Q4", "Q5"), ("Q5", "Q6"), ("Q6", "Q7"),
               ("Q7", "T")]


@known_defect("F30")
def test_f30_a_reuse_route_does_not_rule_out_a_longer_simple_route(tmp_path):
    """5홉 안에 경로가 없고 가장 짧은 길(6홉)은 같은 연결을 두 번 지나야 한다. 그런데 따로 단순한 8홉 길이 있어 8홉으로 보면 '예' 다
    — 그러니 이유가 'max_hops 를 올려도 확인되지 않는다' 고 단정하면 거짓이다. 지금: 그렇게 말한다(판정은 '모름' 이라 거짓 안전은
    아니지만 다음 할 일을 막는다). 같은 모양의 문장을 O13 이 노출 · controls 쪽에서 고쳤다."""
    topo = _f18_load(tmp_path, F30_REUSE6 + F30_SIMPLE8)
    if _f18_reach(topo, max_hops=8).verdict is not Tri.TRUE:
        pytest.fail("전제 깨짐: 8홉으로 보면 단순한 길로 '예' 여야 합니다")
    r = _f18_reach(topo, max_hops=5)
    if r.verdict is not Tri.UNKNOWN:
        pytest.fail(f"전제 깨짐: 5홉 판정이 '모름' 이 아닙니다 {r.verdict}")
    assert "올려도" not in r.reason, r.reason


def test_f30_control_with_the_reuse_route_alone_raising_the_hops_does_not_help(tmp_path):
    """대조군: 같은 연결을 두 번 지나는 길만 있으면 홉 수를 늘려도 '모름' 이다 — 그때는 '올려도 확인되지 않는다' 가 사실이다.
    (`test_o11_a_route_that_needs_a_connection_twice_is_never_promised_to_resolve` 가 이 경우의 문장 '올려도' 를 요구한다 —
    F30 을 고치며 문장을 바꾸면 그 단언도 함께 본다.)"""
    topo = _f18_load(tmp_path, F30_REUSE6)
    assert [_f18_reach(topo, max_hops=h).verdict for h in (5, 8, 12)] == [Tri.UNKNOWN] * 3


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
    # 이름 → (입력 파일을 만들고 명령을 돌려주는 함수, 그 파일 이름). 고치기 전: KeyError · AttributeError · TypeError 추적 출력(16~22줄) · 종료 코드 1
    "topology-node-without-node_id": (lambda sb: _f31_paths(_f31_doc(sb, "f31-t1.json", TOPOLOGY, lambda d: d["nodes"][0].pop("node_id"))), "f31-t1.json"),
    "topology-is-a-list": (lambda sb: _f31_paths(_o9b_write(sb, "f31-t2.json", "[]")), "f31-t2.json"),
    "topology-edge-requires-a-number": (lambda sb: _f31_paths(_f31_doc(sb, "f31-t3.json", TOPOLOGY, lambda d: d["edges"][0].__setitem__("requires", 5))), "f31-t3.json"),
    "asset-without-asset_id": (lambda sb: _f31_decide(asset=_f31_doc(sb, "f31-a1.json", asset_path(FW48), lambda d: d.pop("asset_id"))), "f31-a1.json"),
    "asset-components-is-text": (lambda sb: _f31_decide(asset=_f31_doc(sb, "f31-a2.json", asset_path(FW48), lambda d: d.__setitem__("components", "x"))), "f31-a2.json"),
    "advisory-without-document": (lambda sb: _f31_decide(advisory=_f31_doc(sb, "f31-v1.json", A1, lambda d: d.pop("document"))), "f31-v1.json"),
    "advisory-is-a-list": (lambda sb: _f31_decide(advisory=_o9b_write(sb, "f31-v2.json", "[]")), "f31-v2.json"),
    "kev-is-a-list": (lambda sb: ["queue", "--assets", "fixtures/assets", "--advisory", A1, "--kev", _o9b_write(sb, "f31-k1.json", "[]"),
                                  "--as-of", AS_OF, "--data", "empty"], "f31-k1.json"),
    "site-profile-is-a-list": (lambda sb: ["topology", "--assets", "fixtures/assets", "--site", _o9b_write(sb, "f31-s1.json", "[]"),
                                           "--as-of", AS_OF, "--out", "out/f31.json"], "f31-s1.json"),
}


def _f31_one_line(sandbox: Path, make, name: str) -> None:
    """입력 오류의 모양(O9): 표준 출력은 비고 · 표준 오류는 한 줄 · 종료 코드 1 · 그 줄이 파일을 말하고 추적 출력이 아니다."""
    rc, out, lines = _o9_one_line(sandbox, make)
    assert (rc, out, len(lines)) == (1, "", 1), (rc, out[:80], lines[-2:])
    assert name in lines[0] and "Traceback" not in lines[0], lines[0]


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
    """대조군: `sources` 는 없는 권고문 파일을 이미 한 줄로 말한다 — 같은 검사가 통과한다."""
    rc, out, lines = _o9_one_line(sandbox, lambda sb: ["sources", "--advisory", "f32-missing.json"])
    assert rc == 1 and out == "" and lines and "f32-missing.json" in lines[0] and "Traceback" not in "".join(lines)


# ── F33 · 받을 수 없는 값을 말없이 받아 종료 코드 0 으로 지나간다
def _f33_valid_from_soon(sandbox: Path):
    return _f31_paths(_f31_doc(sandbox, "f33-soon.json", TOPOLOGY,
                               lambda d: d["edges"][0].__setitem__("evidence", {"valid_from": "soon"})))


def _f33_advisory_without_tracking(sandbox: Path):
    return _f31_decide(advisory=_f31_doc(sandbox, "f33-no-tracking.json", A1, lambda d: d["document"].pop("tracking")))


def _f33_site_profile_without_site(sandbox: Path):
    return ["topology", "--assets", "fixtures/assets", "--site", _o9b_write(sandbox, "f33-no-site.json", "{}"),
            "--as-of", AS_OF, "--out", "out/f33.json"]


F33_SILENT = {
    # 이름 → (명령을 만드는 함수, 표준 오류가 말해야 하는 것). 고치기 전: 종료 코드 0 · 표준 오류 빈칸
    "paths-as-of-banana": (lambda sb: ["paths", "--topology", TOPOLOGY, "--target", "cell-press", "--as-of", "banana",
                                       "--data", "empty"], "banana"),
    "edge-valid-from-soon": (_f33_valid_from_soon, "f33-soon.json"),
    "advisory-without-tracking": (_f33_advisory_without_tracking, "f33-no-tracking.json"),
    "site-profile-without-site": (_f33_site_profile_without_site, "f33-no-site.json"),
}


@known_defect("F33")
@pytest.mark.parametrize("case", sorted(F33_SILENT))
def test_f33_a_value_that_cannot_be_read_is_not_accepted_in_silence(sandbox, case):
    """읽을 수 없는 값을 말없이 받지 않는다 — 표준 오류에 그 값이나 파일을 말한다(추적 출력이 아니다). 멈출지 경고하고 갈지는
    고칠 때 정한다(`decide` · `queue` 의 --as-of 는 멈춘다). 지금: 종료 코드 0 · 표준 오류 빈칸으로 지나간다 — `paths --as-of banana`
    는 날짜로 거르지 않고, `valid_from: "soon"` 은 날짜가 아닌데 받고, tracking 없는 권고문과 site 키 없는 프로파일도 받는다."""
    make, culprit = F33_SILENT[case]
    rc, out, err = _o9_process(sandbox, *make(sandbox))
    lines = [ln for ln in err.splitlines() if ln.strip()]
    assert lines and any(culprit in ln for ln in lines) and "Traceback" not in err, (rc, lines[-2:])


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
@known_defect("F35")
def test_f35_the_readme_does_not_write_real_equipment_into_the_committed_examples():
    """엔지니어링 프로젝트 파일 · 자산대장 · 질문 답에서 만든 자산은 실제 설비 정보다 — 커밋된 예시 폴더(`fixtures/assets`)가 아니라
    git 이 무시하는 자리에 쓴다(ADR-052 F24 의 결정). 지금: README 의 `project … --apply --out fixtures/assets` 예시."""
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    assert [ln.strip() for ln in readme.splitlines() if re.search(r"--out\s+fixtures/assets\b", ln)] == []


def test_f35_control_the_readme_already_sends_imports_and_ask_to_out_assets():
    """대조군: 자산대장 가져오기 예시와 `ask` 의 저장 자리는 이미 `out/assets` 다 — 같은 읽기가 찾는다."""
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    assert re.search(r"import --csv .*--out out/assets", readme) and "`out/assets/<id>.json`" in readme


# ── F36 · 저장소의 문이 엔진이 읽지 못하는 잎 값(숫자인 lifecycle_status)을 받는다 — 받은 뒤 행동 큐가 503 이 된다
@known_defect("F36")
def test_f36_the_store_door_refuses_a_leaf_value_the_engine_cannot_read(web):
    """F23 의 문은 그릇(객체 · 목록)의 모양만 본다. `lifecycle_status` 가 숫자인 본문은 받지만 엔진은 그 값을 읽지 못한다 —
    문이 이유와 함께 400 으로 돌려보내야 웹이 선다. 지금: 200 으로 받고 행동 큐 · 노출 목록이 503 이 된다(지우면 풀린다)."""
    c = web()
    body = _real_copy("x-life")
    body["lifecycle_status"] = 5
    r = c.post("/api/assets", json=body)
    assert r.status_code == 400 and "x-life" in r.text, (r.status_code, r.text[:200])
    assert _f23_state(c) == {"assets": 200, "context": 200, "actions": 200, "exposures": 200, "stored": 12}


def test_f36_control_a_readable_lifecycle_value_is_accepted(web):
    """대조군: 글자 값(`"eol"`)이면 받고 웹이 그대로 선다."""
    c = web()
    body = _real_copy("x-life")
    body["lifecycle_status"] = "eol"
    assert c.post("/api/assets", json=body).status_code == 200
    assert _f23_state(c) == {"assets": 200, "context": 200, "actions": 200, "exposures": 200, "stored": 13}


# ── F37 · 전수 계산이 뒤 단계(강제규칙 짝짓기)에서 실패하면 503 이 어느 자산인지 말하지 못한다
def _f37_stored_leaf(r) -> None:
    """검사를 거치지 않고 들어온 행 — 읽을 수 있는 본문을 넣은 뒤 `lifecycle_status` 만 숫자로 바꾼다."""
    body = _real_copy("x-life")
    r.put(body, AS_OF)
    body["lifecycle_status"] = 5
    r.conn.execute("UPDATE asset_row SET body_json = ? WHERE asset_id = ?",
                   (json.dumps(body, ensure_ascii=False), "x-life"))
    r.conn.commit()


@known_defect("F37")
def test_f37_a_sweep_that_fails_after_the_per_asset_step_names_the_asset(web):
    """전수 계산이 실패하면 503 이 '어느 자산인지와 고치는 길' 을 말한다(F15 · F23). 지금: 자산을 하나씩 읽는 단계 **뒤**(강제규칙
    짝짓기)에서 실패하면 파이썬 오류 문장만 있다 — `'int' object has no attribute 'lower'`."""
    r = web([FW48], prepare=_f37_stored_leaf).get("/api/actions")
    if r.status_code != 503:
        pytest.fail(f"전제 깨짐: 행동 큐가 503 이 아닙니다 ({r.status_code})")
    assert "x-life" in r.text, r.text[:300]


def test_f37_control_a_failure_in_the_per_asset_step_already_names_the_asset(web):
    """대조군(F15): 자산을 하나씩 읽는 단계의 실패(`network` 가 숫자)는 이미 그 자산을 말한다."""
    r = web([FW49, FW48], prepare=_stored_unreadable_row).get("/api/actions")
    assert r.status_code == 503 and FW49 in r.text


# ── F38 · scripts/inventory.py 가 읽지 못하는 저장된 행을 실제 자산으로 세고, 판정 단계에서 추적 출력으로 멈춘다
def _f38_inventory(sandbox: Path, tmp_path: Path, *, unreadable: bool, script: Path = None) -> tuple:
    """fw48(합성) 하나 — unreadable=True 면 읽지 못하는 행 x-legacy 를 더한 DB 로 inventory.py 를 돌린다. (rc, 표준 출력, 표준 오류)."""
    import os
    import subprocess
    import sys
    from otai.repo import Repo
    db = tmp_path / "inv.db"
    r = Repo(str(db))
    try:
        r.put(support.load_body(asset_path(FW48)), AS_OF)
        if unreadable:
            _f23_legacy("components-is-a-string")(r)
    finally:
        r.close()
    env = {**os.environ, "PYTHONPATH": str(REPO), "PYTHONUTF8": "1"}
    p = subprocess.run([sys.executable, "-X", "utf8", str(script or REPO / "scripts" / "inventory.py"),
                        "--db", str(db), "--advisory", "data/csaf/cisa/2026"],
                       cwd=sandbox, env=env, capture_output=True, timeout=300)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


@known_defect("F38")
def test_f38_inventory_names_an_unreadable_row_and_does_not_count_it_as_real(sandbox, tmp_path):
    """목록이 읽지 못하는 행(`error` 칸 — F23)을 실제 장비로 세지 않고, 그 행을 이름으로 말하고, 추적 출력으로 멈추지 않는다.
    지금: '실제 인벤토리 1개' 로 센 뒤 판정 단계에서 AttributeError 추적 출력으로 멈춘다."""
    rc, out, err = _f38_inventory(sandbox, tmp_path, unreadable=True)
    real = re.search(r"실제 인벤토리 (\d+)개", out)
    assert "Traceback" not in err and "x-legacy" in out + err, (rc, err[-300:])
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
    import os
    import subprocess
    import sys
    env = {**os.environ, "PYTHONPATH": str(REPO), "PYTHONUTF8": "1"}
    p = subprocess.run([sys.executable, "-X", "utf8", str(script), "--db", str(db), "--advisory", "data/csaf/cisa/2026"],
                       cwd=sandbox, env=env, capture_output=True, timeout=300)
    if p.returncode != 0:
        pytest.fail(f"전제 깨짐: inventory.py 실패 {p.returncode} {p.stderr.decode('utf-8', 'replace')[-300:]}")
    return p.stdout.decode("utf-8", "replace")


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
