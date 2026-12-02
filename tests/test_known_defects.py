"""알려진 결함 F1~F9 — **올바른 동작**을 검사한다. 지금 코드는 어기므로 strict xfail 이다.

고치면 그 테스트가 통과(XPASS)하고 strict 라서 실패로 알린다 → known_defect 표시와
known_defects.KNOWN_DEFECTS 항목을 함께 지운다. 0.5단계에서 전부 고친다.

전제가 깨진 경우(테스트가 엉뚱한 이유로 실패하는 경우)는 pytest.fail 로 알린다 —
xfail(raises=AssertionError) 에 걸리지 않아 '실패' 로 보인다.
"""
import ast
import contextlib
import csv
import io
import json
import re
import struct
import sys
from pathlib import Path

import pytest

import support
from known_defects import KNOWN_DEFECTS, known_defect
from support import A1, AS_OF, ASSET_IDS, KEV, REPO, TOPOLOGY, asset_path, priority_item, run_cli
from test_adversarial import files_under, make_zip
from otai.logic import Tri


def test_every_known_defect_has_a_test():
    src = Path(__file__).read_text(encoding="utf-8")
    assert [f for f in KNOWN_DEFECTS if f'@known_defect("{f}"' not in src] == []


# ── F1 · 사이트 프로파일의 불리언 칸을 bool() 로 읽는다 — 문자열 "false" 가 참이 된다 (false safe)
def _expect_value_error(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    except Exception as exc:                                    # noqa: BLE001
        raise AssertionError(f"ValueError 가 아니라 {type(exc).__name__} 가 났습니다: {exc}") from exc
    raise AssertionError("거부되지 않았습니다")


# JSON 불리언(true·false)이 아닌 값 전부. "true"·1 이 있어야 '문자열은 조용히 거짓으로 읽는' 수정이 통과하지 못한다.
F1_VALUES = ["false", "False", "no", "아니오", "true", 1, 0, None]
F1_IDS = ["str-false", "str-False", "str-no", "str-아니오", "str-true", "int-1", "int-0", "null"]
F1_FIELDS = [("site", "conduits_complete"), ("zones", "is_critical"),
             ("zones", "is_entry_point"), ("conduits", "legitimate")]


def _site_with(tmp_path: Path, where: str, field: str, value) -> Path:
    """site-fixtures.json 의 불리언 칸 하나만 바꾼 사본."""
    doc = support.load_body(support.SITE)
    target = doc["site"] if where == "site" else doc[where][0]
    target[field] = value
    p = tmp_path / "site.json"
    p.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    return p


@pytest.mark.parametrize("value", [True, False])
@pytest.mark.parametrize("where,field", F1_FIELDS)
def test_f1_control_json_booleans_load(tmp_path, where, field, value):
    """대조군: JSON true·false 는 읽히고 그 값 그대로 실린다 — 안 그러면 아래 거부 테스트가 공허하다."""
    from otai.site import load_site
    site = load_site(_site_with(tmp_path, where, field, value))
    got = (site.conduits_complete if where == "site"
           else getattr((site.zones if where == "zones" else site.conduits)[0], field))
    assert got is value


@pytest.mark.parametrize("value", F1_VALUES, ids=F1_IDS)
@pytest.mark.parametrize("where,field", F1_FIELDS)
def test_f1_site_profile_rejects_non_boolean(tmp_path, where, field, value):
    from otai.site import load_site
    _expect_value_error(load_site, _site_with(tmp_path, where, field, value))


@pytest.mark.parametrize("value", ["false", "False", "no", "아니오"])
def test_f1_string_false_is_not_complete(tmp_path, value):
    """끝까지: 문자열로 적은 conduits_complete 로는 토폴로지가 만들어지지 않는다 ('닿지 않는다' 가 나올 길이 없다)."""
    _expect_value_error(lambda: support.site_topology(tmp_path, value, drop_conduits=True))


# 같은 모양의 형제 — 토폴로지 파일과 구역 선언 파일도 불리언 칸을 bool() 로 읽었다 (같이 고친다)
F1_SIBLINGS = [("topology", "nodes", "is_entry_point"), ("topology", "edges", "legitimate"),
               ("zonemap", "zones", "is_entry_point"), ("zonemap", "zones", "is_critical")]
F1_SIBLING_IDS = ["topology-node-is_entry_point", "topology-edge-legitimate",
                  "zonemap-is_entry_point", "zonemap-is_critical"]
ZONEMAP = "fixtures/topology/4sics-zones.json"


def _sibling_with(tmp_path: Path, kind: str, where: str, field: str, value) -> Path:
    """참조 토폴로지 / 4SICS 구역 선언의 불리언 칸 하나(첫 항목)만 바꾼 사본."""
    doc = support.load_body(TOPOLOGY if kind == "topology" else ZONEMAP)
    doc[where][0][field] = value
    p = tmp_path / f"{kind}.json"
    p.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    return p


def _load_sibling(kind: str, path: Path):
    if kind == "topology":
        from otai.topology import load_topology
        return load_topology(path)
    from otai.zonemap import load_zonemap
    return load_zonemap(path)


@pytest.mark.parametrize("value", [True, False])
@pytest.mark.parametrize("kind,where,field", F1_SIBLINGS, ids=F1_SIBLING_IDS)
def test_f1_control_sibling_json_booleans_load(tmp_path, kind, where, field, value):
    """대조군: 두 파일도 JSON true·false 는 읽히고 그 값 그대로 실린다."""
    loaded = _load_sibling(kind, _sibling_with(tmp_path, kind, where, field, value))
    first_id = support.load_body(TOPOLOGY)["nodes"][0]["node_id"]
    obj = {"nodes": lambda: loaded.nodes[first_id], "edges": lambda: loaded.edges[0],
           "zones": lambda: loaded.rules[0]}[where]()
    assert getattr(obj, field) is value


@pytest.mark.parametrize("value", ["false", "true", 0, 1, None],
                         ids=["str-false", "str-true", "int-0", "int-1", "null"])
@pytest.mark.parametrize("kind,where,field", F1_SIBLINGS, ids=F1_SIBLING_IDS)
def test_f1_topology_and_zonemap_reject_non_boolean(tmp_path, kind, where, field, value):
    _expect_value_error(_load_sibling, kind, _sibling_with(tmp_path, kind, where, field, value))


# ── F2 · CLI 가 기준 시점 이후에 KEV 에 오른 항목을 그 시점 판정에 쓴다
QUEUE_FW48 = ["queue", "--assets", asset_path("melsec-iqr-fw48"), "--advisory", A1,
              "--lens", "default", "--data", "empty", "--as-of", AS_OF]


def test_f2_control_kev_known_on_as_of_shows_up(sandbox):
    """대조군: 기준 시점 당일 등재된 KEV 는 보여야 한다 — 안 보이면 F2 테스트가 공허하다."""
    r = run_cli(*QUEUE_FW48, "--kev", support.kev_file(sandbox / "k-past", [("CVE-2025-15080", "2026-09-11")]))
    assert r.rc == 0, r.err
    assert "KEV: CVE-2025-15080" in r.out


def test_f2_queue_ignores_kev_added_after_as_of(sandbox):
    none = run_cli(*QUEUE_FW48, "--kev", support.kev_file(sandbox / "k-none", []))
    late = run_cli(*QUEUE_FW48, "--kev", support.kev_file(sandbox / "k-late", [("CVE-2025-15080", "2026-09-12")]))
    if none.rc != 0 or late.rc != 0:
        pytest.fail(f"전제 깨짐: queue 실행 실패 {none.err}{late.err}")
    assert late.out == none.out, "기준 시점 다음 날 등재된 KEV 가 판정에 들어갔습니다"


def test_f2_report_ignores_kev_added_after_as_of(sandbox):
    outs = []
    for name, entries in (("k-none", []), ("k-late", [("CVE-2025-15080", "2026-09-12")])):
        r = run_cli("report", "--assets", asset_path("melsec-iqr-fw48"), "--advisory", A1,
                    "--kev", support.kev_file(sandbox / name, entries), "--data", "empty",
                    "--out", f"out/{name}.csv", "--as-of", AS_OF)
        if r.rc != 0:
            pytest.fail(f"전제 깨짐: report 실행 실패 {r.err}")
        outs.append((sandbox / f"out/{name}.csv").read_bytes())
    assert outs[1] == outs[0], "기준 시점 다음 날 등재된 KEV 가 보고서에 들어갔습니다"


def test_f2_control_report_shows_kev_known_on_as_of(sandbox):
    """대조군: 기준 시점 당일 등재된 KEV 는 보고서 KEV 칸에 보여야 한다 — 안 보이면 F2 report 테스트가 공허하다."""
    r = run_cli("report", "--assets", asset_path("melsec-iqr-fw48"), "--advisory", A1,
                "--kev", support.kev_file(sandbox / "k-past", [("CVE-2025-15080", "2026-09-11")]),
                "--data", "empty", "--out", "out/k-past.csv", "--as-of", AS_OF)
    assert r.rc == 0, r.err
    rows = list(csv.DictReader(io.StringIO((sandbox / "out/k-past.csv").read_text(encoding="utf-8-sig"))))
    assert any("CVE-2025-15080" in row["KEV"] for row in rows), rows


def test_f2_cli_and_device_server_never_use_an_unfiltered_kev():
    """소스로 지키는 것 — `controls` 는 KEV 가 출력에 드러나지 않아(H01 을 가리키는 점검 항목이 없다) 행동으로 볼 수 없다.

    ① cli.py · server.py 에서 `load_kev(` 를 부르는 줄은 같은 줄에서 `kev_at(` 을 거친다.
    ② cli.py 의 `_kev(` 호출은 전부 둘째 인자가 `args.as_of` 다 (다른 날짜를 주면 거르지 않는 것과 같다).
    """
    bare = [f"{name}:{n}" for name in ("cli.py", "server.py")
            for n, line in enumerate((REPO / "otai" / name).read_text(encoding="utf-8").splitlines(), 1)
            if "load_kev(" in line and "kev_at(" not in line]
    assert bare == [], f"기준 시점으로 거르지 않은 KEV 읽기: {bare}"
    calls = re.findall(r"(?<!def )\b_kev\(([^()]*)\)", (REPO / "otai" / "cli.py").read_text(encoding="utf-8"))
    assert len(calls) == 4, f"_kev 호출이 넷(queue · report · controls · policy preview)이 아닙니다: {calls}"
    wrong = [c for c in calls if c.split(",")[-1].strip() != "args.as_of"]
    assert wrong == [], f"_kev 의 둘째 인자가 args.as_of 가 아닙니다: {wrong}"


def _kev_arg_is_filtered(tree: ast.AST, call: ast.Call) -> bool:
    """evaluate_priority(...) 의 kev= 가 kev_at(...) 을 거친 값인가 (직접 부르거나, 그 이름에 대입한 값이 전부 kev_at 을 거쳤거나)."""
    def has_kev_at(node):
        return any(isinstance(n, ast.Call) and getattr(n.func, "id", getattr(n.func, "attr", "")).endswith("kev_at")
                   for n in ast.walk(node))
    kw = next((k.value for k in call.keywords if k.arg == "kev"), None)
    if kw is None or has_kev_at(kw):
        return kw is not None
    if not isinstance(kw, ast.Name):
        return False
    assigned = [n.value for n in ast.walk(tree) if isinstance(n, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == kw.id for t in n.targets)]
    return bool(assigned) and all(has_kev_at(v) for v in assigned)


@pytest.mark.parametrize("script", ["build_ui.py", "demo.py", "inventory.py"])
def test_f2_scripts_judge_with_a_filtered_kev(script):
    """scripts/ 의 세 스크립트도 판정(evaluate_priority)에 KEV 를 넘긴다 — 넘기는 값은 kev_at 을 거친 것이어야 한다.
    (스크립트는 테스트에서 돌리지 않는다 — 소스 구조로 지킨다.)"""
    tree = ast.parse((REPO / "scripts" / script).read_text(encoding="utf-8"))
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
             and getattr(n.func, "id", getattr(n.func, "attr", "")) == "evaluate_priority"]
    if not calls:
        pytest.fail(f"전제 깨짐: {script} 가 evaluate_priority 를 부르지 않는다")
    bad = [c.lineno for c in calls if not _kev_arg_is_filtered(tree, c)]
    assert bad == [], f"{script}: 거르지 않은 KEV 로 판정하는 줄 {bad}"


# 행동으로 지키는 것 — policy preview · ask(장치 입력 서버). KEV 는 자동 탐색(data/kev 의 최신)으로만 들어간다.
def _auto_kev(sandbox: Path, added: str) -> None:
    """sandbox 의 data/kev 에 가장 최신 스냅샷으로 잡히는 합성 KEV 를 둔다 (CVE-2025-15080 · dateAdded=added)."""
    support.kev_file(sandbox / "data" / "kev", [("CVE-2025-15080", added)])


def _preview_changes(sandbox: Path) -> int:
    """r08pcpu 의 사본(공정 안전 영향 low — H03 과 H01 의 P0 상향이 서지 않게)에 H01 하한을 P0 으로 올린 후보를 미리본다.
    KEV 가 판정에 들어가면 H01 이 P1 로 서고 후보에서는 P0 이 된다 → '변경 1건'. 안 들어가면 변경 0건."""
    body = support.load_body(asset_path("melsec-iqr-r08pcpu"))
    body["operations"]["safety_criticality"] = "low"
    (sandbox / "pv").mkdir(exist_ok=True)
    (sandbox / "pv" / "melsec-iqr-r08pcpu.json").write_text(json.dumps(body, ensure_ascii=False), encoding="utf-8")
    (sandbox / "h01-p0.json").write_text(json.dumps({"hard_rule_floors": {"H01": "P0"}}), encoding="utf-8")
    r = run_cli("policy", "preview", "--candidate", "h01-p0.json", "--assets", "pv", "--advisory", A1,
                "--topology", TOPOLOGY, "--as-of", AS_OF)
    m = re.search(r"검사 (\d+)건 · 변경 (\d+)건", r.out)
    if r.rc != 0 or not m or m.group(1) != "1":
        pytest.fail(f"전제 깨짐: policy preview 실행 실패 rc={r.rc} {r.out}{r.err}")
    return int(m.group(2))


def test_f2_control_policy_preview_sees_kev_known_on_as_of(sandbox):
    """대조군: 기준 시점 당일 등재된 KEV 는 미리보기에 들어간다 (변경 1건) — 아니면 아래 테스트가 공허하다."""
    _auto_kev(sandbox, "2026-09-11")
    assert _preview_changes(sandbox) == 1


def test_f2_policy_preview_ignores_kev_added_after_as_of(sandbox):
    _auto_kev(sandbox, "2026-09-12")
    assert _preview_changes(sandbox) == 0, "기준 시점 다음 날 등재된 KEV 가 미리보기 판정에 들어갔습니다"


def _ask_fired(sandbox: Path, monkeypatch) -> list:
    """`otai ask` 를 실제 명령으로 띄우되 소켓은 열지 않고(HTTPServer 를 바꿔 끼움), 서버가 쓰는 judge() 로 r08pcpu 를 판정한다."""
    from otai import server
    from otai.model import load_asset

    class NoSocket:
        def __init__(self, *a, **k): pass
        def serve_forever(self): pass
        def server_close(self): pass

    monkeypatch.setattr(server, "HTTPServer", NoSocket)
    r = run_cli("ask", "--advisory", A1, "--topology", TOPOLOGY, "--as-of", AS_OF, "--no-open")
    if r.rc != 0:
        pytest.fail(f"전제 깨짐: ask 실행 실패 {r.rc} {r.err}")
    rows = server.judge(load_asset(sandbox / asset_path("melsec-iqr-r08pcpu")))
    return rows["judgments"][0]["fired"]


def test_f2_control_ask_sees_kev_known_on_as_of(sandbox, monkeypatch):
    """대조군: 당일 등재된 KEV 로는 H01 이 선다."""
    _auto_kev(sandbox, "2026-09-11")
    assert "H01" in _ask_fired(sandbox, monkeypatch)


def test_f2_ask_ignores_kev_added_after_as_of(sandbox, monkeypatch):
    _auto_kev(sandbox, "2026-09-12")
    assert "H01" not in _ask_fired(sandbox, monkeypatch), "기준 시점 다음 날 등재된 KEV 로 H01 이 섰습니다"


# 기준 시점에는 기본값이 없다 (사용자 결정 12-02) — 날짜를 쓰는 명령은 전부 --as-of 를 받는다
def _parse(*argv):
    """명령을 돌리지 않고 인자만 읽는다 (ask · web 은 서버를 띄운다). argparse 가 거부하면 종료 코드를 돌려준다."""
    from otai import cli
    err = io.StringIO()
    try:
        with contextlib.redirect_stderr(err):
            return cli.build_parser().parse_args([str(a) for a in argv])
    except SystemExit as exc:
        return exc.code


@pytest.mark.parametrize("argv", [("ask",), ("web",)], ids=["ask", "web"])
def test_f2_ask_and_web_require_as_of(argv):
    got = _parse(*argv)
    assert got == 2, f"--as-of 없이 받아들였습니다 (기준 시점 {getattr(got, 'as_of', None)!r} 로 판정한다)"
    assert _parse(*argv, "--as-of", AS_OF).as_of == AS_OF


def test_f2_policy_preview_requires_as_of(sandbox):
    r = run_cli("policy", "preview", "--assets", asset_path("melsec-iqr-fw48"), "--advisory", A1)
    assert (r.rc, r.out) == (2, "") and "--as-of" in r.err, (r.rc, r.out, r.err)


def test_f2_policy_audit_log_requires_as_of(sandbox):
    """approve · rollback 은 감사 로그(--store)를 남길 때만 기준 시점을 쓴다 — 그때는 받는다. 아무것도 승인되지 않는다."""
    (sandbox / "ok.json").write_text("{}", encoding="utf-8")
    r = run_cli("policy", "approve", "--candidate", "ok.json", "--data", "pol", "--store", "audit.db")
    assert r.rc == 2 and "--as-of" in r.err and not (sandbox / "pol").exists(), (r.rc, r.err)


def test_f2_control_policy_subcommands_that_never_read_the_date_run_without_it(sandbox):
    """대조군: show 와, 감사 로그 없는 approve · rollback 은 기준 시점을 읽지 않는다 — 요구하지 않는다."""
    (sandbox / "ok.json").write_text("{}", encoding="utf-8")
    assert run_cli("policy", "show").rc == 0
    a = run_cli("policy", "approve", "--candidate", "ok.json", "--data", "pol")
    assert a.rc == 0, a.err
    version = (sandbox / "pol" / "policy" / "current").read_text(encoding="utf-8").strip()
    assert run_cli("policy", "rollback", "--data", "pol", "--to", version).rc == 0


# ── F3 · 정책이 강제규칙 하한을 낮추거나 임계값으로 발화를 끈다 (사용자 결정: 막는다)
@known_defect("F3")
def test_f3_policy_cannot_lower_a_hard_rule_floor():
    from otai.policy import DEFAULT_POLICY, Policy
    try:
        pol = Policy(hard_rule_floors={**DEFAULT_POLICY.hard_rule_floors, "H04": "P4"})
    except ValueError:
        return                                  # 고친 모양 1: 낮추는 정책은 만들 수 없다
    it = priority_item("melsec-iqr-eol-remote", policy=pol)
    assert (it.bucket, it.fired_rules) == ("P1", ["H04"]), "정책이 발화한 H04 를 내렸습니다"


@known_defect("F3")
def test_f3_policy_threshold_cannot_unfire_a_hard_rule():
    from otai.policy import Policy
    try:
        pol = Policy(vendor_critical_cvss=9.5)   # r08pcpu 최대 CVSS 9.4 — 범위 안이면서 H03 을 끄는 값 (10.1 은 'CVSS 0~10 범위 검사' 만 넣어도 거부돼 잘못된 수정을 통과시켰다)
    except ValueError:
        return                                  # 고친 모양 1: 발화를 끄는 임계값은 거부한다
    it = priority_item("melsec-iqr-r08pcpu", True, policy=pol)
    assert (it.bucket, it.fired_rules) == ("P1", ["H03"]), "정책 임계값이 H03 발화를 껐습니다"


# ── F4 · 보고서가 수식 문자를 소독하지 않는다 (CSV·xlsx 주입)
FORMULA = '=HYPERLINK("http://evil.example","x")'


def poisoned_fw48(dst_dir: Path) -> Path:
    body = support.load_body(asset_path("melsec-iqr-fw48"))
    body["location"]["zone"] = FORMULA
    dst_dir.mkdir(parents=True, exist_ok=True)
    p = dst_dir / "melsec-iqr-fw48.json"
    p.write_text(json.dumps(body, ensure_ascii=False), encoding="utf-8")
    return p


def _cells(text: str):
    return [c for row in csv.reader(io.StringIO(text)) for c in row]


@known_defect("F4")
def test_f4_report_csv_neutralizes_formulas(sandbox):
    p = poisoned_fw48(sandbox / "poisoned")
    r = run_cli("report", "--assets", p, "--advisory", A1, "--kev", KEV, "--data", "empty",
                "--out", "out/p.csv", "--as-of", AS_OF)
    cells = _cells((sandbox / "out/p.csv").read_text(encoding="utf-8-sig")) if r.rc == 0 else []
    if not any(FORMULA in c for c in cells):
        pytest.fail("전제 깨짐: 오염시킨 구역 값이 CSV 에 없다 — 테스트를 고쳐야 한다")
    assert "'" + FORMULA in cells, "수식이 소독되지 않았습니다"


@known_defect("F4")
def test_f4_report_xlsx_writes_no_formula_cells(sandbox):
    openpyxl = pytest.importorskip("openpyxl")
    p = poisoned_fw48(sandbox / "poisoned")
    r = run_cli("report", "--assets", p, "--advisory", A1, "--kev", KEV, "--data", "empty",
                "--out", "out/p.xlsx", "--as-of", AS_OF)
    if r.rc != 0:
        pytest.fail(f"전제 깨짐: report 실행 실패 {r.err}")
    wb = openpyxl.load_workbook(sandbox / "out/p.xlsx")
    formulas = [(ws.title, c.coordinate) for ws in wb.worksheets for row in ws.iter_rows()
                for c in row if c.data_type == "f"]
    assert formulas == [], f"수식 셀이 생겼습니다: {formulas[:5]}"


@known_defect("F4")
def test_f4_api_actions_csv_neutralizes_formulas(make_client, sandbox):
    poisoned_fw48(sandbox / "poisoned")
    c = make_client(sandbox / "poisoned")
    cells = _cells(c.get("/api/actions.csv").content.decode("utf-8-sig"))
    if not any(FORMULA in x for x in cells):
        pytest.fail("전제 깨짐: 오염시킨 구역 값이 /api/actions.csv 에 없다 — 테스트를 고쳐야 한다")
    assert "'" + FORMULA in cells, "수식이 소독되지 않았습니다"


# ── F5 · zip 이 아니거나 크기를 속인 입력에서 BadZipFile 이 새고 빈 파일이 남는다
def _expect_unsafe(fn, *args):
    from otai.safeio import UnsafeInput
    try:
        fn(*args)
    except UnsafeInput:
        return
    except Exception as exc:                                    # noqa: BLE001
        raise AssertionError(f"UnsafeInput 이 아니라 {type(exc).__name__} 가 샜습니다: {exc}") from exc
    raise AssertionError("거부되지 않았습니다")


@known_defect("F5")
def test_f5_non_zip_is_unsafe_input(tmp_path):
    from otai.safeio import inspect_zip
    p = tmp_path / "not.zip"
    p.write_bytes(b"this is not a zip")
    _expect_unsafe(inspect_zip, p)


@known_defect("F5")
def test_f5_verify_bundle_reports_non_zip(sandbox, tmp_path):
    from otai.bundle import verify_bundle
    _, pub = support.fixed_keys(sandbox)
    p = tmp_path / "not.zip"
    p.write_bytes(b"garbage")
    try:
        res = verify_bundle(p, pub)
    except Exception as exc:                                    # noqa: BLE001
        raise AssertionError(f"{type(exc).__name__} 가 샜습니다 — VerifyResult(ok=False) 여야 합니다") from exc
    assert res.ok is False


def _forge_size(path: Path, fake: int):
    """멤버 1개짜리 zip 의 선언 크기(로컬 헤더 +22, 중앙 디렉터리 +24)를 작게 고친다."""
    data = bytearray(path.read_bytes())
    struct.pack_into("<I", data, data.find(b"PK\x03\x04") + 22, fake)
    struct.pack_into("<I", data, data.rfind(b"PK\x01\x02") + 24, fake)
    path.write_bytes(bytes(data))


@known_defect("F5")
def test_f5_forged_size_rejected_and_leaves_nothing(tmp_path):
    from otai.safeio import safe_extract
    z = make_zip(tmp_path / "f.zip", [("a.bin", b"\0" * 1_000_000)])
    _forge_size(z, 1000)
    out = tmp_path / "out"
    _expect_unsafe(safe_extract, z, out)
    assert files_under(out) == [], files_under(out)


# ── F6 · SQLite INSERT OR REPLACE 로 append-only 판정 기록을 덮어쓴다
@known_defect("F6")
def test_f6_insert_or_replace_cannot_overwrite_a_decision(tmp_path):
    s = support.store_with_rows(tmp_path / "s.db")
    try:
        row = s.conn.one("SELECT * FROM decision ORDER BY id LIMIT 1")
        cols = ("id", "asset_id", "advisory_id", "as_of", "status", "rule_version",
                "parser_version", "input_hash", "card_json")
        vals = [row[c] for c in cols]
        vals[4] = "not_affected_confirmed"
        try:
            s.conn.execute(f"INSERT OR REPLACE INTO decision ({', '.join(cols)}) "
                           f"VALUES ({', '.join('?' * len(cols))})", vals)
        except s.conn.integrity_error:
            return
        after = s.conn.one("SELECT status FROM decision WHERE id = ?", (row["id"],))["status"]
    finally:
        s.close()
    raise AssertionError(f"INSERT OR REPLACE 가 판정 기록을 덮어썼습니다: {row['status']} → {after}")


# ── F7 · method "project" 가 설정값으로 다뤄지지 않는다 (사용자 결정: 설정값으로 취급)
@known_defect("F7")
def test_f7_project_method_is_claimed_like_project_file(tmp_path):
    from otai.applicability import decide_applicability
    from otai.csaf import load_advisory
    from otai.model import load_asset
    body = support.load_body(asset_path("melsec-iqr-fw49"))

    def status(method):
        b = json.loads(json.dumps(body))
        for comp in b["components"]:
            comp["method"] = method
        p = tmp_path / f"fw49-{method}.json"
        p.write_text(json.dumps(b, ensure_ascii=False), encoding="utf-8")
        return decide_applicability(load_asset(p), load_advisory(REPO / A1), AS_OF).status

    claimed = status("project_file")
    if claimed == "not_affected_confirmed":
        pytest.fail("전제 깨짐: project_file 도 '비영향 확인' 에 도달한다 — ADR-038 규칙부터 확인")
    assert status("project") == claimed, "'project' 가 설정값으로 다뤄지지 않습니다"


# ── F8 · render·topology 파일이 Windows 에서 CRLF 로 저장된다 (Linux 에서는 이미 LF → 그냥 통과)
@known_defect("F8", condition=sys.platform == "win32")
def test_f8_render_and_topology_files_use_lf(sandbox):
    (sandbox / "out").mkdir(exist_ok=True)   # render 는 부모 폴더를 만들지 않는다 (F9)
    r1 = run_cli("render", "--topology", TOPOLOGY, "--target", "plc-fw48",
                 "--out", "out/render.html", "--no-attack", "--as-of", AS_OF)
    r2 = run_cli("topology", "--assets", *[asset_path(a) for a in ASSET_IDS], "--site", support.SITE,
                 "--out", "out/topology.json", "--as-of", AS_OF)
    if r1.rc != 0 or r2.rc != 0:
        pytest.fail(f"전제 깨짐: {r1.err}{r2.err}")
    crlf = [n for n in ("out/render.html", "out/topology.json") if b"\r\n" in (sandbox / n).read_bytes()]
    assert crlf == [], f"CRLF 로 저장됐습니다: {crlf}"


# ── F9 · render 가 --out 의 부모 폴더를 만들지 않는다 (다른 쓰기 명령은 만든다 — Task 2 에서 발견)
@known_defect("F9")
def test_f9_render_creates_parent_dir(sandbox):
    try:
        r = run_cli("render", "--topology", TOPOLOGY, "--target", "plc-fw48",
                    "--out", "new/dir/render.html", "--no-attack", "--as-of", AS_OF)
    except FileNotFoundError as exc:
        raise AssertionError(f"부모 폴더가 없어 쓰지 못했습니다: {exc}") from exc
    assert r.rc == 0, r.err
    assert (sandbox / "new/dir/render.html").is_file()
