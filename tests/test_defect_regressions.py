"""고친 결함의 회귀 테스트 — **올바른 동작**을 검사한다 (ADR-052).

0단계 · 0.5단계와 그 뒤에 찾아 고친 결함 F1~F24 · F30 · F36 · F37 · F41~F52(F10 은 test_invariants.py 의 3b 절)와 같이 고친 항목(O9 · O9b · O10~O13)의
테스트다. 고치기 전 코드에서 실패하는 것을 보고 고쳤고, 대부분은 그동안 strict xfail('알려진 결함')로 세워 두었다가
고친 커밋에서 표시를 뗐다. 같은 결함이 되돌아오면 실패로 알린다. 지금 열린 결함은 test_known_defects.py 에 있다.

전제가 깨진 경우(테스트가 엉뚱한 이유로 실패하는 경우)는 pytest.fail 로 알린다.
"""
import ast
import contextlib
import csv
import io
import json
import re
import struct
import zipfile
from pathlib import Path

import pytest

import support
from support import A1, AS_OF, ASSET_IDS, KEV, REPO, TOPOLOGY, asset_path, priority_item, run_cli
from test_adversarial import files_under, make_zip
from otai.logic import Tri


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


# ── F3 · 정책이 강제규칙 하한을 낮추거나 임계값으로 발화를 끈다 (사용자 결정: 막는다 — 만들 때 ValueError)
def _policy(**kw):
    from otai.policy import Policy
    return Policy(**kw)


def _floors(**kw):
    from otai.policy import DEFAULT_POLICY
    return {**DEFAULT_POLICY.hard_rule_floors, **kw}


def _base(**kw):
    from otai.policy import DEFAULT_POLICY
    return {**DEFAULT_POLICY.base_bucket, **kw}


def test_f3_policy_cannot_lower_a_hard_rule_floor():
    _expect_value_error(lambda: _policy(hard_rule_floors=_floors(H04="P4")))


def test_f3_policy_threshold_cannot_unfire_a_hard_rule():
    # r08pcpu 최대 CVSS 9.4 — 범위 안이면서 H03 을 끄는 값 (10.1 은 'CVSS 0~10 범위 검사' 만 넣어도 거부돼 잘못된 수정을 통과시켰다)
    _expect_value_error(lambda: _policy(vendor_critical_cvss=9.5))


F3_REJECTED = [   # (이름, Policy 인자를 만드는 함수) — 하나라도 받아들이면 등급이 내려가거나 발화가 꺼지거나 값이 뜻을 잃는다
    ("floor-H01-P2", lambda: {"hard_rule_floors": _floors(H01="P2")}),
    ("floor-H02-P1", lambda: {"hard_rule_floors": _floors(H02="P1")}),
    ("floor-H03-P2", lambda: {"hard_rule_floors": _floors(H03="P2")}),
    ("floor-H05-P3", lambda: {"hard_rule_floors": _floors(H05="P3")}),
    ("floor-pending-bucket", lambda: {"hard_rule_floors": _floors(H04="P?")}),   # P? 는 엔진만 쓴다 — 순서로는 P1 위라 '올림' 으로 샌다
    ("floor-unknown-bucket", lambda: {"hard_rule_floors": _floors(H04="P9")}),
    ("floor-unknown-rule", lambda: {"hard_rule_floors": _floors(H99="P0")}),
    ("floor-not-a-string", lambda: {"hard_rule_floors": _floors(H04=1)}),
    ("floor-not-a-dict", lambda: {"hard_rule_floors": ["P0"]}),
    ("cvss-9.01", lambda: {"vendor_critical_cvss": 9.01}),
    ("cvss-10.1", lambda: {"vendor_critical_cvss": 10.1}),
    ("cvss-nan", lambda: {"vendor_critical_cvss": float("nan")}),            # nan 과의 비교는 늘 거짓 → H03 이 꺼진다
    ("cvss-inf", lambda: {"vendor_critical_cvss": float("inf")}),
    ("cvss-negative", lambda: {"vendor_critical_cvss": -0.1}),
    ("cvss-bool", lambda: {"vendor_critical_cvss": True}),
    ("cvss-string", lambda: {"vendor_critical_cvss": "9.0"}),
    ("cvss-none", lambda: {"vendor_critical_cvss": None}),
    ("hops-4", lambda: {"max_hops": 4}),                                     # 홉을 줄이면 경로를 덜 찾는다
    ("hops-0", lambda: {"max_hops": 0}),
    ("hops-bool", lambda: {"max_hops": True}),
    ("hops-float", lambda: {"max_hops": 5.0}),
    ("hops-string", lambda: {"max_hops": "5"}),
    ("freshness-0", lambda: {"freshness_days": 0}),
    ("freshness-negative", lambda: {"freshness_days": -1}),
    ("freshness-bool", lambda: {"freshness_days": True}),
    ("freshness-float", lambda: {"freshness_days": 365.0}),
    ("freshness-string", lambda: {"freshness_days": "365"}),
    ("base-lower-unknown-to-P4", lambda: {"base_bucket": _base(insufficient_information="P4")}),   # 모르는 것을 '종결' 등급으로
    ("base-lower-confirmed-to-P3", lambda: {"base_bucket": _base(affected_confirmed="P3")}),
    ("base-all-P4", lambda: {"base_bucket": {k: "P4" for k in _base()}}),
    ("base-missing-status", lambda: {"base_bucket": {k: v for k, v in _base().items() if k != "affected_confirmed"}}),
    ("base-unknown-status", lambda: {"base_bucket": _base(no_such_status="P0")}),
    ("base-pending-bucket", lambda: {"base_bucket": _base(candidate="P?")}),
    ("base-unknown-bucket", lambda: {"base_bucket": _base(candidate="P9")}),
    ("base-not-a-dict", lambda: {"base_bucket": "P4"}),
]


@pytest.mark.parametrize("make", [m for _, m in F3_REJECTED], ids=[n for n, _ in F3_REJECTED])
def test_f3_policy_rejects_what_lowers_or_unfires(make):
    _expect_value_error(lambda: _policy(**make()))


@pytest.mark.parametrize("body", [
    '{"hard_rule_floors": {"H01": "P1", "H02": "P0", "H03": "P1", "H04": "P4", "H05": "P1"}}',
    '{"vendor_critical_cvss": 9.5}',
    '{"vendor_critical_cvss": NaN}',          # json 은 NaN 을 읽는다 — 파일로도 들어온다
    '[]', '42',                               # JSON 객체가 아닌 정책 파일
], ids=["floor", "cvss", "nan", "not-an-object-list", "not-an-object-number"])
def test_f3_load_policy_rejects_a_lowering_file(tmp_path, body):
    from otai.policy import load_policy
    p = tmp_path / "policy.json"
    p.write_text(body, encoding="utf-8")
    _expect_value_error(load_policy, p)


def test_f3_cli_refuses_to_approve_a_lowering_policy(sandbox):
    (sandbox / "bad.json").write_text('{"vendor_critical_cvss": 9.5}', encoding="utf-8")
    try:
        r = run_cli("policy", "approve", "--candidate", "bad.json", "--data", "pol")
    except ValueError as exc:
        raise AssertionError(f"ValueError 가 명령 밖으로 샜습니다 — 이유를 말하고 2 로 끝나야 합니다: {exc}") from exc
    assert (r.rc, (sandbox / "pol").exists()) == (2, False), (r.rc, r.out, r.err)
    assert "vendor_critical_cvss" in r.err


def test_f3_an_approved_policy_that_lowers_is_not_silently_used(tmp_path):
    """검사가 생기기 전에 승인해 둔 정책 파일이 디스크에 남아 있을 수 있다 — 조용히 쓰지도, 조용히 기본값으로 바꾸지도 않는다."""
    from otai.policy import active_policy
    d = tmp_path / "policy" / "aaaaaaaaaaaa"
    d.mkdir(parents=True)
    (d / "policy.json").write_text('{"vendor_critical_cvss": 9.5}', encoding="utf-8")
    (tmp_path / "policy" / "current").write_text("aaaaaaaaaaaa", encoding="utf-8")
    _expect_value_error(active_policy, tmp_path)


def test_f3_queue_stops_on_an_approved_policy_that_lowers(sandbox):
    """판정 명령은 그런 정책을 만나면 이유를 말하고 멈춘다 — 기본 정책으로 몰래 바꿔 계속하지 않는다."""
    d = sandbox / "pol" / "policy" / "aaaaaaaaaaaa"
    d.mkdir(parents=True)
    (d / "policy.json").write_text('{"vendor_critical_cvss": 9.5}', encoding="utf-8")
    (sandbox / "pol" / "policy" / "current").write_text("aaaaaaaaaaaa", encoding="utf-8")
    try:
        r = run_cli("queue", "--assets", asset_path("melsec-iqr-fw48"), "--advisory", A1,
                    "--kev", KEV, "--data", "pol", "--as-of", AS_OF)
    except ValueError as exc:
        raise AssertionError(f"ValueError 가 명령 밖으로 샜습니다: {exc}") from exc
    assert isinstance(r.rc, str) and "vendor_critical_cvss" in r.rc and r.out == "", (r.rc, r.out)


def test_f3_control_default_policy_matches_the_engine():
    """대조군: 정책이 '기본값' 으로 삼는 하한·기본 등급이 엔진의 표와 같다 — 다르면 '기본보다 낮다' 는 검사가 엉뚱한 기준을 본다."""
    from otai.policy import DEFAULT_POLICY
    from otai.priority import BASE_BUCKET, HARD_RULES
    assert DEFAULT_POLICY.hard_rule_floors == {r.rule_id: r.floor for r in HARD_RULES}
    assert DEFAULT_POLICY.base_bucket == BASE_BUCKET


def test_f3_policy_lookup_tables_match_the_engine():
    """정책이 '기본보다 낮은가' 를 재는 대조표 넷은 엔진의 값을 손으로 옮겨 적은 것이다 (import 방향 때문에).
    대조표가 어긋나면 내리는 정책이 통과한다 — 표 자체를 엔진과 맞대어 본다."""
    from otai import paths, policy, priority
    assert getattr(policy, "_FLOOR_OF_RULE", None) == {r.rule_id: r.floor for r in priority.HARD_RULES}
    assert getattr(policy, "_BASE_OF_STATUS", None) == priority.BASE_BUCKET
    assert getattr(policy, "_VENDOR_CRITICAL_CVSS", None) == policy.DEFAULT_POLICY.vendor_critical_cvss
    assert getattr(policy, "_MAX_HOPS", None) == paths.MAX_HOPS == policy.DEFAULT_POLICY.max_hops


def test_f3_control_policy_file_that_is_a_json_string_is_rejected(tmp_path):
    """대조군: 글자 하나짜리 JSON("x")은 예전에도 '알 수 없는 필드' 로 거부됐다 — 그대로다."""
    from otai.policy import load_policy
    p = tmp_path / "policy.json"
    p.write_text('"x"', encoding="utf-8")
    _expect_value_error(load_policy, p)


# 복구 길 — 검사가 생기기 전에 승인된(또는 손으로 고친) 정책이 current 일 때 빠져나올 수 있어야 한다
BAD_ID, GOOD_ID = "aaaaaaaaaaaa", "bbbbbbbbbbbb"


def _stuck_policy_dir(sandbox: Path) -> Path:
    """current = 안전 하한을 어기는 정책(aaaaaaaaaaaa) · 옆에 멀쩡한 정책(bbbbbbbbbbbb)."""
    root = sandbox / "pol" / "policy"
    for pid, body in ((BAD_ID, '{"vendor_critical_cvss": 9.5}'), (GOOD_ID, '{"basis": "멀쩡한 정책"}')):
        (root / pid).mkdir(parents=True)
        (root / pid / "policy.json").write_text(body, encoding="utf-8")
    (root / "current").write_text(BAD_ID, encoding="utf-8")
    return root


def _current(root: Path) -> str:
    return (root / "current").read_text(encoding="utf-8").strip()


QUEUE_POL = ["queue", "--assets", asset_path("melsec-iqr-fw48"), "--advisory", A1, "--kev", KEV,
             "--data", "pol", "--as-of", AS_OF]


def test_f3_rollback_gets_out_of_a_lowering_current_policy(sandbox):
    root = _stuck_policy_dir(sandbox)
    r = run_cli("policy", "rollback", "--data", "pol", "--to", GOOD_ID)
    assert (r.rc, _current(root)) == (0, GOOD_ID), (r.rc, r.out, r.err)
    q = run_cli(*QUEUE_POL)
    assert q.rc == 0 and "melsec-iqr-fw48" in q.out, (q.rc, q.err)


def test_f3_approve_gets_out_of_a_lowering_current_policy(sandbox):
    root = _stuck_policy_dir(sandbox)
    (sandbox / "good.json").write_text('{"basis": "새로 승인"}', encoding="utf-8")
    r = run_cli("policy", "approve", "--data", "pol", "--candidate", "good.json")
    assert r.rc == 0 and _current(root) not in (BAD_ID, ""), (r.rc, r.out, r.err)
    assert run_cli(*QUEUE_POL).rc == 0


def test_f3_rollback_to_a_lowering_policy_is_refused(sandbox):
    root = _stuck_policy_dir(sandbox)
    (root / "current").write_text(GOOD_ID, encoding="utf-8")
    r = run_cli("policy", "rollback", "--data", "pol", "--to", BAD_ID)
    assert (r.rc, _current(root)) == (2, GOOD_ID) and "vendor_critical_cvss" in r.err, (r.rc, r.out, r.err)


def test_f3_control_rollback_to_a_missing_policy_still_fails_plainly(sandbox):
    """대조군: 없는 정책으로의 롤백은 예전처럼 '실패' 와 1 이다."""
    root = _stuck_policy_dir(sandbox)
    r = run_cli("policy", "rollback", "--data", "pol", "--to", "cccccccccccc")
    assert (r.rc, _current(root)) == (1, BAD_ID) and "실패" in r.out


def test_f3_show_says_one_line_for_a_lowering_current_policy(sandbox):
    _stuck_policy_dir(sandbox)
    try:
        r = run_cli("policy", "show", "--data", "pol")
    except ValueError as exc:
        raise AssertionError(f"ValueError 가 명령 밖으로 샜습니다: {exc}") from exc
    assert (r.rc, r.out) == (2, "") and r.err.count("\n") == 1 and "vendor_critical_cvss" in r.err, (r.rc, r.err)


def test_f3_web_stops_with_one_line_for_a_lowering_current_policy(sandbox, tmp_path, monkeypatch):
    """웹앱은 시작할 때 승인된 정책을 읽는다 (`web` 명령은 --data, 안 주면 ./data — F14c). 어기는 정책이면 traceback 이 아니라 한 줄로 멈춘다."""
    pytest.importorskip("fastapi")
    uvicorn = pytest.importorskip("uvicorn")
    from otai import api
    root = _stuck_policy_dir(sandbox)
    (sandbox / "data" / "policy").mkdir(parents=True)
    for name in (BAD_ID, GOOD_ID):
        (sandbox / "data" / "policy" / name).mkdir()
        (sandbox / "data" / "policy" / name / "policy.json").write_text(
            (root / name / "policy.json").read_text(encoding="utf-8"), encoding="utf-8")
    (sandbox / "data" / "policy" / "current").write_text(BAD_ID, encoding="utf-8")
    monkeypatch.setattr(api, "ROOT", sandbox)
    monkeypatch.setattr(api, "find_bundle", lambda *a, **k: None)
    started = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: started.append(1))
    try:
        r = run_cli("web", "--advisory", A1, "--db", tmp_path / "w.db", "--topology", TOPOLOGY,
                    "--kev", KEV, "--as-of", AS_OF, "--no-open")
    except ValueError as exc:
        raise AssertionError(f"ValueError 가 명령 밖으로 샜습니다: {exc}") from exc
    finally:
        for key in ("repo", "store"):
            if api.CTX.get(key) is not None:
                api.CTX[key].close()
    assert isinstance(r.rc, str) and "vendor_critical_cvss" in r.rc and "\n" not in r.rc and started == [], (r.rc, started)


F3_ALLOWED = [   # (이름, Policy 인자, 자산, 토폴로지, 기대 버킷, 기대 발화) — 올리는 쪽·발화가 느는 쪽은 받아들이고 그대로 반영된다
    ("raise-H04-to-P0", lambda: {"hard_rule_floors": _floors(H04="P0")}, "melsec-iqr-eol-remote", False, "P0", ["H04"]),
    ("floors-partial", lambda: {"hard_rule_floors": {"H04": "P0"}}, "melsec-iqr-r08pcpu", True, "P1", ["H03"]),
    ("cvss-lower-fires-more", lambda: {"vendor_critical_cvss": 8.0}, "melsec-iqr-r08pcpu", True, "P1", ["H03"]),
    ("cvss-int-9", lambda: {"vendor_critical_cvss": 9}, "melsec-iqr-r08pcpu", True, "P1", ["H03"]),
    ("hops-more", lambda: {"max_hops": 8}, "melsec-iqr-fw48", True, "P0", ["H02", "H03"]),
    ("base-raise", lambda: {"base_bucket": _base(insufficient_information="P2")}, "melsec-iqr-fw48", True, "P0", ["H02", "H03"]),
]


@pytest.mark.parametrize("make,asset_id,with_topo,bucket,rules", [c[1:] for c in F3_ALLOWED],
                         ids=[c[0] for c in F3_ALLOWED])
def test_f3_control_raising_is_allowed(make, asset_id, with_topo, bucket, rules):
    it = priority_item(asset_id, with_topo, policy=_policy(**make()))
    assert (it.bucket, it.fired_rules) == (bucket, rules)


# ── F4 · 보고서가 수식 문자를 소독하지 않는다 (CSV·xlsx 주입)
# 스프레드시트가 수식으로 읽는 첫 글자 전부 (OWASP): = + - @ 탭. (CR 은 CSV 를 다시 읽을 때 줄바꿈과 섞여 단위 테스트로만 본다.)
FORMULAS = ['=HYPERLINK("http://evil.example","x")', "+1+1", "-1+1", "@SUM(1)", "\t=1+1"]
FORMULA_IDS = ["equals", "plus", "minus", "at", "tab"]


def poisoned_fw48(dst_dir: Path, formula: str) -> Path:
    body = support.load_body(asset_path("melsec-iqr-fw48"))
    body["location"]["zone"] = formula
    dst_dir.mkdir(parents=True, exist_ok=True)
    p = dst_dir / "melsec-iqr-fw48.json"
    p.write_text(json.dumps(body, ensure_ascii=False), encoding="utf-8")
    return p


def _cells(text: str):
    return [c for row in csv.reader(io.StringIO(text, newline="")) for c in row]


def _assert_neutralized(cells, formula):
    """오염 값이 들어간 칸은 전부 `'` + 원문 **그대로**여야 한다 — 값이 빠지거나 잘려도, 원문 칸이 하나라도 남아도 실패."""
    if not any(formula in c for c in cells if isinstance(c, str)):
        pytest.fail("전제 깨짐: 오염시킨 구역 값이 출력에 없다 — 테스트를 고쳐야 한다")
    assert formula not in cells, "수식이 소독되지 않은 칸이 있습니다"
    assert "'" + formula in cells, "소독된 값이 원문 그대로가 아닙니다"


@pytest.mark.parametrize("value,expected", [
    ("\tcmd", "'\tcmd"), ("\rcmd", "'\rcmd"),          # 탭·CR 로 시작 — lstrip 뒤에 보면 닿지 않던 항목
])
def test_f4_sanitize_decides_on_the_original_first_character(value, expected):
    from otai.safeio import is_formula, sanitize_csv_cell
    assert (sanitize_csv_cell(value), is_formula(value)) == (expected, True)


@pytest.mark.parametrize("value,expected", [
    ("=1+1", "'=1+1"), ("  =1+1", "'  =1+1"), ("\t=1", "'\t=1"), (" \t-1", "' \t-1"),   # 앞 공백 뒤의 수식 문자도 그대로 막는다
    ("PLC-1", "PLC-1"), ("a=b", "a=b"), ("12", "12"), ("", ""), (None, ""), (" 가공", " 가공"), (3, "3"),
])
def test_f4_control_sanitize_keeps_other_values(value, expected):
    """대조군: 이미 막던 값은 계속 막고, 수식이 아닌 값은 건드리지 않는다."""
    from otai.safeio import sanitize_csv_cell
    assert sanitize_csv_cell(value) == expected


@pytest.mark.parametrize("formula", FORMULAS, ids=FORMULA_IDS)
def test_f4_report_csv_neutralizes_formulas(sandbox, formula):
    p = poisoned_fw48(sandbox / "poisoned", formula)
    r = run_cli("report", "--assets", p, "--advisory", A1, "--kev", KEV, "--data", "empty",
                "--out", "out/p.csv", "--as-of", AS_OF)
    if r.rc != 0:
        pytest.fail(f"전제 깨짐: report 실행 실패 {r.err}")
    _assert_neutralized(_cells((sandbox / "out/p.csv").read_bytes().decode("utf-8-sig")), formula)


@pytest.mark.parametrize("formula", FORMULAS, ids=FORMULA_IDS)
def test_f4_report_xlsx_writes_no_formula_cells(sandbox, formula):
    openpyxl = pytest.importorskip("openpyxl")
    p = poisoned_fw48(sandbox / "poisoned", formula)
    r = run_cli("report", "--assets", p, "--advisory", A1, "--kev", KEV, "--data", "empty",
                "--out", "out/p.xlsx", "--as-of", AS_OF)
    if r.rc != 0:
        pytest.fail(f"전제 깨짐: report 실행 실패 {r.err}")
    wb = openpyxl.load_workbook(sandbox / "out/p.xlsx")
    cells = [c for ws in wb.worksheets for row in ws.iter_rows() for c in row]
    formulas = [(c.parent.title, c.coordinate) for c in cells if c.data_type == "f"]
    assert formulas == [], f"수식 셀이 생겼습니다: {formulas[:5]}"
    _assert_neutralized([c.value for c in cells], formula)
    assert {c.data_type for c in cells if c.value == "'" + formula} == {"s"}, "소독된 값이 문자열 셀이 아닙니다"


@pytest.mark.parametrize("formula", FORMULAS, ids=FORMULA_IDS)
def test_f4_api_actions_csv_neutralizes_formulas(make_client, sandbox, formula):
    poisoned_fw48(sandbox / "poisoned", formula)
    c = make_client(sandbox / "poisoned")
    _assert_neutralized(_cells(c.get("/api/actions.csv").content.decode("utf-8-sig")), formula)


# 가져오기 — 같은 함수(sanitize_csv_cell · is_formula)를 자산대장을 들여올 때도 쓴다. 판정이 바뀌면 안 된다.
def _import_register(sandbox: Path, name: str, tab_columns=()) -> dict:
    """예시 대장(첫 장비 줄)의 지정한 칸 앞에 탭을 넣어 `import --csv --apply` 로 들여온다. {파일이름: 바이트}."""
    lines = (sandbox / support.CSV_SAMPLE).read_text(encoding="utf-8-sig").splitlines()
    header = lines[0].split(",")
    row = lines[1].split(",")
    for col in tab_columns:
        row[header.index(col)] = "\t" + row[header.index(col)]
    (sandbox / name).mkdir()
    (sandbox / name / "register.csv").write_text("\n".join([lines[0], ",".join(row)]) + "\n", encoding="utf-8")
    try:
        r = run_cli("import", "--csv", f"{name}/register.csv", "--out", f"{name}/assets", "--as-of", AS_OF, "--apply")
    except Exception as exc:                                    # noqa: BLE001
        raise AssertionError(f"가져오기가 {type(exc).__name__} 로 죽었습니다: {exc}") from exc
    assert r.rc == 0, (r.rc, r.out, r.err)
    return {p.name: p.read_bytes() for p in sorted((sandbox / name / "assets").glob("*.json"))}


@pytest.mark.parametrize("columns", [("모델", "펌웨어"), ("자산id",), ("자산id", "제조사", "모델", "펌웨어", "구역")],
                         ids=["model-firmware", "id", "every-identifying-cell"])
def test_f4_import_ignores_leading_tabs_like_before(sandbox, columns):
    """칸 앞의 탭은 가져올 때 다듬어진다 — 탭이 든 대장과 없는 대장이 **같은 자산 파일**(따라서 같은 판정)을 만든다.

    내보내기 규칙(원문 첫 글자)을 가져오기에 그대로 쓰면 모델이 `'<탭>R08PCPU` 로 들어가 판정이 '적용 확인' 에서
    '정보 부족' 으로 내려가고, 자산 id 칸의 탭은 Windows 에서 파일 이름이 되어 `--apply` 가 죽는다.
    """
    from otai.applicability import decide_applicability
    from otai.csaf import load_advisory
    from otai.model import load_asset
    clean = _import_register(sandbox, "clean")
    tabbed = _import_register(sandbox, "tabbed", columns)
    assert list(clean) == ["plc-line1-01.json"] and tabbed == clean
    d = decide_applicability(load_asset(sandbox / "tabbed/assets/plc-line1-01.json"), load_advisory(REPO / A1), AS_OF)
    assert d.status == "affected_confirmed"


def _imported_model(raw: str):
    """CSV 와 엑셀이 함께 쓰는 뒤 단계(build_report_from_rows)를 직접 부른다 — 엑셀 가져오기도 이 함수를 지난다."""
    from otai.csvimport import build_report_from_rows
    rep = build_report_from_rows(["자산id", "제조사", "모델"], [(2, {"자산id": "a-1", "제조사": "V", "모델": raw})], "t")
    return rep.results[0].asset["identity"]["model_raw"], rep.sanitized_count


@pytest.mark.parametrize("raw", ["\t=1+1", "  =1+1"], ids=["tab-formula", "space-formula"])
def test_f4_import_decides_on_the_trimmed_text(raw):
    """가져오기는 다듬은 글자로 판단한다: 앞의 탭·공백을 다듬은 뒤 수식 문자로 시작하면 `'` + 다듬은 글자로 들어온다
    (예전에는 `'` 뒤에 탭·공백이 그대로 남았다)."""
    assert _imported_model(raw) == ("'=1+1", 1)


@pytest.mark.parametrize("raw,stored,count", [("=1+1", "'=1+1", 1), ("\tR08PCPU", "R08PCPU", 0), (" R08PCPU ", "R08PCPU", 0)],
                         ids=["formula", "tab-plain", "space-plain"])
def test_f4_control_import_keeps_what_it_did(raw, stored, count):
    """대조군: 수식은 예전처럼 무해화되고, 수식이 아닌 칸은 앞뒤 공백·탭만 다듬어 그대로 들어온다."""
    assert _imported_model(raw) == (stored, count)


# ── F5 · zip 이 아니거나 깨진·조작된 입력에서 표준 라이브러리 예외가 새고 풀다 만 파일이 남는다
def _expect_unsafe(fn, *args):
    from otai.safeio import UnsafeInput
    try:
        fn(*args)
    except UnsafeInput:
        return
    except Exception as exc:                                    # noqa: BLE001
        raise AssertionError(f"UnsafeInput 이 아니라 {type(exc).__name__} 가 샜습니다: {exc}") from exc
    raise AssertionError("거부되지 않았습니다")


def test_f5_non_zip_is_unsafe_input(tmp_path):
    from otai.safeio import inspect_zip
    p = tmp_path / "not.zip"
    p.write_bytes(b"this is not a zip")
    _expect_unsafe(inspect_zip, p)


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


def test_f5_forged_size_rejected_and_leaves_nothing(tmp_path):
    from otai.safeio import safe_extract
    z = make_zip(tmp_path / "f.zip", [("a.bin", b"\0" * 1_000_000)])
    _forge_size(z, 1000)
    out = tmp_path / "out"
    _expect_unsafe(safe_extract, z, out)
    assert files_under(out) == [], files_under(out)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["f.zip"], "풀다 만 폴더가 남았습니다"


def _member_span(path: Path, name: str):
    """멤버의 압축 데이터가 파일 안에서 차지하는 (시작, 길이)."""
    with zipfile.ZipFile(path) as zf:
        info = zf.getinfo(name)
    raw = path.read_bytes()
    n, m = struct.unpack_from("<HH", raw, info.header_offset + 26)
    return info.header_offset + 30 + n + m, info.compress_size


def _flip(path: Path, offset: int):
    data = bytearray(path.read_bytes())
    data[offset] ^= 0xFF
    path.write_bytes(bytes(data))


def _patch_headers(path: Path, local_off: int, central_off: int, fmt: str, value: int):
    """멤버 1개짜리 zip 의 로컬 헤더·중앙 디렉터리의 같은 칸을 고친다."""
    data = bytearray(path.read_bytes())
    struct.pack_into(fmt, data, data.find(b"PK\x03\x04") + local_off, value)
    struct.pack_into(fmt, data, data.rfind(b"PK\x01\x02") + central_off, value)
    path.write_bytes(bytes(data))


def _broken_zip(tmp_path: Path, case: str) -> Path:
    """중앙 디렉터리는 멀쩡해서 사전 검사(inspect_zip)를 지나고, **풀 때** 표준 라이브러리가 예외를 던지는 zip."""
    z = tmp_path / "b.zip"
    if case == "stored-crc":            # 둘째 멤버의 내용 1바이트가 바뀜 → BadZipFile(Bad CRC-32). 첫 멤버는 이미 풀린 뒤다
        make_zip(z, [("ok.txt", b"ok"), ("bad.bin", b"B" * 1000)], compression=zipfile.ZIP_STORED)
        start, size = _member_span(z, "bad.bin")
        _flip(z, start + size // 2)
    elif case == "deflate-corrupt":     # 압축 스트림이 깨짐 → zlib.error 또는 BadZipFile
        make_zip(z, [("ok.txt", b"ok"), ("bad.bin", bytes(range(256)) * 40)])
        start, size = _member_span(z, "bad.bin")
        for off in range(start, start + size, 7):
            _flip(z, off)
    elif case == "encrypted-flag":      # 암호 플래그(bit 0) → RuntimeError(password required)
        make_zip(z, [("a.bin", b"A" * 100)])
        _patch_headers(z, 6, 8, "<H", 1)
    else:                               # unknown-method: 압축 방식 99 → NotImplementedError
        make_zip(z, [("a.bin", b"A" * 100)])
        _patch_headers(z, 8, 10, "<H", 99)
    return z


BROKEN = ["stored-crc", "deflate-corrupt", "encrypted-flag", "unknown-method"]


@pytest.mark.parametrize("case", BROKEN)
def test_f5_control_broken_zip_passes_the_pre_check(tmp_path, case):
    """대조군: 이 zip 들은 중앙 디렉터리만 보는 사전 검사를 지난다 — 그래서 풀 때의 처리를 검사하게 된다."""
    from otai.safeio import inspect_zip
    assert len(inspect_zip(_broken_zip(tmp_path, case))) >= 1


@pytest.mark.parametrize("case", BROKEN)
def test_f5_broken_member_is_unsafe_and_leaves_nothing(tmp_path, case):
    from otai.safeio import safe_extract
    z = _broken_zip(tmp_path, case)
    out = tmp_path / "out"
    out.mkdir()
    (out / "keep.txt").write_bytes(b"keep")              # 대상 폴더에 이미 있던 파일
    _expect_unsafe(safe_extract, z, out)
    assert [(p.name, p.read_bytes()) for p in files_under(out)] == [("keep.txt", b"keep")], \
        "풀다 만 파일이 남았거나 있던 파일이 바뀌었습니다"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["b.zip", "out"], "풀다 만 폴더가 남았습니다"


def test_f5_control_good_zip_extracts_into_an_existing_dir(tmp_path):
    """대조군: 멀쩡한 zip 은 전부 풀리고, 대상 폴더에 있던 파일은 그대로다 (임시 폴더는 남지 않는다)."""
    from otai.safeio import safe_extract
    z = make_zip(tmp_path / "g.zip", [("a.txt", b"a"), ("d/b.txt", b"b"), ("d/e/", b"")])
    out = tmp_path / "out"
    out.mkdir()
    (out / "keep.txt").write_bytes(b"keep")
    assert safe_extract(z, out) == ["a.txt", "d/b.txt"]
    assert sorted((p.relative_to(out).as_posix(), p.read_bytes()) for p in files_under(out)) == \
        [("a.txt", b"a"), ("d/b.txt", b"b"), ("keep.txt", b"keep")]
    assert sorted(p.name for p in tmp_path.iterdir()) == ["g.zip", "out"]


def test_f5_control_duplicate_member_names_extract_like_before(tmp_path):
    """대조군: 같은 이름이 두 번 든 zip(덧붙이기 도구가 만든다)은 예전처럼 뒤의 것이 남는다 — 옮기는 단계에서 터지지 않는다."""
    import warnings
    from otai.safeio import safe_extract
    z = tmp_path / "dup.zip"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")              # zipfile 이 'Duplicate name' 을 경고한다
        with zipfile.ZipFile(z, "w") as zf:
            zf.writestr("a.txt", b"first")
            zf.writestr("b.txt", b"b")
            zf.writestr("a.txt", b"second")
    out = tmp_path / "out"
    assert safe_extract(z, out) == ["a.txt", "b.txt", "a.txt"]
    assert sorted((p.name, p.read_bytes()) for p in files_under(out)) == [("a.txt", b"second"), ("b.txt", b"b")]
    assert sorted(p.name for p in tmp_path.iterdir()) == ["dup.zip", "out"]


def test_f5_bundle_with_a_corrupt_member_is_reported_not_raised(tmp_path):
    """서명된 번들의 멤버 내용이 전송 중에 깨진 경우 — 중앙 디렉터리는 멀쩡하고 읽을 때 CRC 가 틀린다."""
    from otai.bundle import apply_bundle, read_current, verify_bundle
    from test_adversarial import signed_bundle
    z, pub = signed_bundle(tmp_path)
    start, size = _member_span(z, "csaf/adv.json")
    _flip(z, start + size // 2)
    try:
        v = verify_bundle(z, pub)
        a = apply_bundle(z, pub, tmp_path / "data")
    except Exception as exc:                                    # noqa: BLE001
        raise AssertionError(f"{type(exc).__name__} 가 샜습니다 — 결과(ok=False)로 말해야 합니다: {exc}") from exc
    assert (v.ok, a.ok) == (False, False) and "안전하지 않은 아카이브" in v.reason, v.reason
    assert read_current(tmp_path / "data") is None
    assert files_under(tmp_path / "data") == []


def test_f5_bundle_with_a_broken_deflate_stream_is_reported_not_raised(tmp_path):
    """깨짐이 `BadZipFile` 이 아닌 예외로 드러나는 번들 — 압축 스트림 자체가 망가져 읽는 도중 `zlib.error` 가 난다.
    `verify_bundle` 이 `BadZipFile` 만 잡으면 이 테스트가 잡는다."""
    import zlib
    from otai.bundle import apply_bundle, read_current, verify_bundle
    from test_adversarial import signed_bundle
    z, pub = signed_bundle(tmp_path)
    start, size = _member_span(z, "csaf/adv.json")
    for off in range(start, start + size, 7):
        _flip(z, off)
    try:                                                         # 전제: 표준 라이브러리가 BadZipFile 이 아닌 것을 던진다
        with zipfile.ZipFile(z) as zf:
            zf.read("csaf/adv.json")
        pytest.fail("전제 깨짐: 망가뜨린 멤버가 읽힌다")
    except zipfile.BadZipFile:
        pytest.fail("전제 깨짐: BadZipFile 로 드러난다 — 이 테스트가 보려는 경우가 아니다")
    except (zlib.error, EOFError):
        pass
    try:
        v = verify_bundle(z, pub)
        a = apply_bundle(z, pub, tmp_path / "data")
    except Exception as exc:                                    # noqa: BLE001
        raise AssertionError(f"{type(exc).__name__} 가 샜습니다 — 결과(ok=False)로 말해야 합니다: {exc}") from exc
    assert (v.ok, a.ok) == (False, False) and "안전하지 않은 아카이브" in v.reason, v.reason
    assert read_current(tmp_path / "data") is None
    assert files_under(tmp_path / "data") == []


def test_f5_apply_bundle_cleans_staging_when_extraction_is_refused(tmp_path, monkeypatch):
    """검증은 통과했는데 전개가 거부되는 경우 — apply_bundle 자신의 스테이징 청소와 '아무것도 바뀌지 않는다' 를 본다.

    검증을 통과한 번들은 실제로는 전개도 통과하므로, 전개 함수를 '절반 풀고 거부' 하는 것으로 바꿔 그 갈래를 지나게 한다.
    """
    from otai import bundle
    from otai.safeio import UnsafeInput
    from test_adversarial import signed_bundle
    z, pub = signed_bundle(tmp_path)

    def half_then_refuse(zip_path, dest, **limits):
        Path(dest).mkdir(parents=True)
        (Path(dest) / "half.bin").write_bytes(b"half")
        raise UnsafeInput("시험용 거부")

    monkeypatch.setattr(bundle, "safe_extract", half_then_refuse)
    res = bundle.apply_bundle(z, pub, tmp_path / "data")
    assert (res.ok, res.previous) == (False, None) and "전개 거부: 시험용 거부" in res.reason, res.reason
    assert bundle.read_current(tmp_path / "data") is None
    assert files_under(tmp_path / "data") == []


def _xlsx(path: Path, rows: int) -> Path:
    openpyxl = pytest.importorskip("openpyxl")
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["자산", "제조사", "모델"])
    for i in range(rows):
        ws.append([f"asset-{i}", f"vendor-{i * 7919}", f"model-{i * 104729}"])
    wb.save(path)
    return path


@pytest.mark.parametrize("case", ["not-a-zip", "corrupt-early", "corrupt-late"])
def test_f5_broken_xlsx_is_unsafe_input(tmp_path, case):
    """엑셀 자산대장도 zip 이다. 깨진 파일은 UnsafeInput 으로 — import 명령이 그 예외만 사람 말로 바꾼다."""
    from otai import xlsxread
    p = tmp_path / "a.xlsx"
    if case == "not-a-zip":
        p.write_bytes(b"this is not an xlsx")
    else:
        _xlsx(p, 20 if case == "corrupt-early" else 6000)
        start, size = _member_span(p, "xl/worksheets/sheet1.xml")
        # early: 작은 시트 한가운데 — 서두 검사(_guard)에서 걸린다. late: 큰 시트의 끝 — 서두 검사는 지나고 행을 읽다가 걸린다
        _flip(p, start + (size // 2 if case == "corrupt-early" else size - 20))
    _expect_unsafe(lambda: xlsxread.rows_of(p, "Sheet", 1))
    _expect_unsafe(lambda: xlsxread.scan(p))


# ── F6 · INSERT OR REPLACE · upsert 로도 append-only 기록을 덮어쓰지 못한다 (ADR-052)
def test_f6_every_sqlite_connection_runs_delete_triggers_on_replace(tmp_path):
    """Conn 이 여는 SQLite 연결은 모두 recursive_triggers 가 켜져 있다 — 꺼져 있으면 REPLACE 가 삭제 트리거를 비켜 간다."""
    from otai.db import Conn
    from otai.repo import Repo
    from otai.store import Store
    opened = [Conn(str(tmp_path / "a.db")), Store(str(tmp_path / "b.db")).conn, Repo(str(tmp_path / "c.db")).conn]
    try:
        assert [c.one("PRAGMA recursive_triggers")[0] for c in opened] == [1, 1, 1]
    finally:
        for c in opened:
            c.close()


REWRITES = {
    "replace": "INSERT OR REPLACE INTO {t} ({cols}) VALUES ({marks})",
    "upsert": "INSERT INTO {t} ({cols}) VALUES ({marks}) ON CONFLICT (id) DO UPDATE SET id = excluded.id",
}


@pytest.mark.parametrize("how", list(REWRITES))
@pytest.mark.parametrize("table", support.APPEND_ONLY)
def test_f6_append_only_tables_refuse_overwrite_by_insert(tmp_path, table, how):
    s = support.store_with_rows(tmp_path / "s.db")
    try:
        before = s.conn.query(f"SELECT * FROM {table} ORDER BY id")
        assert before, f"전제 깨짐: {table} 에 행이 없다"
        cols = list(before[0].keys())
        sql = REWRITES[how].format(t=table, cols=", ".join(cols), marks=", ".join("?" * len(cols)))
        with pytest.raises(s.conn.integrity_error, match="append-only"):
            s.conn.execute(sql, [before[0][c] for c in cols])
        assert s.conn.query(f"SELECT * FROM {table} ORDER BY id") == before
    finally:
        s.close()


# ── F7 · method "project" 도 설정값이다 — "project_file" 과 같은 판정이 나온다 (ADR-052)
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


# ── F8 · render·topology 파일은 OS 와 무관하게 LF 로 저장된다 (ADR-052)
def test_f8_render_and_topology_files_use_lf(sandbox):
    r1 = run_cli("render", "--topology", TOPOLOGY, "--target", "plc-fw48",
                 "--out", "out/render.html", "--no-attack", "--as-of", AS_OF)
    r2 = run_cli("topology", "--assets", *[asset_path(a) for a in ASSET_IDS], "--site", support.SITE,
                 "--out", "out/topology.json", "--as-of", AS_OF)
    if r1.rc != 0 or r2.rc != 0:
        pytest.fail(f"전제 깨짐: {r1.err}{r2.err}")
    crlf = [n for n in ("out/render.html", "out/topology.json") if b"\r\n" in (sandbox / n).read_bytes()]
    assert crlf == [], f"CRLF 로 저장됐습니다: {crlf}"


# ── F8 (나머지) · 다른 쓰기 명령의 파일도 OS 와 무관하게 LF 다 (ADR-052)
# 저장소에 견본 입력이 있는 것은 그것으로 돌린다. `capture` 의 토폴로지 · 구역 서식과 `zeek` 의 토폴로지는 견본이 없어
# 테스트가 만든 작은 입력(pcap 머리 24바이트 · 패킷 하나 · conn.log 한 줄)으로 돌린다 — 이 절의 끝. `capture --apply-addresses` 와
# `project --apply` 가 쓰는 자산 파일은 여기서 돌리지 않는다 — 소스 검사(test_invariants.py 의 6b)만 지킨다.
def _cr_files(root: Path) -> list:
    """root 아래에서 CR 문자가 든 파일 — 하나도 없어야 한다. 파일이 하나도 없으면 전제가 깨진 것이다."""
    files = [p for p in sorted(root.rglob("*")) if p.is_file()]
    if not files:
        pytest.fail(f"전제 깨짐: {root} 에 쓰인 파일이 없다")
    return [p.relative_to(root).as_posix() for p in files if b"\r" in p.read_bytes()]


def test_f8_site_template_is_lf_and_creates_its_parent_dir(sandbox):
    try:
        r = run_cli("topology", "--assets", *[asset_path(a) for a in ASSET_IDS],
                    "--site-template", "new/tpl/site.json", "--as-of", AS_OF)
    except FileNotFoundError as exc:
        raise AssertionError(f"부모 폴더가 없어 서식을 쓰지 못했습니다: {exc}") from exc
    assert r.rc == 0, r.err
    assert _cr_files(sandbox / "new/tpl") == []


def test_f8_csv_import_writes_lf_asset_files(sandbox):
    r = run_cli("import", "--csv", support.CSV_SAMPLE, "--out", "out/assets", "--apply", "--as-of", AS_OF)
    assert r.rc == 0, r.err
    assert len(list((sandbox / "out/assets").glob("*.json"))) == 3, r.out
    assert _cr_files(sandbox / "out/assets") == []


def test_f8_import_profile_is_lf(tmp_path):
    from otai.csvimport import ImportProfile, save_profile
    save_profile(ImportProfile(name="line1", mapping={"asset_id": "설비번호"}), root=tmp_path / "profiles")
    assert _cr_files(tmp_path / "profiles") == []


def test_f8_policy_files_and_pointer_are_lf(tmp_path):
    from otai import policy
    first = policy.Policy()
    second = policy.Policy(freshness_days=first.freshness_days - 1)
    policy.approve(first, tmp_path)
    policy.approve(second, tmp_path)
    assert policy.rollback(tmp_path, first.sha256[:12]) is True      # 포인터를 다시 쓴다
    policy.save_policy(second, tmp_path / "candidate.json")
    assert _cr_files(tmp_path) == []


def test_f8_bundle_pointer_is_lf(sandbox):
    support.fixed_keys(sandbox)
    r = run_cli("bundle-export", "--include", f"kev/kev.json={KEV}", "--out", "out/b.zip",
                "--key", "keys/signing.key", "--as-of", AS_OF)
    assert r.rc == 0, r.err
    r = run_cli("bundle-apply", "--bundle", "out/b.zip", "--pub", "keys/signing.pub",
                "--data", "applied", "--as-of", AS_OF)
    assert r.rc == 0, r.err
    pointers = [p for p in (sandbox / "applied").iterdir() if p.is_file()]
    assert pointers, "전제 깨짐: 현재 번들 포인터 파일이 없다"
    assert [p.name for p in pointers if b"\r" in p.read_bytes()] == []


def test_f8_asset_saved_by_ask_is_lf(tmp_path, monkeypatch):
    from otai import server
    from otai.model import load_asset
    monkeypatch.setitem(server.STATE, "outdir", tmp_path / "saved")
    server.save_asset(load_asset(REPO / asset_path("melsec-iqr-fw48")))
    assert _cr_files(tmp_path / "saved") == []


F8_EMPTY_PCAP = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)      # pcap 머리 24바이트 — 패킷이 하나도 없는 캡처


@pytest.mark.parametrize("packets", ["none", "one"])
def test_f8_capture_files_are_lf_and_their_parent_dirs_are_created(sandbox, packets):
    """`capture --out` 의 토폴로지와 `--zones-template` 의 서식 — 둘 다 아직 없는 폴더에 쓰이고(F9) CR 이 없다(F8).
    저장소에 캡처 견본이 없어 0.5단계에서는 코드만 고치고 소스 검사로만 지켰다. 패킷이 없는 캡처(머리 24바이트)도, 패킷 하나짜리도 돈다."""
    if packets == "none":
        (sandbox / "f8.pcap").write_bytes(F8_EMPTY_PCAP)
    else:
        _f41_pcap(sandbox / "f8.pcap")
    try:
        r = run_cli("capture", "--file", "f8.pcap", "--zones-template", "new/zt/zones.json", "--out", "new/co/capture.json",
                    "--as-of", AS_OF)
    except FileNotFoundError as exc:
        raise AssertionError(f"부모 폴더가 없어 쓰지 못했습니다: {exc}") from exc
    assert r.rc == 0, (r.rc, r.err[-300:])
    assert (_cr_files(sandbox / "new/zt"), _cr_files(sandbox / "new/co")) == ([], [])
    template = json.loads((sandbox / "new/zt/zones.json").read_text(encoding="utf-8"))
    topology = json.loads((sandbox / "new/co/capture.json").read_text(encoding="utf-8"))
    assert (len(topology["nodes"]), bool(template["zones"])) == ((0, False) if packets == "none" else (2, True)), template


def test_f8_zeek_topology_file_is_lf_and_its_parent_dir_is_created(sandbox):
    """`zeek --out` 의 토폴로지도 같다 — conn.log 한 줄을 만들어 돌린다."""
    (sandbox / "f8-logs").mkdir()
    (sandbox / "f8-logs" / "conn.log").write_bytes((json.dumps(
        {"ts": 1757500000.0, "id.orig_h": "10.0.0.9", "id.orig_p": 50000, "id.resp_h": "10.0.0.5", "id.resp_p": 502,
         "proto": "tcp", "service": "modbus"}) + "\n").encode("utf-8"))
    r = run_cli("zeek", "--logs", "f8-logs", "--out", "new/zk/zeek.json", "--as-of", AS_OF)
    assert r.rc == 0, (r.rc, r.err[-300:])
    assert _cr_files(sandbox / "new/zk") == [] and len(json.loads((sandbox / "new/zk/zeek.json").read_text(encoding="utf-8"))["nodes"]) == 2


# ── F9 · render 도 --out 의 부모 폴더를 만든다 — 다른 쓰기 명령과 같다 (ADR-052)
def test_f9_render_creates_parent_dir(sandbox):
    try:
        r = run_cli("render", "--topology", TOPOLOGY, "--target", "plc-fw48",
                    "--out", "new/dir/render.html", "--no-attack", "--as-of", AS_OF)
    except FileNotFoundError as exc:
        raise AssertionError(f"부모 폴더가 없어 쓰지 못했습니다: {exc}") from exc
    assert r.rc == 0, r.err
    assert (sandbox / "new/dir/render.html").is_file()


# ── F11 · input_hash 에 부품의 method 가 없다 — 확인 방법만 다른 두 입력이 같은 지문을 낸다
def _method_asset(tmp_path: Path, method=support.ABSENT, *, base="melsec-iqr-fw49", tag="m"):
    """예시 자산의 펌웨어 출처(method)만 바꾼 사본을 읽는다. ABSENT 면 method 키를 뺀다."""
    from otai.model import load_asset
    body = support.load_body(asset_path(base))
    for comp in body["components"]:
        comp.pop("method", None)
        if method is not support.ABSENT:
            comp["method"] = method
    p = tmp_path / f"{base}-{tag}.json"
    p.write_text(json.dumps(body, ensure_ascii=False), encoding="utf-8")
    return load_asset(p)


def _decide_a1(asset):
    from otai.applicability import decide_applicability
    from otai.csaf import load_advisory
    return decide_applicability(asset, load_advisory(REPO / A1), AS_OF)


def test_f11_control_identical_inputs_give_identical_hash(tmp_path):
    """대조군: 같은 입력을 두 번 읽으면 지문도 판정도 같다 — 지문이 실행마다 달라지면 아래 테스트가 공허하다."""
    a = _decide_a1(_method_asset(tmp_path, "manual", tag="a"))
    b = _decide_a1(_method_asset(tmp_path, "manual", tag="b"))
    assert (a.input_hash, a.status) == (b.input_hash, b.status)


def test_f11_control_method_alone_changes_the_verdict(tmp_path):
    """대조군: method 는 판정을 가르는 입력이다 (ADR-038) — 그러니 지문에도 들어가야 한다."""
    manual = _decide_a1(_method_asset(tmp_path, "manual", tag="manual"))
    claimed = _decide_a1(_method_asset(tmp_path, "project_file", tag="pf"))
    assert (manual.status, claimed.status) == ("not_affected_confirmed", "insufficient_information")


@pytest.mark.parametrize("other", ["project_file", "project", "import"])
def test_f11_method_is_part_of_input_hash(tmp_path, other):
    manual = _decide_a1(_method_asset(tmp_path, "manual", tag="manual"))
    changed = _decide_a1(_method_asset(tmp_path, other, tag=other))
    assert changed.input_hash != manual.input_hash, (
        f"method 가 manual → {other} 로 달라졌는데(판정 {manual.status} → {changed.status}) input_hash 가 같습니다")


# ── F12 · 모르는 method 가 관측값으로 통한다 — 오타·대문자·빈칸이 '확인' 판정까지 간다 (사용자 결정: 오타는 오류, 빈칸은 미확인)
KNOWN_OBSERVED = ["manual", "import", "capture"]
KNOWN_CLAIMED = ["project_file", "project"]
UNKNOWN_METHODS = ["Manual", "MANUAL", "pcap", "manaul", " manual", "manual ", "zeek_observed", " ", 1, True]
UNKNOWN_IDS = ["Manual", "MANUAL", "pcap", "typo-manaul", "leading-space", "trailing-space", "zeek_observed",
               "only-space", "int-1", "bool-true"]
BLANK_METHODS = [support.ABSENT, None, ""]
BLANK_IDS = ["absent", "null", "empty"]


@pytest.mark.parametrize("method", KNOWN_OBSERVED)
def test_f12_control_known_observed_methods_still_confirm(tmp_path, method):
    """대조군: 아는 관측값은 지금처럼 확정 판정에 도달한다."""
    assert _decide_a1(_method_asset(tmp_path, method)).status == "not_affected_confirmed"
    assert _decide_a1(_method_asset(tmp_path, method, base="melsec-iqr-fw48")).status == "affected_confirmed"


@pytest.mark.parametrize("method", KNOWN_CLAIMED)
def test_f12_control_known_claimed_methods_still_cannot_confirm(tmp_path, method):
    """대조군: 아는 설정값은 지금처럼 확정 판정에 도달하지 못한다 (ADR-038 · F7)."""
    assert _decide_a1(_method_asset(tmp_path, method)).status == "insufficient_information"
    assert _decide_a1(_method_asset(tmp_path, method, base="melsec-iqr-fw48")).status == "affected_likely"


def test_f12_control_every_committed_asset_loads():
    """대조군: 저장소의 예시 자산 12개는 전부 아는 값이라 그대로 읽힌다."""
    from otai.model import load_asset
    methods = sorted({c.method for a in ASSET_IDS for c in load_asset(REPO / asset_path(a)).components})
    assert methods == ["manual"]


def _rejection(fn, *args) -> str:
    """ValueError 로 거부되면 그 문구를 돌려준다. 거부되지 않거나 다른 예외면 AssertionError."""
    try:
        fn(*args)
    except ValueError as exc:
        return str(exc)
    except Exception as exc:                                    # noqa: BLE001
        raise AssertionError(f"ValueError 가 아니라 {type(exc).__name__} 가 났습니다: {exc}") from exc
    raise AssertionError("거부되지 않았습니다")


@pytest.mark.parametrize("method", UNKNOWN_METHODS, ids=UNKNOWN_IDS)
def test_f12_unknown_method_is_rejected_when_the_asset_is_loaded(tmp_path, method):
    msg = _rejection(_method_asset, tmp_path, method)
    missing = [m for m in KNOWN_OBSERVED + KNOWN_CLAIMED if m not in msg]
    assert missing == [], f"거부 문구가 쓸 수 있는 값을 다 말하지 않습니다 (빠진 것 {missing}): {msg}"
    assert "melsec-iqr-fw49" in msg and repr(method) in msg, f"어느 자산의 어떤 값인지 말하지 않습니다: {msg}"


@pytest.mark.parametrize("method", BLANK_METHODS, ids=BLANK_IDS)
def test_f12_blank_method_cannot_reach_a_confirmed_verdict(tmp_path, method):
    not_affected = _decide_a1(_method_asset(tmp_path, method))
    affected = _decide_a1(_method_asset(tmp_path, method, base="melsec-iqr-fw48"))
    assert (not_affected.status, affected.status) == ("insufficient_information", "affected_likely"), (
        "확인 방법이 비어 있는데 확정 판정에 도달했습니다")


@pytest.mark.parametrize("method", BLANK_METHODS, ids=BLANK_IDS)
def test_f12_blank_method_card_does_not_call_it_a_project_file(tmp_path, method):
    """빈칸은 '모른다' 이지 '프로젝트 파일' 이 아니다 — 카드가 없는 출처를 지어내지 않는다."""
    d = _decide_a1(_method_asset(tmp_path, method))
    text = " ".join(d.decisive_conditions)
    if "프로젝트 파일" in text:
        raise AssertionError(f"빈칸을 프로젝트 파일이라고 설명합니다: {text}")
    assert "확인 방법" in text, f"확인 방법이 비어 있다는 말이 없습니다: {text}"


@pytest.mark.parametrize("method", ["Manual", "pcap"])
def test_f12_repo_refuses_to_store_an_unknown_method(tmp_path, method):
    from otai.repo import Repo
    body = support.load_body(asset_path("melsec-iqr-fw49"))
    body["components"][0]["method"] = method
    r = Repo(str(tmp_path / "r.db"))
    try:
        _rejection(r.put, body, AS_OF)
        assert r.count() == 0
    finally:
        r.close()


def test_f12_api_rejects_an_unknown_method_with_400(make_client):
    c = make_client()
    body = support.load_body(asset_path("melsec-iqr-fw49"))
    body["asset_id"] = "t-f12-new"
    body["components"][0]["method"] = "Manual"
    r = c.post("/api/assets", json=body)
    assert r.status_code == 400, f"{r.status_code}: {r.text[:200]}"
    assert "manual" in r.json()["detail"] and c.get("/api/assets/t-f12-new").status_code == 404


def test_f12_control_api_accepts_known_and_blank_methods(make_client):
    """대조군: 아는 값과 빈칸은 웹으로 그대로 들어온다 (빈칸은 판정에서 미확인으로 다룬다)."""
    c = make_client()
    for i, method in enumerate(["manual", "import", "project", ""]):
        body = support.load_body(asset_path("melsec-iqr-fw49"))
        body["asset_id"] = f"t-f12-ok-{i}"
        body["components"][0]["method"] = method
        assert c.post("/api/assets", json=body).status_code == 200


def test_f12_seed_directory_does_not_silently_skip_an_unknown_method(tmp_path):
    """--seed 가 오타 난 자산을 말없이 건너뛰면 그 장비는 행동 큐에서 사라진다 — 멈추고 말해야 한다."""
    from otai.repo import Repo
    d = tmp_path / "seed"
    d.mkdir()
    for name, method in (("melsec-iqr-fw48", "manual"), ("melsec-iqr-fw49", "Manual")):
        body = support.load_body(asset_path(name))
        body["components"][0]["method"] = method
        (d / f"{name}.json").write_text(json.dumps(body, ensure_ascii=False), encoding="utf-8")
    r = Repo(str(tmp_path / "r.db"))
    try:
        msg = _rejection(r.import_dir, d, AS_OF)
        assert "melsec-iqr-fw49" in msg and "'Manual'" in msg, msg
    finally:
        r.close()


def test_f12_a_stored_unknown_method_stops_the_sweep_and_says_why(sandbox, tmp_path, monkeypatch):
    """이미 DB 에 든 모르는 값(이 검사가 생기기 전에 들어온 것)은 관측값으로 읽히지 않는다 —
    행동 큐 · 노출 목록 · 그 자산의 판정이 전부 이유를 말하며 멈춘다. 고치기 전에는 '비영향 확인' 으로
    조용히 계산됐다. 빈 목록(200)으로 답하면 '할 일 없음' 으로 읽힌다 — 그것도 실패다."""
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient
    from otai import api
    from otai.repo import Repo
    monkeypatch.setattr(api, "find_bundle", lambda *a, **k: None)
    monkeypatch.setattr(api, "ROOT", sandbox)
    db = str(tmp_path / "otai.db")
    body = support.load_body(asset_path("melsec-iqr-fw49"))
    r = Repo(db)
    try:
        r.put(body, AS_OF)
        body["components"][0]["method"] = "Manual"
        r.conn.execute("UPDATE asset_row SET body_json = ? WHERE asset_id = ?",      # 검사를 거치지 않고 들어온 행
                       (json.dumps(body, ensure_ascii=False), body["asset_id"]))
        r.conn.commit()
    finally:
        r.close()
    app = api.build_app(db=db, advisory_paths=[sandbox / A1], as_of=AS_OF, topology=None, kev_path=sandbox / KEV)
    try:
        c = TestClient(app, raise_server_exceptions=False)
        seen = {path: c.get(path) for path in ("/api/actions", "/api/actions.csv", "/api/exposures",
                                                "/api/assets/melsec-iqr-fw49/findings",
                                                "/api/assets/melsec-iqr-fw49/mindmap")}
        answered = [path for path, resp in seen.items() if resp.status_code == 200]
        if answered:
            raise AssertionError(f"모르는 method 가 든 행이 있는데 정상 응답을 냈습니다: {answered}")
        silent = [(path, resp.status_code) for path, resp in seen.items()
                  if resp.status_code != 503 or "'Manual'" not in resp.text]
        assert silent == [], f"이유를 말하지 않고 실패했습니다: {silent}"
    finally:
        for key in ("repo", "store"):
            if api.CTX.get(key) is not None:
                api.CTX[key].close()


# ── F13 · 관측이 오래되면(stale) 마지막에 '적용 확인' 이던 항목도 강제규칙이 꺼져 등급이 떨어진다
ADV1, ADV2 = "ICSA-26-036-02", "ICSA-26-071-04"
FRESHNESS_STEPS = [365, 90, 30, 3]      # 예시 자산 11대는 기준 시점 17~22일 전에 관측됐다 — 3일이면 전부 오래된 것이 된다


def _queue_json(*, freshness=None, topo=False, assets=None, data="empty"):
    """`queue --json` 을 (자산, 권고문) → 항목 사전으로. 기본은 예시 자산 12대 × 권고문 2건."""
    args = ["queue", "--assets", *(assets or [asset_path(a) for a in ASSET_IDS]), "--advisory", A1, support.A2,
            "--kev", KEV, "--data", data, "--as-of", AS_OF, "--json"]
    if topo:
        args += ["--topology", TOPOLOGY]
    if freshness is not None:
        args += ["--freshness-days", str(freshness)]
    r = run_cli(*args)
    if r.rc != 0:
        pytest.fail(f"전제 깨짐: queue 실행 실패 rc={r.rc} {r.err}")
    return {(i["asset_id"], i["advisory_id"]): i for i in json.loads(r.out)}


def _held_tag(item) -> list:
    """'마지막 확인대로 유지' 를 말하는 근거 줄."""
    return [line for line in item["rationale"] if "마지막으로 확인된 판정" in line]


def _lowrisk_fw48(root: Path) -> str:
    """강제규칙이 하나도 서지 않는 '적용 확인' 자산 — 예시 lowrisk 의 펌웨어만 48 로 바꾼 합성 자산 (method 는 manual 그대로)."""
    body = support.load_body(asset_path("melsec-iqr-lowrisk"))
    body["asset_id"] = "syn-lowrisk-fw48"
    body["components"][0]["version"] = {"raw": "48"}
    (root / "syn").mkdir(exist_ok=True)
    p = root / "syn" / "syn-lowrisk-fw48.json"
    p.write_text(json.dumps(body, ensure_ascii=False), encoding="utf-8")
    return str(p)


@pytest.mark.parametrize("asset_id,bucket,rules", [("melsec-iqr-fw48", "P0", ["H02", "H03"]),
                                                    ("melsec-iqr-r08pcpu", "P1", ["H03"])])
def test_f13_stale_affected_item_keeps_its_bucket_and_hard_rules(sandbox, asset_id, bucket, rules):
    fresh = _queue_json(topo=True)[(asset_id, ADV1)]
    if (fresh["status"], fresh["bucket"], fresh["fired_rules"]) != ("affected_confirmed", bucket, rules):
        pytest.fail(f"전제 깨짐: 신선할 때의 판정이 다릅니다 {fresh['status']} {fresh['bucket']} {fresh['fired_rules']}")
    old = _queue_json(freshness=3, topo=True)[(asset_id, ADV1)]
    if old["status"] != "stale":
        pytest.fail(f"전제 깨짐: 3일 기준에서 stale 이 아닙니다 ({old['status']})")
    assert (old["bucket"], old["fired_rules"]) == (bucket, rules), (
        f"관측이 오래됐다는 이유만으로 등급이 내려갔습니다: {bucket} {rules} → {old['bucket']} {old['fired_rules']}")


def test_f13_stale_affected_item_without_a_hard_rule_keeps_its_base_bucket(sandbox):
    syn = _lowrisk_fw48(sandbox)
    fresh = _queue_json(assets=[syn])[("syn-lowrisk-fw48", ADV1)]
    if (fresh["status"], fresh["bucket"], fresh["fired_rules"], fresh["pending_escalations"]) != (
            "affected_confirmed", "P2", [], []):
        pytest.fail(f"전제 깨짐: 강제규칙 없는 '적용 확인' P2 가 아닙니다 {fresh['bucket']} {fresh['fired_rules']}")
    old = _queue_json(assets=[syn], freshness=3)[("syn-lowrisk-fw48", ADV1)]
    assert (old["status"], old["bucket"]) == ("stale", "P2"), (old["status"], old["bucket"], old["rationale"])


def test_f13_held_item_names_the_verdict_it_keeps_and_when_it_was_observed(sandbox):
    old = _queue_json(freshness=3, topo=True)[("melsec-iqr-fw48", ADV1)]
    tag = _held_tag(old)
    assert len(tag) == 1 and "affected_confirmed" in tag[0] and "2026-08-20" in tag[0], old["rationale"]


def test_f13_control_stale_card_asks_for_a_new_observation(sandbox):
    """대조군: 오래된 판정의 카드는 예전부터 상태 stale 과 '다시 관측' 질문을 낸다 — F13 뒤에도 그대로다 (상태는 바꾸지 않는다)."""
    r = run_cli("decide", "--asset", asset_path("melsec-iqr-fw48"), "--advisory", A1, "--as-of", AS_OF,
                "--freshness-days", "3", "--json")
    card = json.loads(r.out)
    assert (r.rc, card["status"]) == (0, "stale") and "다시 관측" in card["next_best_question"], (r.rc, r.out)


@pytest.mark.parametrize("asset_id,adv", [("melsec-iqr-fw49", ADV1), ("melsec-iqr-lowrisk", ADV1),
                                           ("s7-1518-mfp-v316", ADV2)])
def test_f13_control_stale_not_affected_item_goes_to_p3_and_is_not_held(sandbox, asset_id, adv):
    """대조군: 마지막 판정이 '비영향 확인' 이던 항목은 오래되면 P4 → P3 으로 **올라간다** — 그 판정을 유지하지 않는다."""
    fresh = _queue_json(topo=True)[(asset_id, adv)]
    old = _queue_json(freshness=3, topo=True)[(asset_id, adv)]
    assert (fresh["status"], fresh["bucket"]) == ("not_affected_confirmed", "P4")
    assert (old["status"], old["bucket"], old["fired_rules"], old["pending_escalations"], _held_tag(old)) == (
        "stale", "P3", [], [], [])


def test_f13_shorter_freshness_never_makes_any_item_less_urgent(sandbox):
    """예시 자산 전부 × 신선도 {365, 90, 30, 3} × 토폴로지 {없음, 있음}: 365일 때보다 덜 급해지는 항목이 없고,
    365일에 발화한 강제규칙은 발화한 채로 있거나 보류로 보인다 — 말없이 사라지지 않는다."""
    from otai.priority import BUCKET_ORDER
    worse = []
    for topo in (False, True):
        ref = _queue_json(freshness=365, topo=topo)
        for days in FRESHNESS_STEPS:
            now = _queue_json(freshness=days, topo=topo)
            if set(now) != set(ref):
                pytest.fail(f"전제 깨짐: 항목 집합이 달라졌습니다 ({days}일, 토폴로지={topo})")
            for key, a in ref.items():
                b = now[key]
                if BUCKET_ORDER[b["bucket"]] > BUCKET_ORDER[a["bucket"]]:
                    worse.append((days, topo, key[0], a["bucket"], b["bucket"]))
                seen = set(b["fired_rules"]) | {p["rule_id"] for p in b["pending_escalations"]}
                gone = sorted(set(a["fired_rules"]) - seen)
                if gone:
                    worse.append((days, topo, key[0], "강제규칙 사라짐", gone))
    assert worse == [], f"신선도를 줄였더니 덜 급해진 항목: {worse}"


@pytest.mark.parametrize("with_topo", [False, True], ids=["notopo", "topo"])
def test_f13_stale_fixture_is_held_at_the_default_freshness(with_topo):
    """예시 melsec-iqr-stale (48 ∈ '<=48' · 관측 2023-01-05): 기본 365일에서도 오래됐다. 마지막 확인은 '적용 확인' 이다."""
    it = priority_item("melsec-iqr-stale", with_topo)
    tag = [line for line in it.rationale if "마지막으로 확인된 판정" in line]
    assert (it.status, it.bucket, it.floor_if_confirmed, [p.rule_id for p in it.pending_escalations]) == (
        "stale", "P?", "P0", ["H02"]), (it.status, it.bucket, it.rationale)
    assert len(tag) == 1 and "2023-01-05" in tag[0], it.rationale


def _stale_lowrisk_item(tmp_path: Path, **policy_kw):
    """강제규칙 없는 '적용 확인' 자산을 3일 기준으로 오래되게 판정한 뒤 주어진 정책으로 등급을 매긴다."""
    from otai.applicability import decide_applicability
    from otai.csaf import load_advisory
    from otai.kev import load_kev
    from otai.model import load_asset
    from otai.priority import evaluate_priority
    asset = load_asset(_lowrisk_fw48(tmp_path))
    d = decide_applicability(asset, load_advisory(REPO / A1), AS_OF, freshness_days=3)
    if d.status != "stale":
        pytest.fail(f"전제 깨짐: stale 이 아닙니다 ({d.status})")
    return evaluate_priority(d, asset, kev=load_kev(REPO / KEV), policy=_policy(**policy_kw))


def test_f13_held_item_follows_a_raised_base_bucket_of_its_last_verdict(tmp_path):
    it = _stale_lowrisk_item(tmp_path, base_bucket=_base(affected_confirmed="P1"))
    assert it.bucket == "P1", (it.bucket, it.rationale)


def test_f13_control_held_item_is_never_below_the_stale_base_bucket(tmp_path):
    """대조군: 정책이 stale 의 기본 등급을 '적용 확인' 보다 높게 올려 두었으면(F3 이 허용한다) 그 높은 쪽을 따른다."""
    it = _stale_lowrisk_item(tmp_path, base_bucket=_base(stale="P1"))
    assert it.bucket == "P1", (it.bucket, it.rationale)


def _pending_h01(tmp_path: Path, safety):
    """r08pcpu(공정 안전 영향만 바꾼 사본) · 기준 시점 당일 등재된 KEV · 토폴로지 없음 → H01 은 '유효 경로' 미상으로 보류된다."""
    from otai.applicability import decide_applicability
    from otai.csaf import load_advisory
    from otai.kev import load_kev
    from otai.model import asset_from_dict
    from otai.priority import evaluate_priority
    from otai.timeline import kev_at
    body = support.load_body(asset_path("melsec-iqr-r08pcpu"))
    body["operations"].pop("safety_criticality", None)
    if safety is not None:
        body["operations"]["safety_criticality"] = safety
    asset = asset_from_dict(body)
    kev = kev_at(load_kev(support.kev_file(tmp_path / "kev", [("CVE-2025-15080", AS_OF)])), AS_OF)
    it = evaluate_priority(decide_applicability(asset, load_advisory(REPO / A1), AS_OF), asset, kev=kev)
    h01 = [p for p in it.pending_escalations if p.rule_id == "H01"]
    if len(h01) != 1 or h01[0].missing != ["유효 경로"]:
        pytest.fail(f"전제 깨짐: H01 이 '유효 경로' 하나로 보류되지 않았습니다 {[(p.rule_id, p.missing) for p in it.pending_escalations]}")
    return h01[0]


def test_f13_control_fired_h01_with_safety_impact_is_p0(tmp_path):
    """대조군: 같은 자산에 토폴로지를 주면 H01 이 발화하고 공정 안전 영향 때문에 P0 이다 — 보류일 때도 그 수를 말해야 한다."""
    from otai.kev import load_kev
    kev = load_kev(support.kev_file(tmp_path / "kev", [("CVE-2025-15080", AS_OF)]))
    it = priority_item("melsec-iqr-r08pcpu", True, kev=kev)
    assert ("H01" in it.fired_rules, it.bucket) == (True, "P0"), (it.fired_rules, it.bucket)


def test_f13_pending_h01_floor_includes_the_p0_escalation(tmp_path):
    h01 = _pending_h01(tmp_path, "high")
    assert h01.floor_if_confirmed == "P0" and "P0" in h01.question, (h01.floor_if_confirmed, h01.question)


@pytest.mark.parametrize("safety", ["low", "medium", None], ids=["low", "medium", "unknown"])
def test_f13_control_pending_h01_floor_stays_p1_without_a_known_safety_impact(tmp_path, safety):
    """대조군: 상향 조건(공정 안전 영향)이 성립하지 않거나 모르면 보류된 H01 의 '확정 시 최소' 는 P1 그대로다."""
    assert _pending_h01(tmp_path, safety).floor_if_confirmed == "P1"


# ── F14 · 정책의 freshness_days · max_hops 가 실제 판정에 닿지 않는다 (미리보기만 읽었다)
SHORT = 10      # 예시 자산은 기준 시점 17~22일 전에 관측됐다 — 10일이면 '확정' 판정이 전부 오래된 것이 된다
FW49, FW48, R08 = "melsec-iqr-fw49", "melsec-iqr-fw48", "melsec-iqr-r08pcpu"


def _approve(sandbox: Path, data: str, **fields) -> None:
    """후보 정책을 써서 `policy approve` 로 승인한다. data="data" 면 --data 를 주지 않은 명령과 웹앱이 읽는 자리다."""
    cand = sandbox / ("cand-%s.json" % "-".join("%s%s" % kv for kv in sorted(fields.items())))
    cand.write_text(json.dumps(fields), encoding="utf-8")
    r = run_cli("policy", "approve", "--candidate", cand.name, "--data", data)
    if r.rc != 0:
        pytest.fail(f"전제 깨짐: 정책 승인 실패 rc={r.rc} {r.out}{r.err}")


def _chain_topology(sandbox: Path) -> str:
    """진입점에서 fw48 까지 **6홉** 한 줄짜리 합성 토폴로지 (전부 observed). 기본 5홉으로는 경로를 못 찾는다."""
    ev = {"method": "pcap", "observed_at": "2026-08-20T09:00:00Z", "confidence": 0.9}
    mid = [("hop-a", 4.0), ("hop-b", 3.5), ("hop-c", 3.0), ("hop-d", 3.0), ("hop-e", 2.0)]
    nodes = [{"node_id": "internet", "node_type": "external", "purdue_level": 5.0, "zone": "External",
              "label": "인터넷", "is_entry_point": True}]
    nodes += [{"node_id": n, "node_type": "server", "purdue_level": lv, "zone": "Mid", "label": n} for n, lv in mid]
    nodes.append({"node_id": "plc-fw48", "node_type": "plc", "purdue_level": 1.0, "zone": "Cell-L2",
                  "label": "MELSEC iQ-R (fw48)", "asset_id": FW48, "safety_criticality": "high"})
    seq = ["internet"] + [n for n, _ in mid] + ["plc-fw48"]
    edges = [{"src": a, "dst": b, "edge_type": "can_reach", "status": "observed", "protocol": "tcp", "port": 502,
              "grants": ["control_write"] if b == "plc-fw48" else ["network"], "legitimate": True,
              "controls": [], "evidence": ev} for a, b in zip(seq, seq[1:])]
    doc = {"provenance": {"synthetic": True, "warning": "테스트용 합성 사슬 (6홉)"}, "nodes": nodes, "edges": edges}
    (sandbox / "chain.json").write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    return "chain.json"


def _queue_one(asset_id: str, *, topology=None, data="empty", freshness=None):
    args = ["queue", "--assets", asset_path(asset_id), "--advisory", A1, "--kev", KEV, "--data", data,
            "--as-of", AS_OF, "--json"]
    if topology:
        args += ["--topology", topology]
    if freshness is not None:
        args += ["--freshness-days", str(freshness)]
    r = run_cli(*args)
    if r.rc != 0:
        pytest.fail(f"전제 깨짐: queue 실행 실패 rc={r.rc} {r.err}")
    return json.loads(r.out)[0]


def _triple(item):
    return item["status"], item["bucket"], item["fired_rules"]


# 신선도 — 승인된 값이 플래그 없이 판정에 닿는다
def test_f14_control_without_an_approved_policy_the_fixtures_are_fresh(sandbox):
    """대조군: 승인된 정책이 없으면(기본 365일) 예시 자산의 '확정' 판정은 오래된 것이 아니다."""
    rows = _queue_json(topo=True)
    assert [_triple(rows[(a, ADV1)]) for a in (FW49, FW48, R08)] == [
        ("not_affected_confirmed", "P4", []), ("affected_confirmed", "P0", ["H02", "H03"]),
        ("affected_confirmed", "P1", ["H03"])]


def test_f14_approved_freshness_reaches_queue_without_a_flag(sandbox):
    """승인된 신선도 10일 → 플래그 없이도 '확정' 판정이 오래된 것이 된다. '적용 확인' 이던 둘은 F13 이 등급을 지킨다."""
    _approve(sandbox, "pol", freshness_days=SHORT)
    rows = _queue_json(topo=True, data="pol")
    assert [_triple(rows[(a, ADV1)]) for a in (FW49, FW48, R08)] == [
        ("stale", "P3", []), ("stale", "P0", ["H02", "H03"]), ("stale", "P1", ["H03"])]


def test_f14_control_an_explicit_shorter_flag_wins(sandbox):
    """대조군: 승인된 30일(예시는 22일 전 관측 — 아직 신선하다)보다 짧은 --freshness-days 10 을 주면 플래그대로다."""
    _approve(sandbox, "pol", freshness_days=30)
    assert _queue_one(FW49, data="pol")["status"] == "not_affected_confirmed"
    assert _queue_one(FW49, data="pol", freshness=SHORT)["status"] == "stale"


def _freshness_flag(command: str, days: int, data: str):
    if command == "queue":
        return run_cli("queue", "--assets", asset_path(FW49), "--advisory", A1, "--kev", KEV, "--data", data,
                       "--as-of", AS_OF, "--freshness-days", str(days))
    return run_cli("decide", "--asset", asset_path(FW49), "--advisory", A1, "--as-of", AS_OF,
                   "--freshness-days", str(days))


@pytest.mark.parametrize("command", ["queue", "decide"])
def test_f14_a_flag_longer_than_the_policy_is_rejected(sandbox, command):
    """--freshness-days 는 줄이기만 한다. 기본 정책(365일)에서 366 은 한 줄로 거부된다 (argparse 와 같은 모양 · 종료 코드 2)."""
    r = _freshness_flag(command, 366, "empty")
    assert (r.rc, r.out) == (2, "") and r.err.count("\n") == 1 and "--freshness-days" in r.err, (r.rc, r.out, r.err)


def test_f14_a_flag_longer_than_an_approved_shorter_policy_is_rejected(sandbox):
    _approve(sandbox, "pol", freshness_days=SHORT)
    r = _freshness_flag("queue", 30, "pol")
    assert (r.rc, r.out) == (2, "") and "--freshness-days" in r.err and str(SHORT) in r.err, (r.rc, r.out, r.err)


@pytest.mark.parametrize("command", ["queue", "decide"])
def test_f14_control_a_flag_equal_to_the_policy_is_accepted(sandbox, command):
    """대조군: 정책 값과 같은 --freshness-days 365 는 예전처럼 받는다."""
    assert _freshness_flag(command, 365, "empty").rc == 0


# 정책 검사 — 신선도는 줄이기만 (1~365)
@pytest.mark.parametrize("days", [366, 400, 100000])
def test_f14_policy_rejects_a_freshness_longer_than_the_default(days):
    _expect_value_error(lambda: _policy(freshness_days=days))


@pytest.mark.parametrize("days", [1, SHORT, 365])
def test_f14_control_policy_accepts_a_freshness_up_to_the_default(days):
    """대조군: 1~365일은 받는다 — 줄이는 쪽이다."""
    assert _policy(freshness_days=days).freshness_days == days


def test_f14_policy_lookup_table_has_the_default_freshness():
    """정책이 '기본보다 긴가' 를 재는 수는 엔진의 기본값을 옮겨 적은 것이다 — 어긋나면 긴 값이 통과한다."""
    from otai import model, policy
    assert getattr(policy, "_FRESHNESS_DAYS", None) == model.DEFAULT_FRESHNESS_DAYS == policy.DEFAULT_POLICY.freshness_days


def test_f14_cli_refuses_to_approve_a_longer_freshness(sandbox):
    (sandbox / "long.json").write_text('{"freshness_days": 400}', encoding="utf-8")
    try:
        r = run_cli("policy", "approve", "--candidate", "long.json", "--data", "pol")
    except ValueError as exc:
        raise AssertionError(f"ValueError 가 명령 밖으로 샜습니다: {exc}") from exc
    assert (r.rc, (sandbox / "pol").exists()) == (2, False) and "freshness_days" in r.err, (r.rc, r.out, r.err)


def _stuck_long_freshness(sandbox: Path) -> Path:
    """current = 이 검사가 생기기 전에 승인된 '신선도 400일' 정책(aaaaaaaaaaaa) · 옆에 멀쩡한 정책(bbbbbbbbbbbb)."""
    root = sandbox / "pol" / "policy"
    for pid, body in ((BAD_ID, '{"freshness_days": 400}'), (GOOD_ID, '{"basis": "멀쩡한 정책"}')):
        (root / pid).mkdir(parents=True)
        (root / pid / "policy.json").write_text(body, encoding="utf-8")
    (root / "current").write_text(BAD_ID, encoding="utf-8")
    return root


def test_f14_queue_stops_on_an_approved_policy_with_a_longer_freshness(sandbox):
    """이미 승인돼 있던 긴 신선도 정책으로는 판정하지 않는다 — 기본값으로 몰래 바꾸지도 않는다 (F3 과 같은 길)."""
    _stuck_long_freshness(sandbox)
    try:
        r = run_cli(*QUEUE_POL)
    except ValueError as exc:
        raise AssertionError(f"ValueError 가 명령 밖으로 샜습니다: {exc}") from exc
    assert isinstance(r.rc, str) and "freshness_days" in r.rc and r.out == "", (r.rc, r.out)


def test_f14_show_says_one_line_for_a_longer_freshness_current_policy(sandbox):
    _stuck_long_freshness(sandbox)
    try:
        r = run_cli("policy", "show", "--data", "pol")
    except ValueError as exc:
        raise AssertionError(f"ValueError 가 명령 밖으로 샜습니다: {exc}") from exc
    assert (r.rc, r.out) == (2, "") and r.err.count("\n") == 1 and "freshness_days" in r.err, (r.rc, r.err)


def test_f14_rollback_gets_out_of_a_longer_freshness_current_policy(sandbox):
    """복구 길: 긴 신선도 정책이 current 여도 멀쩡한 정책으로 되돌릴 수 있고, 그 뒤 판정이 돈다 (고치기 전에도 됐다 — 그대로여야 한다)."""
    root = _stuck_long_freshness(sandbox)
    r = run_cli("policy", "rollback", "--data", "pol", "--to", GOOD_ID)
    assert (r.rc, _current(root)) == (0, GOOD_ID), (r.rc, r.out, r.err)
    assert run_cli(*QUEUE_POL).rc == 0


def test_f14_approve_gets_out_of_a_longer_freshness_current_policy(sandbox):
    """복구 길: 고친 정책을 다시 승인해 빠져나온다."""
    root = _stuck_long_freshness(sandbox)
    (sandbox / "good.json").write_text('{"freshness_days": 30}', encoding="utf-8")
    r = run_cli("policy", "approve", "--data", "pol", "--candidate", "good.json")
    assert r.rc == 0 and _current(root) not in (BAD_ID, ""), (r.rc, r.out, r.err)
    assert run_cli(*QUEUE_POL).rc == 0


def test_f14_rollback_to_a_longer_freshness_policy_is_refused(sandbox):
    root = _stuck_long_freshness(sandbox)
    (root / "current").write_text(GOOD_ID, encoding="utf-8")
    r = run_cli("policy", "rollback", "--data", "pol", "--to", BAD_ID)
    assert (r.rc, _current(root)) == (2, GOOD_ID) and "freshness_days" in r.err, (r.rc, r.out, r.err)


# 판정 길 하나하나 — 승인된 신선도
def test_f14_approved_freshness_reaches_decide(sandbox):
    """--data 를 주지 않으면 다른 명령과 같은 기본 자리(./data)에서 승인된 정책을 읽는다."""
    _approve(sandbox, "data", freshness_days=SHORT)
    r = run_cli("decide", "--asset", asset_path(FW49), "--advisory", A1, "--as-of", AS_OF, "--json")
    assert (r.rc, json.loads(r.out)["status"]) == (0, "stale"), (r.rc, r.out, r.err)


def test_f14_approved_freshness_reaches_report(sandbox):
    _approve(sandbox, "pol", freshness_days=SHORT)
    r = run_cli("report", "--assets", asset_path(FW49), asset_path(FW48), "--advisory", A1, "--topology", TOPOLOGY,
                "--kev", KEV, "--data", "pol", "--as-of", AS_OF, "--out", "out/f14.csv")
    if r.rc != 0:
        pytest.fail(f"전제 깨짐: report 실행 실패 {r.rc} {r.err}")
    rows = {row[2]: row for row in csv.reader(io.StringIO((sandbox / "out/f14.csv").read_text(encoding="utf-8-sig")))
            if len(row) > 9 and row[2] in (FW49, FW48)}
    if set(rows) != {FW49, FW48}:
        pytest.fail(f"전제 깨짐: 보고서 CSV 에서 두 자산의 행을 찾지 못했습니다 {sorted(rows)}")
    assert [(rows[a][0], rows[a][9]) for a in (FW49, FW48)] == [("P3", "정보 오래됨"), ("P0", "정보 오래됨")]


def _ask_judgment(sandbox: Path, monkeypatch, asset_id: str) -> dict:
    """`otai ask` 를 실제 명령으로 띄우되 소켓은 열지 않고, 서버가 쓰는 judge() 로 판정한다 (F2 테스트와 같은 방법)."""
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
    return server.judge(load_asset(sandbox / asset_path(asset_id)))["judgments"][0]


def test_f14_control_ask_without_an_approved_policy(sandbox, monkeypatch):
    """대조군: 승인된 정책이 없으면 ask 의 판정은 예전 그대로다."""
    j = _ask_judgment(sandbox, monkeypatch, FW49)
    assert (j["status"], j["bucket"]) == ("not_affected_confirmed", "P4")


def test_f14_approved_freshness_reaches_ask(sandbox, monkeypatch):
    """ask 도 --data 를 주지 않으면 다른 명령과 같은 기본 자리(./data)에서 승인된 정책을 읽는다."""
    _approve(sandbox, "data", freshness_days=SHORT)
    j = _ask_judgment(sandbox, monkeypatch, FW49)
    assert (j["status"], j["bucket"]) == ("stale", "P3"), (j["status"], j["bucket"])


def test_f14_approved_freshness_reaches_the_web_sweep_and_readers(sandbox, make_client):
    """웹앱은 시작할 때 전수 계산을 한 번 돈다(행동 큐가 그것을 읽는다). 자산별 판정 · 시점 비교는 요청 때 다시 판정한다 — 셋 다 본다."""
    _approve(sandbox, "data", freshness_days=SHORT)
    c = make_client()                                   # make_client 가 전수 계산이 끝날 때까지 기다린다
    actions = {i["asset_id"]: i for i in c.get("/api/actions").json()["items"] if i["advisory_id"] == ADV1}
    findings = c.get(f"/api/assets/{FW49}/findings").json()
    one = [f for f in findings["findings"] if f["advisory_id"] == ADV1]
    diff = [x for x in c.get("/api/timeline/diff?before=2026-02-01").json()["changes"] if x["asset_id"] == FW49]
    if len(one) != 1 or len(diff) != 1:
        pytest.fail(f"전제 깨짐: 응답 모양이 다릅니다 findings={len(one)} diff={len(diff)}")
    assert [(actions[a]["status"], actions[a]["bucket"]) for a in (FW49, FW48)] == [("stale", "P3"), ("stale", "P0")]
    assert (one[0]["status"], diff[0]["after_status"]) == ("stale", "stale")


def test_f14_preview_shows_what_queue_then_does(sandbox):
    """미리보기가 보여 준 '뒤' 가 승인한 뒤의 실제 판정과 같다 — 미리보기만 읽는 값이면 일어나지 않을 변화를 보여 준다."""
    (sandbox / "short.json").write_text(json.dumps({"freshness_days": SHORT}), encoding="utf-8")
    pv = run_cli("policy", "preview", "--candidate", "short.json", "--data", "pol", "--assets", "fixtures/assets",
                 "--advisory", A1, "--topology", TOPOLOGY, "--as-of", AS_OF)
    promised = {m.group(1): (m.group(2), m.group(3)) for m in
                re.finditer(r"^\s+(\S+)\s+ICSA-26-036-02\s+\S+→(\S+)\s+\S+→(\S+)$", pv.out, re.M)}
    if pv.rc != 0 or len(promised) < 3:
        pytest.fail(f"전제 깨짐: 미리보기가 변화를 3건 이상 보여 주지 않았습니다 rc={pv.rc} {pv.out}{pv.err}")
    _approve(sandbox, "pol", freshness_days=SHORT)
    rows = _queue_json(topo=True, data="pol")
    actual = {a: (rows[(a, ADV1)]["status"], rows[(a, ADV1)]["bucket"]) for a in promised}
    assert actual == promised


# 경로 홉 수 — 승인된 값이 경로 탐색과 강제규칙에 닿는다
def _paths_count(target: str) -> int:
    r = run_cli("paths", "--topology", TOPOLOGY, "--target", target, "--as-of", AS_OF)
    m = re.search(r"^경로 (\d+)개", r.out, re.M)
    if r.rc != 0 or not m:
        pytest.fail(f"전제 깨짐: paths 실행 실패 rc={r.rc} {r.out[:200]}{r.err}")
    return int(m.group(1))


def test_f14_control_default_hops_find_two_paths_to_the_press_cell(sandbox):
    """대조군: 기본 5홉으로는 프레스 셀까지 경로가 2개다 (6홉짜리 8개는 못 찾는다 — 실측)."""
    assert _paths_count("cell-press") == 2


def test_f14_approved_max_hops_reaches_the_paths_command(sandbox):
    _approve(sandbox, "data", max_hops=8)
    assert _paths_count("cell-press") == 10


def test_f14_approved_max_hops_reaches_the_render_command(sandbox):
    _approve(sandbox, "data", max_hops=8)
    r = run_cli("render", "--topology", TOPOLOGY, "--target", "cell-press", "--as-of", AS_OF, "--out", "out/f14.html",
                "--no-attack")
    if r.rc != 0:
        pytest.fail(f"전제 깨짐: render 실행 실패 {r.rc} {r.err}")
    assert "경로 10개" in (sandbox / "out/f14.html").read_text(encoding="utf-8")


# (기본 5홉에서 이 자산이 어떻게 나오는지는 F18 이 본다 — test_f18_six_hops_away_is_p_unknown_until_the_hop_limit_is_raised.
#  F14 때의 대조군은 '경로 없음 · P2' 를 적어 두었고, 그것이 F18 의 결함이었다.)
def test_f14_approved_max_hops_reaches_the_hard_rules(sandbox):
    """승인된 8홉 → 같은 자산에 경로가 잡혀 H03(외부 상위 Zone 도달)이 발화한다."""
    _approve(sandbox, "pol", max_hops=8)
    item = _queue_one(FW48, topology=_chain_topology(sandbox), data="pol")
    assert "H03" in item["fired_rules"] and item["bucket"] in ("P0", "P1"), _triple(item)


def test_f14_approved_max_hops_reaches_controls(sandbox):
    """controls 가 점검 항목에 대는 근거(도달성)도 승인된 홉 수로 찾은 경로를 본다."""
    _approve(sandbox, "data", max_hops=8)
    r = run_cli("controls", "--asset", asset_path(FW48), "--advisory", A1, "--topology", _chain_topology(sandbox),
                "--kev", KEV, "--standards", "data/controls", "--as-of", AS_OF, "--json")
    if r.rc != 0:
        pytest.fail(f"전제 깨짐: controls 실행 실패 {r.rc} {r.err}")
    assert "모든 구간이 확인된 경로" in r.out


def test_f14_approved_max_hops_reaches_the_web_app(sandbox, tmp_path, monkeypatch):
    """웹앱: 전수 계산의 강제규칙(행동 큐) · 노출 목록 · 공격 경로 화면이 전부 승인된 홉 수를 쓴다."""
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient
    from otai import api
    from otai.repo import Repo
    _approve(sandbox, "data", max_hops=8)
    chain = _chain_topology(sandbox)
    monkeypatch.setattr(api, "find_bundle", lambda *a, **k: None)
    monkeypatch.setattr(api, "ROOT", sandbox)
    db = str(tmp_path / "otai.db")
    repo = Repo(db)
    repo.put(support.load_body(asset_path(FW48)), AS_OF)
    repo.close()
    app = api.build_app(db=db, advisory_paths=[sandbox / A1], as_of=AS_OF, topology=sandbox / chain,
                        kev_path=sandbox / KEV)
    try:
        c = TestClient(app)
        if c.get("/api/exposures").status_code != 200:          # 전수 계산이 끝날 때까지 기다린다 (conftest 와 같은 방법)
            pytest.fail("전제 깨짐: 전수 계산이 끝나지 않았습니다")
        item = [i for i in c.get("/api/actions").json()["items"] if i["asset_id"] == FW48][0]
        paths = c.get(f"/api/graphs/attack-paths?asset_id={FW48}").json()
        assert "H03" in item["fired_rules"], (item["bucket"], item["fired_rules"])
        assert len(paths["paths"]) == 1, len(paths["paths"])
    finally:
        for key in ("repo", "store"):
            if api.CTX.get(key) is not None:
                api.CTX[key].close()


# 소스 검사 — 기본 인자에 기대는 호출이 하나라도 남으면 그 길만 조용히 옛 값(365일 · 5홉)으로 판정한다
POLICY_ARGS = {"decide_applicability": "freshness_days", "next_question": "freshness_days",
               "find_paths": "max_hops", "evaluate_reachability": "max_hops",
               "blocking_candidates": "max_hops", "find_exposure": "max_hops"}


def _calls_without_policy_value(paths) -> list:
    missing = []
    for path in paths:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.Call):
                continue
            name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
            want = POLICY_ARGS.get(name)
            if want and want not in {k.arg for k in node.keywords}:
                missing.append(f"{path.name}:{node.lineno} {name}(…) 에 {want}= 가 없습니다")
    return missing


def test_f14_control_source_check_catches_a_planted_call(tmp_path):
    """대조군: 검사가 심어 놓은 '기본 인자에 기대는 호출' 을 잡고, 값을 적은 호출은 지나친다."""
    p = tmp_path / "planted.py"
    p.write_text("d = decide_applicability(a, adv, as_of=x)\n"
                 "ok = decide_applicability(a, adv, as_of=x, freshness_days=n)\n"
                 "r = paths.evaluate_reachability(topo, aid, as_of=x)\n", encoding="utf-8")
    assert [m.split(" ")[0] for m in _calls_without_policy_value([p])] == ["planted.py:1", "planted.py:3"]


def test_f14_every_decision_call_passes_the_policy_values_explicitly():
    """otai/ 의 모든 판정·경로 호출과, 승인된 정책을 읽는 scripts/inventory.py 가 신선도 · 홉 수를 **적어서** 넘긴다."""
    files = sorted((REPO / "otai").glob("*.py")) + [REPO / "scripts" / "inventory.py"]
    assert _calls_without_policy_value(files) == []


# ── F14b · 판정 명령은 전부 같은 --data 를 받는다 (decide · controls · paths · render · ask 는 ./data 의 정책만 읽었다 — ADR-052)
DATA_COMMANDS = ["decide", "controls", "paths", "render", "ask"]


def _decide_status(*extra) -> tuple:
    r = run_cli("decide", "--asset", asset_path(FW49), "--advisory", A1, "--as-of", AS_OF, "--json", *extra)
    return r.rc, (json.loads(r.out)["status"] if r.rc == 0 else r.err.strip().splitlines()[-1:])


def _paths_out(*extra):
    r = run_cli("paths", "--topology", TOPOLOGY, "--target", "cell-press", "--as-of", AS_OF, *extra)
    m = re.search(r"^경로 (\d+)개", r.out, re.M)
    return r.rc, (int(m.group(1)) if m else r.err.strip().splitlines()[-1:])


@pytest.mark.parametrize("command", DATA_COMMANDS)
def test_f14b_control_a_policy_in_another_folder_is_not_picked_up_without_the_flag(sandbox, monkeypatch, command):
    """대조군: 다른 폴더(pol)에 승인한 정책은 --data 를 주지 않으면 닿지 않는다 — 기본 자리(./data)만 본다."""
    _approve(sandbox, "pol", freshness_days=SHORT, max_hops=8)
    if command == "decide":
        assert _decide_status() == (0, "not_affected_confirmed")
    elif command == "paths":
        assert _paths_out() == (0, 2)
    elif command == "render":
        r = run_cli("render", "--topology", TOPOLOGY, "--target", "cell-press", "--as-of", AS_OF,
                    "--out", "out/f14b.html", "--no-attack")
        assert r.rc == 0 and "경로 2개" in (sandbox / "out/f14b.html").read_text(encoding="utf-8")
    elif command == "controls":
        r = run_cli("controls", "--asset", asset_path(FW48), "--advisory", A1, "--topology", _chain_topology(sandbox),
                    "--kev", KEV, "--standards", "data/controls", "--as-of", AS_OF, "--json")
        assert r.rc == 0 and "모든 구간이 확인된 경로" not in r.out
    else:
        j = _ask_judgment(sandbox, monkeypatch, FW49)
        assert (j["status"], j["bucket"]) == ("not_affected_confirmed", "P4")


def test_f14b_decide_reads_the_policy_under_data(sandbox):
    _approve(sandbox, "pol", freshness_days=SHORT)
    assert _decide_status("--data", "pol") == (0, "stale")


def test_f14b_paths_reads_the_policy_under_data(sandbox):
    _approve(sandbox, "pol", max_hops=8)
    assert _paths_out("--data", "pol") == (0, 10)


def test_f14b_render_reads_the_policy_under_data(sandbox):
    _approve(sandbox, "pol", max_hops=8)
    r = run_cli("render", "--topology", TOPOLOGY, "--target", "cell-press", "--as-of", AS_OF, "--out", "out/f14b.html",
                "--no-attack", "--data", "pol")
    assert r.rc == 0, (r.rc, r.err.strip().splitlines()[-1:])
    assert "경로 10개" in (sandbox / "out/f14b.html").read_text(encoding="utf-8")


def test_f14b_controls_reads_the_policy_under_data(sandbox):
    """신선도와 홉 수 둘 다 — 근거 문장(도달성)과 판정 상태가 승인된 정책대로다."""
    _approve(sandbox, "pol", freshness_days=SHORT, max_hops=8)
    r = run_cli("controls", "--asset", asset_path(FW48), "--advisory", A1, "--topology", _chain_topology(sandbox),
                "--kev", KEV, "--standards", "data/controls", "--as-of", AS_OF, "--json", "--data", "pol")
    assert r.rc == 0, (r.rc, r.err.strip().splitlines()[-1:])
    assert "모든 구간이 확인된 경로" in r.out


def test_f14b_ask_reads_the_policy_under_data(sandbox, monkeypatch):
    from otai import server
    from otai.model import load_asset

    class NoSocket:
        def __init__(self, *a, **k): pass
        def serve_forever(self): pass
        def server_close(self): pass

    monkeypatch.setattr(server, "HTTPServer", NoSocket)
    _approve(sandbox, "pol", freshness_days=SHORT)
    r = run_cli("ask", "--advisory", A1, "--topology", TOPOLOGY, "--as-of", AS_OF, "--no-open", "--data", "pol")
    assert r.rc == 0, (r.rc, r.err.strip().splitlines()[-1:])
    j = server.judge(load_asset(sandbox / asset_path(FW49)))["judgments"][0]
    assert (j["status"], j["bucket"]) == ("stale", "P3"), (j["status"], j["bucket"])


def test_f14b_controls_and_queue_judge_alike_under_the_same_data(sandbox):
    """보고된 증상 그대로: queue --data X 와 controls --data X 가 같은 등급을 말한다 (그전에는 controls 가 ./data 를 봤다)."""
    _approve(sandbox, "pol", max_hops=8)
    chain = _chain_topology(sandbox)
    q = _queue_one(FW48, topology=chain, data="pol")
    r = run_cli("controls", "--asset", asset_path(FW48), "--advisory", A1, "--topology", chain, "--kev", KEV,
                "--standards", "data/controls", "--as-of", AS_OF, "--json", "--all", "--data", "pol")
    assert r.rc == 0, (r.rc, r.err.strip().splitlines()[-1:])
    assert (q["bucket"], "H02" in q["fired_rules"]) == ("P0", True), _triple(q)
    assert "H02 가 발화했습니다" in r.out and "할 일 → P0" in r.out


@pytest.mark.parametrize("command", DATA_COMMANDS)
def test_f14b_data_flag_has_the_same_default_and_type_as_queue(command):
    """--data 는 queue · report 와 같은 뜻이다: 안 주면 None(= ./data 를 본다), 주면 경로."""
    base = {"decide": ["--asset", "a.json", "--advisory", "b.json"],
            "controls": ["--asset", "a.json"],
            "paths": ["--topology", "t.json", "--target", "x"],
            "render": ["--topology", "t.json", "--target", "x", "--out", "o.html"],
            "ask": []}[command]
    queue = _parse("queue", "--assets", "a", "--advisory", "b", "--as-of", AS_OF, "--data", "pol")
    given = _parse(command, *base, "--as-of", AS_OF, "--data", "pol")
    absent = _parse(command, *base, "--as-of", AS_OF)
    assert given != 2, "--data 를 받지 않습니다"
    assert (given.data, absent.data) == (queue.data, None) == (Path("pol"), None)


# ── F15 · 웹은 끝난 · 지금 저장소와 정책에 맞는 전수 계산으로만 답한다 — 아니면 상태를 말하는 503, 바뀌면 다시 계산 (ADR-052)
READERS = ["actions", "actions.csv", "exposures", "preview"]       # 전수 계산을 읽는 곳 전부
EOL = "melsec-iqr-eol-remote"       # 행동 큐 · 노출 목록 · 렌즈 비교에 모두 나오는 예시 자산


def _read(c, reader: str):
    return c.post("/api/decisions/preview", json={}) if reader == "preview" else c.get("/api/" + reader)


def _lines(resp, reader: str) -> dict:
    """그 응답이 자산마다 말하는 것 — {asset_id: 그 자산의 줄}. 200 이 아니면 빈 사전."""
    if resp.status_code != 200:
        return {}
    out: dict = {}
    if reader == "actions.csv":
        for row in list(csv.reader(io.StringIO(resp.content.decode("utf-8-sig"))))[1:]:
            out.setdefault(row[1], []).append((row[0], row[6]))
    elif reader == "preview":
        for r in resp.json()["a"]:
            out.setdefault(r["asset_id"], []).append(r["bucket"])
    elif reader == "exposures":
        for i in resp.json()["items"]:
            out.setdefault(i["asset_id"], []).append(i["code"])
    else:
        for i in resp.json()["items"]:
            out.setdefault(i["asset_id"], []).append((i["bucket"], i["status"]))
    return out


def _sweep_threads() -> list:
    import threading
    return [t for t in threading.enumerate() if t.name == "otai-sweep"]


@pytest.fixture
def web(sandbox, tmp_path, monkeypatch):
    """웹앱을 직접 만든다 — make_client 와 달리 시작할 때의 전수 계산을 기다리지 않는다.
    web(asset_ids, prepare=저장소에 더 할 일) → TestClient. 끝나면 막아 둔 계산을 풀고 스레드를 기다린 뒤 닫는다."""
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient
    from otai import api
    from otai.repo import Repo
    monkeypatch.setattr(api, "find_bundle", lambda *a, **k: None)
    monkeypatch.setattr(api, "ROOT", sandbox)
    gates = []

    def make(asset_ids=ASSET_IDS, prepare=None):
        db = str(tmp_path / "otai.db")
        r = Repo(db)
        for a in asset_ids:
            r.put(support.load_body(asset_path(a)), AS_OF)
        if prepare:
            prepare(r)
        r.close()
        app = api.build_app(db=db, advisory_paths=[sandbox / A1, sandbox / support.A2], as_of=AS_OF,
                            topology=sandbox / TOPOLOGY, kev_path=sandbox / KEV)
        return TestClient(app, raise_server_exceptions=False)

    make.gates = gates
    yield make
    for g in gates:
        g.set()
    for t in _sweep_threads():      # 계산 중인 연결을 닫으면 SQLite 가 죽는다 — 끝나기를 기다린다
        t.join(20)
    for key in ("repo", "store"):
        if api.CTX.get(key) is not None:
            api.CTX[key].close()


def _give_up_waiting(monkeypatch, seconds=0.05, *, no_thread=False):
    """읽는 쪽의 기다림을 짧게 만든다 (실제로는 600초). no_thread=True 면 계산 스레드를 아예 띄우지 않는다 —
    '기다림보다 오래 걸리는 계산' 이다. 고치기 전 코드(threading.Event.wait(600))와 고친 뒤(api.SWEEP_WAIT_SECONDS)
    어느 쪽에서도 600초를 기다리지 않게 둘 다 바꾼다."""
    import threading as real
    import types
    from otai import api

    class GivesUp:
        def wait(self, timeout=None): return False
        def set(self): pass

    class NoThread:
        def __init__(self, *a, **k): pass
        def start(self): pass
        def is_alive(self): return False
        def join(self, timeout=None): pass

    fake = types.SimpleNamespace(**{k: getattr(real, k) for k in dir(real) if not k.startswith("_")})
    fake.Event = GivesUp
    if no_thread:
        fake.Thread = NoThread
    monkeypatch.setattr(api, "threading", fake)       # api 가 보는 이름만 — 진짜 모듈은 그대로다
    monkeypatch.setattr(api, "SWEEP_WAIT_SECONDS", seconds, raising=False)


def _hold_sweep_at(monkeypatch, web, nth: int):
    """전수 계산을 nth 번째 자산에서 붙잡아 둔다. (들어왔다 신호, 풀어 주는 신호, 계산이 본 자산 목록)을 돌려준다."""
    import threading
    from otai import api
    entered, release, calls = threading.Event(), threading.Event(), []
    real_find = api.find_exposure

    def held(asset, **kw):
        calls.append(asset.asset_id)
        if len(calls) == nth:
            entered.set()
            release.wait(20)
        return real_find(asset, **kw)

    monkeypatch.setattr(api, "find_exposure", held)
    web.gates.append(release)
    return entered, release, calls


# 상태 1 — 계산이 기다림보다 오래 걸린다
@pytest.mark.parametrize("reader", READERS)
def test_f15_a_sweep_that_outlasts_the_wait_is_not_answered_as_an_empty_list(web, monkeypatch, reader):
    """고치기 전: 행동 큐 0건 · CSV 머리줄만 · 노출 0건을 200 으로 냈다 — '할 일 없음' 으로 읽힌다."""
    _give_up_waiting(monkeypatch, no_thread=True)
    resp = _read(web(), reader)
    assert resp.status_code == 503, f"{reader}: {resp.status_code} {resp.text[:120]!r}"
    assert "계산 중" in resp.json()["detail"] and "다시 요청" in resp.json()["detail"], resp.text


def test_f15_a_running_sweep_says_how_far_it_is_and_answers_once_it_is_done(web, monkeypatch):
    _give_up_waiting(monkeypatch)
    entered, release, _calls = _hold_sweep_at(monkeypatch, web, 3)
    c = web()
    if not entered.wait(20):
        pytest.fail("전제 깨짐: 전수 계산이 세 번째 자산까지 오지 않았습니다")
    during = c.get("/api/actions")
    ops = c.get("/api/ops")
    assert during.status_code == 503, f"{during.status_code} {during.text[:120]!r}"
    assert "자산 3/12" in during.json()["detail"], during.text
    assert ops.status_code == 200 and ops.json()["sweep"]["state"] != "완료"
    release.set()
    monkeypatch.setattr("otai.api.SWEEP_WAIT_SECONDS", 60, raising=False)
    after = c.get("/api/actions")
    assert (after.status_code, len(_lines(after, "actions"))) == (200, 11)


def test_f15_control_the_status_page_answers_while_the_sweep_runs(web, monkeypatch):
    """대조군: 운영 콘솔(/api/ops)은 기다리지 않고 상태를 말한다 — 계산 중에도 200 이고 '완료' 라고 하지 않는다."""
    _give_up_waiting(monkeypatch, no_thread=True)
    r = web().get("/api/ops")
    assert r.status_code == 200 and r.json()["sweep"]["state"] != "완료", r.text[:200]


def test_f15_control_a_finished_sweep_answers_and_is_not_recomputed_by_reading(web, monkeypatch):
    """대조군: 끝난 계산은 그대로 답한다. 읽기만 해서는 다시 계산하지 않는다(요청마다 다시 돌면 규모에서 못 쓴다)."""
    from otai import api
    calls, real_find = [], api.find_exposure
    monkeypatch.setattr(api, "find_exposure", lambda asset, **kw: calls.append(asset.asset_id) or real_find(asset, **kw))
    c = web()
    seen = {reader: _read(c, reader) for reader in READERS for _ in range(2)}
    assert {reader: resp.status_code for reader, resp in seen.items()} == dict.fromkeys(READERS, 200)
    assert len(_lines(seen["actions"], "actions")) == 11 and len(_lines(seen["exposures"], "exposures")) == 3
    assert len(calls) == len(ASSET_IDS), f"전수 계산이 {len(calls) / len(ASSET_IDS):.1f}번 돌았습니다"


# 상태 2 — 계산이 끝난 뒤 저장소가 바뀌었다 (쓰는 길 다섯 × 읽는 곳)
def _real_copy(asset_id="t-real") -> dict:
    body = support.load_body(asset_path(EOL))
    body["asset_id"], body["synthetic"] = asset_id, False
    return body


def _write(c, sandbox: Path, kind: str):
    """쓰기 한 번. (응답, 그 뒤 읽는 곳에 있어야 하는 자산, 없어야 하는 자산)."""
    if kind == "post":
        return c.post("/api/assets", json=_real_copy("t-new")), {"t-new"}, set()
    if kind == "delete":
        return c.delete(f"/api/assets/{EOL}"), {FW48}, {EOL}
    if kind == "purge":
        return c.post("/api/assets/purge-demo"), {"t-real"}, set(ASSET_IDS)
    if kind == "import":
        text = (sandbox / support.CSV_SAMPLE).read_text(encoding="utf-8")
        return c.post("/api/assets/import", json={"csv": text, "apply": True}), {"plc-line1-01", "plc-line1-02"}, set()
    raise ValueError(kind)


WRITES = [(k, r) for k in ("post", "delete", "purge") for r in READERS] + [("import", r) for r in READERS[:2] + READERS[3:]]


@pytest.mark.parametrize("kind,reader", WRITES, ids=[f"{k}-{r}" for k, r in WRITES])
def test_f15_readers_follow_the_store_after_a_write(web, sandbox, kind, reader):
    """자산을 넣거나 지운 뒤 읽는 곳이 **지금 저장소**로 답한다 — 다시 시작하지 않아도.
    고치기 전: 새 자산이 행동 큐에 없고 · 지운 자산의 노출이 남고 · 예시를 지우면 실제 자산까지 큐에서 사라졌다."""
    c = web(prepare=(lambda r: r.put(_real_copy(), AS_OF)) if kind == "purge" else None)
    before = _lines(_read(c, reader), reader)
    w, present, absent = _write(c, sandbox, kind)
    if w.status_code != 200 or not before:
        pytest.fail(f"전제 깨짐: 쓰기 {w.status_code} {w.text[:120]} · 쓰기 전 읽기 {len(before)}줄")
    resp = _read(c, reader)
    got = set(_lines(resp, reader))
    assert resp.status_code == 200, f"{resp.status_code} {resp.text[:120]!r}"
    assert (sorted(present - got), sorted(absent & got)) == ([], []), "(빠진 자산, 남아 있는 지운 자산)"


@pytest.mark.parametrize("reader", ["actions", "actions.csv", "preview"])
def test_f15_readers_follow_an_answered_question(web, reader):
    """'펌웨어가 무엇입니까' 에 답하면(관측 추가) 그 자산의 줄이 바뀐다 — 답을 넣었는데 큐가 그대로면 답한 사람은 반영됐다고 믿는다."""
    c = web()
    before = _lines(_read(c, reader), reader).get("melsec-iqr-fwunknown")
    w = c.post("/api/assets/melsec-iqr-fwunknown/observations", json={"field": "firmware", "value": "48"})
    if w.status_code != 200 or not before:
        pytest.fail(f"전제 깨짐: 관측 추가 {w.status_code} {w.text[:120]} · 쓰기 전 {before}")
    after = _lines(_read(c, reader), reader).get("melsec-iqr-fwunknown")
    assert after and after != before, (before, after)
    if reader != "preview":
        assert after[0][1] == "affected_confirmed", after


def test_f15_purge_demo_no_longer_tells_the_user_to_restart(web):
    r = web(prepare=lambda r: r.put(_real_copy(), AS_OF)).post("/api/assets/purge-demo")
    assert r.status_code == 200 and "다시 시작" not in r.json()["note"], r.text


def test_f15_every_asset_write_is_counted_at_the_store_door(tmp_path):
    """웹은 '계산이 본 저장소가 지금 저장소인가' 를 저장소의 변경 횟수로 가린다. 넣기 · 지우기가 전부 세어져야
    쓰는 길(지금 여섯 · 프로젝트 파일 적용처럼 견본이 없어 돌려 보지 못하는 길 포함)을 하나도 빠뜨리지 않는다."""
    from otai.repo import Repo
    r = Repo(str(tmp_path / "r.db"))
    try:
        seen = [getattr(r, "changes", None)]
        r.put(support.load_body(asset_path(FW48)), AS_OF)
        seen.append(getattr(r, "changes", None))
        r.put(support.load_body(asset_path(FW48)), AS_OF)       # 같은 자산을 다시 넣는 것도 바뀐 것이다
        seen.append(getattr(r, "changes", None))
        r.delete(FW48)
        seen.append(getattr(r, "changes", None))
        assert seen == [0, 1, 2, 3]
    finally:
        r.close()


def test_f15_control_the_web_writes_assets_only_through_the_repo():
    """대조군(소스 검사): api.py 는 저장소의 연결(repo.conn)을 직접 만지지 않는다 — 자산을 바꾸는 길은 Repo.put · delete 와,
    put 을 한 묶음으로 부르는 Repo.put_many 뿐이다(F46 — 그 안의 쓰기는 전부 put 이다: test_f46_control_put_many_counts_every_put)."""
    tree = ast.parse((REPO / "otai" / "api.py").read_text(encoding="utf-8"))
    direct = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Attribute) and n.attr == "conn"]
    writes = sorted({n.func.attr for n in ast.walk(tree) if isinstance(n, ast.Call)
                     and isinstance(n.func, ast.Attribute) and getattr(n.func.value, "id", None) == "repo"
                     and n.func.attr not in ("list", "asset", "body", "count", "facets")})
    assert (direct, [w for w in writes if w not in ("put", "put_many", "delete", "before_close")]) == ([], []), (direct, writes)


def test_f15_a_write_that_lands_while_a_sweep_runs_is_in_the_answer(web, monkeypatch):
    """계산이 도는 중에 자산이 들어온다. 그 자산을 보지 못한 계산은 답이 되지 못한다 — 읽는 쪽은 새 계산을 기다리고,
    하던 계산은 끝까지 가지 않고 그만둔 뒤 새로 돈다(계산 스레드는 하나다)."""
    _give_up_waiting(monkeypatch)
    entered, release, calls = _hold_sweep_at(monkeypatch, web, 2)
    c = web()
    if not entered.wait(20):
        pytest.fail("전제 깨짐: 전수 계산이 두 번째 자산까지 오지 않았습니다")
    w = c.post("/api/assets", json=_real_copy("t-new"))
    if w.status_code != 200:
        pytest.fail(f"전제 깨짐: 쓰기 {w.status_code} {w.text[:120]}")
    during = c.get("/api/actions")
    assert during.status_code == 503 and "계산 중" in during.json()["detail"], f"{during.status_code} {during.text[:120]!r}"
    release.set()
    monkeypatch.setattr("otai.api.SWEEP_WAIT_SECONDS", 60, raising=False)
    after = c.get("/api/actions")
    assert after.status_code == 200 and "t-new" in _lines(after, "actions"), f"{after.status_code} {after.text[:120]!r}"
    assert c.get("/api/ops").json()["sweep"]["total"] == 13
    assert len(calls) == 2 + 13, f"붙잡혀 있던 계산이 그만두지 않았습니다 — 자산 {len(calls)}번을 봤습니다"


def test_f15_the_time_comparison_follows_the_store_after_a_write(web):
    """시점 비교(/api/timeline/diff)는 전수 계산을 읽지 않고 그때 다시 판정하지만, 한 번 낸 답을 기억해 둔다 —
    자산을 넣은 뒤에도 옛 답을 그대로 냈다."""
    c = web()
    url = "/api/timeline/diff?before=2026-02-01"
    before = c.get(url).json()
    if c.post("/api/assets", json=_real_copy("t-new")).status_code != 200:
        pytest.fail("전제 깨짐: 쓰기 실패")
    after = c.get(url).json()
    assert after["rows"]["after"] == before["rows"]["after"] + 1
    assert "t-new" in {x["asset_id"] for x in after["changes"]}


# 상태 3 — 서버를 띄워 둔 채 정책을 승인했다 (전수 계산을 읽는 곳 + 요청 때 판정하는 곳)
def _fw49_says(c, reader: str):
    if reader in READERS:
        return _lines(_read(c, reader), reader).get(FW49)
    if reader == "findings":
        return [f["status"] for f in c.get(f"/api/assets/{FW49}/findings").json()["findings"] if f["advisory_id"] == ADV1]
    if reader == "timeline":
        return [x["after_status"] for x in c.get("/api/timeline/diff?before=2026-02-01").json()["changes"]
                if x["asset_id"] == FW49]
    return c.get("/api/context").json()["policy"]


@pytest.mark.parametrize("reader,expected", [
    ("actions", [("P3", "stale")]), ("actions.csv", [("P3", "stale")]), ("preview", ["P3"]),
    ("findings", ["stale"]), ("timeline", ["stale"]), ("context", None)])
def test_f15_a_policy_approved_while_the_web_runs_reaches_the_readers(web, sandbox, reader, expected):
    """신선도 10일 정책을 명령줄로 승인한다(웹이 읽는 자리 = api.ROOT/data). 다음 요청부터 그 정책으로 답한다 —
    고치기 전에는 다시 시작할 때까지 시작할 때의 정책이었다."""
    c = web()
    before = _fw49_says(c, reader)
    _approve(sandbox, "data", freshness_days=SHORT)
    after = _fw49_says(c, reader)
    assert after != before and (expected is None or after == expected), (before, after)


def test_f15_a_policy_that_breaks_the_floors_while_the_web_runs_stops_the_answers(web, sandbox):
    """띄워 둔 채 current 가 안전 하한을 어기는 정책이 된다. 옛 정책으로 조용히 답하지 않고 어떻게 빠져나오는지 말하며
    멈춘다(503). 화면 파일은 그대로 뜬다. 멀쩡한 정책을 다시 승인하면 다시 답한다."""
    c = web()
    if c.get("/api/actions").status_code != 200:
        pytest.fail("전제 깨짐: 시작 계산이 끝나지 않았습니다")
    root = sandbox / "data" / "policy"
    (root / BAD_ID).mkdir(parents=True)
    (root / BAD_ID / "policy.json").write_text('{"vendor_critical_cvss": 9.5}', encoding="utf-8")
    (root / "current").write_text(BAD_ID, encoding="utf-8")
    stopped = {path: c.get(path) for path in ("/api/actions", "/api/exposures", f"/api/assets/{FW48}/findings",
                                               "/api/context")}
    assert {p: r.status_code for p, r in stopped.items()} == dict.fromkeys(stopped, 503)
    assert all("rollback" in r.json()["detail"] and BAD_ID in r.json()["detail"] for r in stopped.values())
    assert c.get("/app.js").status_code == 200
    _approve(sandbox, "data", freshness_days=SHORT)
    back = c.get("/api/actions")
    assert (back.status_code, _lines(back, "actions").get(FW49)) == (200, [("P3", "stale")])


def test_f15_a_policy_file_that_cannot_be_read_while_the_web_runs_is_a_503_not_a_500(web, sandbox):
    """띄워 둔 채 정책 파일이 깨진다(JSON 이 아니다). 이유 없는 500 도, 옛 정책으로 내는 200 도 아니다."""
    c = web()
    if c.get("/api/actions").status_code != 200:
        pytest.fail("전제 깨짐: 시작 계산이 끝나지 않았습니다")
    root = sandbox / "data" / "policy"
    (root / BAD_ID).mkdir(parents=True)
    (root / BAD_ID / "policy.json").write_text("{", encoding="utf-8")
    (root / "current").write_text(BAD_ID, encoding="utf-8")
    seen = {path: c.get(path) for path in ("/api/actions", f"/api/assets/{FW48}/findings")}
    assert {p: r.status_code for p, r in seen.items()} == dict.fromkeys(seen, 503)
    assert all("정책" in r.json()["detail"] and "rollback" in r.json()["detail"] for r in seen.values())
    (root / "current").unlink()
    assert c.get("/api/actions").status_code == 200


# 상태 4 — 전수 계산이 실패했다 (F12: 저장된 모르는 method). 고치거나 지우면 다시 답한다
def _stored_bad_row(r) -> None:
    body = support.load_body(asset_path(FW49))
    body["components"][0]["method"] = "Manual"
    r.conn.execute("UPDATE asset_row SET body_json = ? WHERE asset_id = ?",      # 검사를 거치지 않고 들어온 행
                   (json.dumps(body, ensure_ascii=False), FW49))
    r.conn.commit()


def test_f15_control_a_failed_sweep_is_refused_by_every_reader(web):
    """대조군(F12): 실패한 계산은 읽는 곳 넷 모두 이유를 말하는 503 이다."""
    c = web([FW49, FW48], prepare=_stored_bad_row)
    seen = {reader: _read(c, reader) for reader in READERS}
    assert {k: (r.status_code, "'Manual'" in r.text) for k, r in seen.items()} == dict.fromkeys(READERS, (503, True))


def test_f15_a_failed_sweep_says_how_to_recover(web):
    r = web([FW49, FW48], prepare=_stored_bad_row).get("/api/actions")
    assert r.status_code == 503 and "고쳐 넣거나 지우면" in r.json()["detail"], r.text


@pytest.mark.parametrize("reader", READERS)
@pytest.mark.parametrize("fix", ["post", "delete"])
def test_f15_fixing_or_deleting_the_bad_row_brings_the_readers_back(web, fix, reader):
    """F12 의 복구 길: 그 행을 고쳐 넣거나(POST) 지우면(DELETE) 읽는 곳이 다시 답한다.
    고치기 전: 둘 다 200 인데도 다시 시작할 때까지 503 이었고, 이유 문장은 이미 고친 값을 말했다."""
    c = web([FW49, FW48], prepare=_stored_bad_row)
    if _read(c, reader).status_code != 503:
        pytest.fail("전제 깨짐: 모르는 method 가 든 행이 있는데 503 이 아닙니다")
    w = (c.post("/api/assets", json=support.load_body(asset_path(FW49))) if fix == "post"
         else c.delete(f"/api/assets/{FW49}"))
    if w.status_code != 200:
        pytest.fail(f"전제 깨짐: 고치기 {w.status_code} {w.text[:120]}")
    resp = _read(c, reader)
    assert resp.status_code == 200, f"{resp.status_code} {resp.text[:160]!r}"
    assert sorted(_lines(resp, reader)) == ([FW48, FW49] if fix == "post" else [FW48])


def _stored_unreadable_row(r) -> None:
    body = support.load_body(asset_path(FW49))
    body["network"] = 3                             # 엔진이 읽지 못하는 모양 — method 검사에는 걸리지 않는다
    r.conn.execute("UPDATE asset_row SET body_json = ? WHERE asset_id = ?",
                   (json.dumps(body, ensure_ascii=False), FW49))
    r.conn.commit()


def test_f15_a_failed_sweep_names_the_asset_it_could_not_read(web):
    """'고쳐 넣거나 지우면' 이라고 말하려면 어느 자산인지 말해야 한다 — 파이썬 오류 문장만으로는 찾을 수 없다."""
    c = web([FW49, FW48], prepare=_stored_unreadable_row)
    r = c.get("/api/actions")
    assert r.status_code == 503 and FW49 in r.json()["detail"], r.text
    if c.delete(f"/api/assets/{FW49}").status_code != 200:
        pytest.fail("전제 깨짐: 지우기 실패")
    assert sorted(_lines(c.get("/api/actions"), "actions")) == [FW48]


# ── F16 · 웹 CSV 가져오기의 evidence_id 는 올린 내용의 지문에서 나온다 — 같은 입력이면 같은 id (ADR-052)
def _upload(c, text: str, apply: bool = False) -> dict:
    r = c.post("/api/assets/import", json={"csv": text, "apply": apply})
    if r.status_code != 200:
        pytest.fail(f"전제 깨짐: 가져오기 {r.status_code} {r.text[:160]}")
    return r.json()


def _created(result: dict) -> dict:
    """미리보기에서 만들 자산만 — {asset_id: 본문}."""
    made = {p["asset_id"]: p["asset"] for p in result["preview"] if p["action"] == "create"}
    if len(made) != 3:
        pytest.fail(f"전제 깨짐: 예시 대장에서 만들 자산이 3대가 아닙니다 {sorted(made)}")
    return made


def _evidence_ids(bodies: dict) -> list:
    return sorted({c["evidence_id"] for b in bodies.values() for c in b.get("components", []) if c.get("evidence_id")})


def _sample_csv(sandbox: Path) -> str:
    return (sandbox / support.CSV_SAMPLE).read_text(encoding="utf-8")


def _sha(text: str) -> str:
    import hashlib
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def test_f16_the_same_csv_uploaded_twice_gives_the_same_asset_bodies(make_client, sandbox):
    c, text = make_client(), _sample_csv(sandbox)
    assert _created(_upload(c, text)) == _created(_upload(c, text))


def test_f16_what_the_preview_shows_is_what_apply_stores(make_client, sandbox):
    """미리보기가 보여 준 자산 본문과 적용해서 저장된 본문이 같다 — 그전에는 근거 id 가 서로 달랐다."""
    c, text = make_client(), _sample_csv(sandbox)
    shown = _created(_upload(c, text))
    applied = _created(_upload(c, text, apply=True))
    stored = {aid: c.get(f"/api/assets/{aid}").json()["body"] for aid in shown}
    assert shown == applied == stored


def test_f16_evidence_id_names_the_uploaded_content_and_the_audit_log_has_the_same_digest(make_client, sandbox):
    """근거 id 는 올린 글자의 sha256 앞 12자와 줄 번호다. 감사 기록(미리보기 · 적용)에 같은 지문이 남아 id 에서 올린 기록을 찾을 수 있다."""
    from otai import api
    c, text = make_client(), _sample_csv(sandbox)
    digest = _sha(text)
    dry, done = _upload(c, text), _upload(c, text, apply=True)
    assert _evidence_ids(_created(dry)) == [f"ev-web-{digest[:12]}-line{n}" for n in (2, 3, 6)]
    logged = {e["action"]: json.loads(e["detail_json"]) for e in api.CTX["store"].events()
              if e["action"] in ("import_dry_run", "import_applied")}
    assert {a: d.get("csv_sha256") for a, d in logged.items()} == {"import_dry_run": digest, "import_applied": digest}
    assert (dry.get("csv_sha256"), done.get("csv_sha256")) == (digest, digest)


def test_f16_control_a_different_csv_gives_different_evidence_ids(make_client, sandbox):
    """대조군: 내용이 한 글자라도 다르면 근거 id 가 다르다 (줄바꿈 · BOM 이 다른 것도 다른 내용이다)."""
    c, text = make_client(), _sample_csv(sandbox)
    a, b = _evidence_ids(_created(_upload(c, text))), _evidence_ids(_created(_upload(c, text + "\n")))
    assert len(a) == len(b) == 3 and not set(a) & set(b)


def test_f16_control_the_cli_import_keeps_the_file_name_in_evidence_ids(sandbox):
    """대조군: 명령줄 `import --csv` 의 근거 id 는 그대로 파일 이름에서 나온다 — 그 파일은 사용자 손에 남아 있다."""
    r = run_cli("import", "--csv", support.CSV_SAMPLE, "--out", "out/f16", "--as-of", AS_OF, "--apply")
    if r.rc != 0:
        pytest.fail(f"전제 깨짐: import 실행 실패 {r.rc} {r.err}")
    bodies = {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in (sandbox / "out/f16").glob("*.json")}
    assert _evidence_ids(bodies) == [f"ev-assets-sample-line{n}" for n in (2, 3, 6)]


# ── F17 · --seed 폴더(Repo.import_dir)는 읽지 못하는 파일이 하나라도 있으면 파일과 이유를 말하고 멈춘다 (ADR-052)
SEED_BAD = {
    "broken.json": "{",                                                  # 깨진 JSON
    "list.json": "[1, 2]",                                               # 객체가 아닌 JSON
    "noid.json": '{"asset_type": "plc"}',                                # 자산 본문이 아니다 — asset_id 가 없다
    "unreadable.json": '{"asset_id": "t-unreadable", "network": 3}',     # 저장은 되지만 엔진이 읽지 못한다
}


def _seed_dir(tmp_path: Path, *bad) -> Path:
    """멀쩡한 자산 둘(fw48 · fw49) 사이에 읽지 못할 파일을 끼운 --seed 폴더."""
    d = tmp_path / "seed"
    d.mkdir()
    for a in (FW48, FW49):
        (d / f"{a}.json").write_text(json.dumps(support.load_body(asset_path(a)), ensure_ascii=False), encoding="utf-8")
    for name in bad:
        (d / name).write_text(SEED_BAD[name], encoding="utf-8")
    return d


@pytest.mark.parametrize("bad", list(SEED_BAD))
def test_f17_seed_stops_on_a_file_it_cannot_read_and_stores_nothing(tmp_path, bad):
    """한 줄로 파일과 이유를 말하며 멈춘다. 멀쩡한 파일도 넣지 않는다 — 반만 든 저장소로 서버가 뜨지 않게."""
    from otai.repo import Repo
    r = Repo(str(tmp_path / "r.db"))
    try:
        msg = _rejection(r.import_dir, _seed_dir(tmp_path, bad), AS_OF)
        assert bad in msg and "\n" not in msg, msg
        assert r.count() == 0, f"멈췄는데 {r.count()}대가 들어갔습니다"
    finally:
        r.close()


def test_f17_seed_names_every_file_it_cannot_read_at_once(tmp_path):
    """하나 고치고 다시 돌리고 또 하나 — 를 시키지 않는다. 읽지 못한 파일을 전부 이유와 함께 말한다."""
    from otai.repo import Repo
    r = Repo(str(tmp_path / "r.db"))
    try:
        msg = _rejection(r.import_dir, _seed_dir(tmp_path, *SEED_BAD), AS_OF)
        assert [name for name in SEED_BAD if name not in msg] == [] and "4개" in msg, msg
        assert "asset_id" in msg and "JSON" in msg and "t-unreadable" in msg and "\n" not in msg, msg
    finally:
        r.close()


def test_f17_control_a_clean_seed_folder_loads_every_file(sandbox, tmp_path):
    """대조군: 커밋된 예시 폴더와 `import --apply` 가 쓴 폴더는 전부 들어간다. *.json 이 아닌 파일은 원래 보지 않는다."""
    from otai.repo import Repo
    made = run_cli("import", "--csv", support.CSV_SAMPLE, "--out", "out/f17", "--as-of", AS_OF, "--apply")
    if made.rc != 0:
        pytest.fail(f"전제 깨짐: import 실행 실패 {made.rc} {made.err}")
    (sandbox / "fixtures/assets/README.txt").write_text("자산이 아니다", encoding="utf-8")
    r = Repo(str(tmp_path / "r.db"))
    try:
        assert (r.import_dir(sandbox / "fixtures/assets", AS_OF), r.import_dir(sandbox / "out/f17", AS_OF)) == (12, 3)
        assert r.count() == 15
    finally:
        r.close()


def _web_seed(sandbox: Path, tmp_path: Path, monkeypatch, seed: Path):
    """`otai web --seed` 를 실제 명령으로 돌린다 (서버는 띄우지 않는다). (결과, 서버를 띄우려 한 횟수)."""
    pytest.importorskip("fastapi")
    uvicorn = pytest.importorskip("uvicorn")
    from otai import api
    monkeypatch.setattr(api, "ROOT", sandbox)
    monkeypatch.setattr(api, "find_bundle", lambda *a, **k: None)
    started = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: started.append(1))
    try:
        return run_cli("web", "--advisory", A1, "--db", tmp_path / "w.db", "--topology", TOPOLOGY, "--kev", KEV,
                       "--seed", seed, "--as-of", AS_OF, "--no-open"), started
    finally:
        for key in ("repo", "store"):
            if api.CTX.get(key) is not None:
                api.CTX[key].close()
                api.CTX[key] = None


def test_f17_web_seed_stops_before_the_server_starts(sandbox, tmp_path, monkeypatch):
    """`web --seed` 가 읽지 못한 파일을 만나면 서버를 띄우지 않고 **이유 한 줄로 멈춘다** (종료 문장 = 그 한 줄).

    F17 때는 같은 문장이 명령 밖으로 나가는 ValueError 였다 — 명령줄의 오류 모양은 O9 가 맞췄다.
    """
    try:
        r, started = _web_seed(sandbox, tmp_path, monkeypatch, _seed_dir(tmp_path, "broken.json"))
    except ValueError as exc:
        raise AssertionError(f"입력 오류가 명령 밖으로 예외로 나왔습니다: {exc}") from exc
    assert isinstance(r.rc, str) and "broken.json" in r.rc and chr(10) not in r.rc and started == [], (r.rc, started)
    assert r.out == ""


def test_f17_control_web_seed_says_how_many_it_loaded(sandbox, tmp_path, monkeypatch):
    """대조군: 멀쩡한 폴더는 그대로 불러오고 몇 건인지 말한다."""
    r, started = _web_seed(sandbox, tmp_path, monkeypatch, sandbox / "fixtures/assets")
    assert r.rc == 0 and "자산 12건" in r.out and started == [1], (r.rc, r.out, r.err)


# ── F18 · 경로 찾기가 끝까지 찾지 않고 '경로 없음'(FALSE)이라고 답한다
F18_EV = {"method": "firewall_config", "observed_at": "2026-08-18T00:00:00Z", "confidence": 0.95}


def _f18_topology(folder: Path, edges, *, entries=("E",), levels=None, name="f18.json", provenance=None) -> Path:
    """합성 토폴로지 파일. edges 의 원소는 (src, dst) 또는 (src, dst, {엣지 칸}). 노드 `T` 가 표적(자산 fw48 · 안전 중요)이다."""
    levels = levels or {}
    names = sorted({n for e in edges for n in e[:2]} | set(entries) | {"T"})
    nodes = []
    for n in names:
        node = {"node_id": n, "node_type": "server", "purdue_level": levels.get(n, 3.0), "zone": "Z", "label": n,
                "is_entry_point": n in entries}
        if n == "T":
            node.update(asset_id=FW48, safety_criticality="high", node_type="plc", purdue_level=levels.get(n, 1.0))
        nodes.append(node)
    out = []
    for e in edges:
        edge = {"src": e[0], "dst": e[1], "edge_type": "can_reach", "status": "observed", "protocol": "tcp", "port": 502,
                "grants": ["control_write"] if e[1] == "T" else ["network"], "legitimate": True, "controls": [],
                "evidence": dict(F18_EV)}
        edge.update(e[2] if len(e) > 2 else {})
        out.append(edge)
    path = folder / name
    path.write_text(json.dumps({"provenance": provenance or {"synthetic": True, "warning": "테스트용 합성 토폴로지"},
                                "nodes": nodes, "edges": out}, ensure_ascii=False), encoding="utf-8")
    return path


def _f18_load(folder: Path, edges, **kw):
    from otai.topology import load_topology
    return load_topology(_f18_topology(folder, edges, **kw))


def _f18_reach(topo, max_hops=5, cap=None):
    from otai.paths import evaluate_reachability
    return evaluate_reachability(topo, FW48, as_of=AS_OF, max_hops=max_hops, require_capability=cap)


def _f18_hops(topo, max_hops=5):
    from otai.paths import find_paths
    return sorted(len(p.hops) for p in find_paths(topo, "T", as_of=AS_OF, max_hops=max_hops))


# 짧은 길 E-A-C-D-T (4홉)과 먼 길(6홉)이 중간 지점 C 에서 만난다. 두 가지 간선 이름 순서 — 어느 쪽이든 4홉 경로는 있다.
F18_SHORT_ONLY = [("E", "A"), ("A", "C"), ("C", "D"), ("D", "T")]
F18_ORDERS = {
    "long-branch-sorts-last": [("E", "A"), ("E", "B"), ("B", "X"), ("X", "Y"), ("Y", "C"), ("A", "C"), ("C", "D"), ("D", "T")],
    "long-branch-sorts-first": [("E", "B"), ("E", "Z"), ("Z", "X"), ("X", "Y"), ("Y", "C"), ("B", "C"), ("C", "D"), ("D", "T")],
}
F18_CHAIN6 = [("E", "A"), ("A", "B"), ("B", "C"), ("C", "D"), ("D", "F"), ("F", "T")]


def test_f18_control_the_short_route_alone_is_found(tmp_path):
    """대조군: 짧은 길(4홉)만 있으면 확인 경로 1개 · 도달 '예'."""
    topo = _f18_load(tmp_path, F18_SHORT_ONLY)
    assert (_f18_reach(topo).verdict, _f18_hops(topo)) == (Tri.TRUE, [4])


@pytest.mark.parametrize("order", sorted(F18_ORDERS))
def test_f18_a_short_route_is_found_when_a_longer_branch_meets_it(tmp_path, order):
    """먼 갈래가 같은 중간 지점을 지나도 상한 안의 4홉 경로를 찾는다 — 간선 이름 순서와 무관하게."""
    topo = _f18_load(tmp_path, F18_ORDERS[order])
    assert (_f18_reach(topo).verdict, _f18_hops(topo)) == (Tri.TRUE, [4])


@pytest.mark.parametrize("order", sorted(F18_ORDERS))
def test_f18_with_enough_hops_both_routes_are_listed(tmp_path, order):
    """8홉이면 4홉 · 6홉 경로 둘 다 나온다 — 중간 지점을 한 번 지났다고 다른 갈래를 버리지 않는다."""
    assert _f18_hops(_f18_load(tmp_path, F18_ORDERS[order]), max_hops=8) == [4, 6]


def test_f18_a_path_beyond_the_hop_limit_is_unknown_not_false(tmp_path):
    """상한(5홉)을 넘는 경로만 있으면 '아니오' 가 아니라 '모름' 이고, 이유가 홉 수와 max_hops 를 말한다."""
    r = _f18_reach(_f18_load(tmp_path, F18_CHAIN6))
    assert r.verdict is Tri.UNKNOWN, r.reason
    assert "6홉" in r.reason and "max_hops" in r.reason and "경로가 없다는 뜻이 아닙니다" in r.reason, r.reason
    assert getattr(r, "cause", None) == "beyond_max_hops"


def test_f18_control_raising_the_hop_limit_confirms_the_long_path(tmp_path):
    """대조군: 같은 사슬을 6홉으로 보면 확인 경로 1개 — '모름' 은 홉 수를 올리면 풀린다."""
    topo = _f18_load(tmp_path, F18_CHAIN6)
    assert (_f18_reach(topo, max_hops=6).verdict, _f18_hops(topo, max_hops=6)) == (Tri.TRUE, [6])


@pytest.mark.parametrize("edges", [[("E", "A"), ("B", "T")], [("E", "A"), ("T", "A")], [("A", "T")]],
                         ids=["island", "wrong-direction", "entry-has-no-edge"])
def test_f18_control_no_path_at_any_length_is_still_false(tmp_path, edges):
    """대조군: 홉 수와 무관하게 닿지 않으면 여전히 '아니오' 다 — 수정이 전부를 '모름' 으로 만들지 않는다."""
    r = _f18_reach(_f18_load(tmp_path, edges))
    assert (r.verdict, r.reason) == (Tri.FALSE, "토폴로지상 진입점에서 도달하는 경로가 없습니다")


# 같은 연결(U→V)을 두 번 지나야만 닿는다: V→U 에서 자격증명을 얻고 돌아와야 V→T 를 지난다. 경로 목록은
# 같은 엣지를 두 번 쓰는 길을 싣지 않는다 — 그래도 '닿지 않는다' 는 아니다.
F18_REUSE = [("E", "U"), ("U", "V"), ("V", "U", {"grants": ["credentials"]}),
             ("V", "T", {"requires": ["credentials"], "grants": ["control_write"]})]


@pytest.mark.parametrize("max_hops", [4, 5, 12])
def test_f18_a_route_that_reuses_a_connection_is_unknown_not_false(tmp_path, max_hops):
    """목록에 싣지 못하는 길(같은 연결 재사용 · 5홉)도 '아니오' 로 접지 않는다. '올리면 따라간다' 고 말하지도 않는다."""
    topo = _f18_load(tmp_path, F18_REUSE)
    r = _f18_reach(topo, max_hops=max_hops)
    assert r.verdict is Tri.UNKNOWN, r.reason
    assert _f18_hops(topo, max_hops=max_hops) == [] and "따라가 확인" not in r.reason, r.reason
    assert "같은 연결을 두 번" in r.reason, r.reason


# 열거 상한 — 경로가 MAX_PATHS 를 넘으면 '이상' 이라고 말하고, 확인 경로의 존재는 따로 찾는다
def _f18_grid(folder: Path, width=9, *, status="inferred", extra=(), **kw):
    """E → a* → b* → c* → T, 층마다 width 개 전부 연결 → 4홉 경로 width³ 개(기본 729 > 500)."""
    layers = [["%s%d" % (ch, i) for i in range(width)] for ch in "abc"]
    edges = [("E", a, {"status": status}) for a in layers[0]]
    edges += [(x, y, {"status": status}) for up, down in zip(layers, layers[1:]) for x in up for y in down]
    edges += [(c, "T", {"status": status}) for c in layers[2]]
    return _f18_load(folder, edges + list(extra), **kw)


def test_f18_more_paths_than_the_cap_are_reported_as_at_least(tmp_path):
    """경로 729개 → 500개에서 멈추고 '잘렸다' 를 싣는다. 판정 이유도 '이상' 이라고 말한다."""
    from otai.paths import MAX_PATHS, find_paths
    topo = _f18_grid(tmp_path, status="observed")
    found = find_paths(topo, "T", as_of=AS_OF, max_hops=5)
    assert (len(found), getattr(found, "truncated", None)) == (MAX_PATHS, True)
    r = _f18_reach(topo)
    assert r.verdict is Tri.TRUE and "500개 이상" in r.reason, r.reason


def test_f18_exactly_at_the_cap_is_not_called_truncated(tmp_path, monkeypatch):
    """경로가 상한과 **같은** 수면 전부 나오고, 잘린 것이 아니다 (8개 · 상한 8)."""
    from otai import paths
    monkeypatch.setattr(paths, "MAX_PATHS", 8)
    found = paths.find_paths(_f18_grid(tmp_path, width=2, status="observed"), "T", as_of=AS_OF, max_hops=5)
    assert (len(found), getattr(found, "truncated", False)) == (8, False)


def test_f18_control_a_confirmed_path_past_the_cap_still_confirms(tmp_path):
    """대조군(새 탐색을 지킨다): 추론 경로 729개가 목록을 채워도, 관측 엣지만으로 된 경로 하나가 있으면 '예' 다.

    확인 경로 E→a0x→T 는 이름 순으로 맨 앞이라 열거에서는 맨 나중에 온다 — 목록(500개)에는 못 든다.
    """
    r = _f18_reach(_f18_grid(tmp_path, extra=[("E", "a0x"), ("a0x", "T")]))
    assert r.verdict is Tri.TRUE and len(r.confirmed_paths) >= 1, r.reason


def test_f18_truncated_unconfirmed_paths_say_at_least(tmp_path):
    """추론 경로만 729개 → '모름' 이고, 이유가 '500개 이상' 이라고 말한다 (500개뿐이라고 하지 않는다)."""
    r = _f18_reach(_f18_grid(tmp_path))
    assert r.verdict is Tri.UNKNOWN and "500개 이상" in r.reason and "관측 엣지만으로 이루어진 경로는 없습니다" in r.reason, r.reason


@pytest.mark.parametrize("limit,edges", [("MAX_STEPS", F18_SHORT_ONLY),                               # 닿는 그래프 — 열거가 끊긴다
                                         ("MAX_STATES", [("E", "A"), ("A", "B"), ("B", "C"), ("X", "T")])],  # 닿지 않는 그래프
                         ids=["MAX_STEPS", "MAX_STATES"])
def test_f18_a_search_cut_by_its_work_limit_is_unknown(tmp_path, monkeypatch, limit, edges):
    """작업량 한도에 걸려 끝까지 보지 못한 탐색은 '예' 도 '아니오' 도 아닌 '모름' 이다."""
    from otai import paths
    monkeypatch.setattr(paths, limit, 1, raising=False)
    r = _f18_reach(_f18_load(tmp_path, edges))
    assert r.verdict is Tri.UNKNOWN and getattr(r, "cause", None) == "search_cut", (r.verdict, r.reason)


# 받는 쪽 — 강제규칙 · 노출 · controls · paths · render · 웹
def test_f18_six_hops_away_is_p_unknown_until_the_hop_limit_is_raised(sandbox):
    """6홉 떨어진 fw48: 기본 5홉에서는 강제규칙이 **보류**(P? · 확정 시 P0), 8홉 정책이면 발화(P0)."""
    chain = _chain_topology(sandbox)
    item = _queue_one(FW48, topology=chain)
    _approve(sandbox, "pol", max_hops=8)
    raised = _queue_one(FW48, topology=chain, data="pol")
    assert (_triple(item), item["floor_if_confirmed"], sorted(p["rule_id"] for p in item["pending_escalations"])) == (
        ("affected_confirmed", "P?", []), "P0", ["H02", "H03"])
    assert _triple(raised) == ("affected_confirmed", "P0", ["H02", "H03"])


def _f18_item(topo, max_hops=5):
    import dataclasses
    from otai.kev import load_kev
    from otai.model import load_asset
    from otai.policy import DEFAULT_POLICY
    from otai.priority import evaluate_priority
    return evaluate_priority(support.decide(FW48), load_asset(REPO / asset_path(FW48)), kev=load_kev(REPO / KEV),
                             topology=topo, policy=dataclasses.replace(DEFAULT_POLICY, max_hops=max_hops))


def _f18_rules(item):
    return sorted(item.fired_rules), sorted(p.rule_id for p in item.pending_escalations)


# 내부 진입점(L3)은 1홉(제어 쓰기 능력의 근거는 없다), 외부 진입점(L5)은 6홉 — 둘 다 관측 엣지만.
F18_TWO_ENTRIES = dict(edges=[("ENG", "T", {"grants": ["network"]}), ("NET", "A"), ("A", "B"), ("B", "C"), ("C", "D"), ("D", "F"), ("F", "T")],
                       entries=("ENG", "NET"), levels={"ENG": 3.0, "NET": 5.0})


def test_f18_h03_is_not_ruled_out_by_an_external_path_beyond_the_hop_limit(tmp_path):
    """외부 진입점의 확인 경로가 홉 수 밖에 있으면 H03 은 '진입점이 모두 내부'(아니오)가 아니라 보류다."""
    assert _f18_rules(_f18_item(_f18_load(tmp_path, **F18_TWO_ENTRIES))) == ([], ["H02", "H03"])


def test_f18_control_h03_fires_once_the_hop_limit_covers_the_external_path(tmp_path):
    """대조군: 8홉으로 보면 외부 진입점의 확인 경로가 목록에 들어 H03 이 발화한다."""
    assert _f18_rules(_f18_item(_f18_load(tmp_path, **F18_TWO_ENTRIES), max_hops=8)) == (["H02", "H03"], [])


def test_f18_control_h03_stays_off_when_no_external_entry_reaches(tmp_path):
    """대조군: 외부 진입점이 어떤 길로도 닿지 않으면 H03 은 여전히 '아니오' 다 (보류로 부풀리지 않는다)."""
    topo = _f18_load(tmp_path, [("ENG", "T", {"grants": ["network"]}), ("NET", "A")], entries=("ENG", "NET"),
                     levels={"ENG": 3.0, "NET": 5.0})
    assert _f18_rules(_f18_item(topo)) == ([], ["H02"])


def test_f18_control_h03_fires_for_an_external_path_past_the_path_cap(tmp_path, monkeypatch):
    """대조군(새 탐색을 지킨다): 내부 진입점의 경로가 목록 상한을 다 채워도 외부 진입점의 확인 경로를 따로 찾는다."""
    from otai import paths
    monkeypatch.setattr(paths, "MAX_PATHS", 4)
    topo = _f18_grid(tmp_path, width=2, status="observed", extra=[("NET", "T")], entries=("E", "NET"),
                     levels={"E": 3.0, "NET": 5.0})
    assert _f18_rules(_f18_item(topo)) == (["H02", "H03"], [])


def test_f18_exposure_and_controls_do_not_call_a_cut_search_an_inference(sandbox):
    """노출 찾기와 controls 가 '홉 수에서 끊겼다' 를 '닿지 않는다' 로도 '일부 구간이 추론' 으로도 말하지 않는다."""
    from otai import exposure
    from otai.model import load_asset
    from otai.topology import load_topology
    chain = _chain_topology(sandbox)
    check = exposure._reachable(load_asset(REPO / asset_path(FW48)), load_topology(sandbox / chain), AS_OF, 5)
    r = run_cli("controls", "--asset", asset_path(FW48), "--advisory", A1, "--topology", chain, "--kev", KEV,
                "--standards", "data/controls", "--as-of", AS_OF, "--json")
    if r.rc != 0:
        pytest.fail(f"전제 깨짐: controls 실행 실패 {r.rc} {r.err}")
    assert check.value is Tri.UNKNOWN and "탐색이 거기서 끊겼습니다" in check.evidence, check
    assert "탐색이 거기서 끊겼습니다" in r.out and "닿는 길을 찾지 못했습니다. " not in r.out
    assert "경로 일부가 추론이라" not in r.out


def test_f18_paths_and_render_say_when_the_listing_is_not_everything(sandbox):
    """`paths` · `render`: 경로 0개 옆에 '더 긴 길이 있다' 를 말한다 — '경로 0개' 만 보이면 '없음' 으로 읽힌다."""
    chain = _chain_topology(sandbox)
    p = run_cli("paths", "--topology", chain, "--target", "plc-fw48", "--as-of", AS_OF)
    r = run_cli("render", "--topology", chain, "--target", "plc-fw48", "--as-of", AS_OF, "--out", "out/f18.html",
                "--no-attack")
    if p.rc != 0 or r.rc != 0:
        pytest.fail(f"전제 깨짐: paths/render 실행 실패 {p.rc} {p.err} {r.rc} {r.err}")
    assert "도달성: 미상" in p.out and "경로 0개" in p.out and "더 긴 길이 있습니다" in p.out, p.out
    html = (sandbox / "out/f18.html").read_text(encoding="utf-8")
    assert "이 목록은 전부가 아닙니다" in html and "더 긴 길이 있습니다" in html


def test_f18_control_a_complete_listing_carries_no_note(sandbox):
    """대조군: 탐색이 끊기지 않은 목록(참조 토폴로지의 fw48)에는 주의 문장이 없다."""
    p = run_cli("paths", "--topology", TOPOLOGY, "--target", "plc-fw48", "--as-of", AS_OF)
    assert p.rc == 0 and "[주의]" not in p.out and "남습니다" not in p.out


def test_f18_blocking_candidates_do_not_report_zero_remaining_while_a_longer_route_remains(sandbox):
    """참조 토폴로지의 프레스 셀(5홉): 끊으면 5홉 안의 경로가 0개가 되는 엣지 넷 중 셋은 6홉 길이 남는다 — 그렇게 말한다."""
    from otai.paths import blocking_candidates, find_paths
    from otai.topology import load_topology
    topo = load_topology(REPO / TOPOLOGY)
    zero = [c for c in blocking_candidates(topo, ["cell-press"], as_of=AS_OF, top=4, max_hops=5) if c.paths_remaining == 0]
    longer = [bool(find_paths(topo.without(c.edge.key), "cell-press", as_of=AS_OF, max_hops=8)) for c in zero]
    p = run_cli("paths", "--topology", TOPOLOGY, "--target", "cell-press", "--as-of", AS_OF)
    r = run_cli("render", "--topology", TOPOLOGY, "--target", "cell-press", "--as-of", AS_OF, "--out", "out/f18b.html",
                "--no-attack")
    if sorted(longer) != [False, True, True, True] or p.rc != 0 or r.rc != 0:
        pytest.fail(f"전제 깨짐: '0개 남음' 후보 {len(zero)}개 · 8홉에서 남는 길 {longer} · rc {p.rc} {r.rc}")
    assert [getattr(c, "longer_remains", False) for c in zero] == longer
    assert p.out.count("더 긴 길이 남습니다") == 3, p.out
    assert (sandbox / "out/f18b.html").read_text(encoding="utf-8").count("더 긴 길이 남습니다") == 3


def test_f18_web_attack_paths_and_mindmap_say_the_search_was_cut(sandbox, tmp_path, monkeypatch):
    """웹: 공격 경로 응답의 `"paths": []` 옆에 '전부가 아니다' 가 실리고, 마인드맵의 도달성은 '아니오' 가 아니다."""
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient
    from otai import api
    from otai.repo import Repo
    chain = _chain_topology(sandbox)
    monkeypatch.setattr(api, "find_bundle", lambda *a, **k: None)
    monkeypatch.setattr(api, "ROOT", sandbox)
    db = str(tmp_path / "otai.db")
    repo = Repo(db)
    repo.put(support.load_body(asset_path(FW48)), AS_OF)
    repo.close()
    app = api.build_app(db=db, advisory_paths=[sandbox / A1], as_of=AS_OF, topology=sandbox / chain,
                        kev_path=sandbox / KEV)
    try:
        c = TestClient(app)
        if c.get("/api/exposures").status_code != 200:          # 전수 계산이 끝날 때까지 기다린다 (conftest 와 같은 방법)
            pytest.fail("전제 깨짐: 전수 계산이 끝나지 않았습니다")
        paths = c.get(f"/api/graphs/attack-paths?asset_id={FW48}").json()
        mindmap = json.dumps(c.get(f"/api/assets/{FW48}/mindmap").json(), ensure_ascii=False)
        item = [i for i in c.get("/api/actions").json()["items"] if i["asset_id"] == FW48][0]
        search = paths.get("search") or {}
        assert paths["paths"] == [] and search.get("complete") is False, paths.keys()
        assert search.get("unlisted") == [{"entry": "internet", "hops": 6}] and "더 긴 길이 있습니다" in search.get("note", "")
        assert "도달성 미상" in mindmap and "도달성 아니오" not in mindmap
        assert item["bucket"] == "P?", (item["bucket"], item["fired_rules"])
    finally:
        for key in ("repo", "store"):
            if api.CTX.get(key) is not None:
                api.CTX[key].close()


def test_f18_control_web_attack_paths_of_a_complete_search_carry_no_marker(client):
    """대조군: 끊기지 않은 탐색의 응답에는 표시가 없다 — 평소 응답 모양은 그대로다."""
    body = client.get(f"/api/graphs/attack-paths?asset_id={FW48}").json()
    assert body["paths"] and "search" not in body
    assert all("longer_remains" not in b and "at_least" not in b for b in body["blocks"])


# 전수 열거와 맞춰 보기 — 탐색을 줄이는 어떤 꾀도 넣지 않은 열거기(같은 엣지 재사용 금지 · 능력 규칙은 같다)
def _f18_brute(topo, target: str, max_hops: int):
    """[(진입점, (엣지 key, …), 엣지들, 마지막 능력)] — 스택 깊이 우선, 가지치기 없음.

    표적이 곧 진입점이면 **0홉 경로**가 하나 있다 (F21): 엣지 없음 · 능력은 출발할 때의 것.
    """
    out = []
    for entry in sorted(n.node_id for n in topo.entry_points):
        if entry == target:
            out.append((entry, (), (), frozenset({"network"})))
        stack = [(entry, frozenset({"network"}), ())]
        while stack:
            node, caps, hops = stack.pop()
            if len(hops) >= max_hops:
                continue
            for e in topo.out_edges(node):
                if not set(e.requires) <= caps or any(h.key == e.key for h in hops):
                    continue
                new_caps, new_hops = caps | set(e.grants), hops + (e,)
                if e.dst == target:
                    out.append((entry, tuple(h.key for h in new_hops), new_hops, new_caps))
                else:
                    stack.append((e.dst, new_caps, new_hops))
    return out


def _f18_reachable_at_any_length(topo, target: str) -> bool:
    """홉 수 · 엣지 재사용 제한 없이, 어느 진입점에서든 한 홉 이상으로 표적에 닿는가 (고정점까지 반복)."""
    states = {(n.node_id, frozenset({"network"})) for n in topo.entry_points}
    arrived, grew = False, True
    while grew:
        grew = False
        for node, caps in list(states):
            for e in topo.out_edges(node):
                if set(e.requires) <= caps:
                    arrived = arrived or e.dst == target
                    nxt = (e.dst, caps | set(e.grants))
                    if nxt not in states:
                        states.add(nxt)
                        grew = True
    return arrived


def _f18_confirmed(edges) -> bool:
    return all(e.status == "observed" for e in edges)


def _f18_expected_verdict(topo, target, max_hops, cap=None) -> Tri:
    """전수 열거가 정하는 판정. 확인 경로가 있으면 예 · 경로가 있거나 더 긴 길이 있으면 모름 · 어떤 길도 없으면 아니오."""
    brute = _f18_brute(topo, target, max_hops)
    if any(_f18_confirmed(es) and (cap is None or cap in caps) for _, _, es, caps in brute):
        return Tri.TRUE
    return Tri.UNKNOWN if brute or _f18_reachable_at_any_length(topo, target) else Tri.FALSE


def _f18_compare(topo, target: str, max_hops: int, label: str) -> list:
    """find_paths · evaluate_reachability · blocking_candidates 를 전수 열거와 비교해 어긋난 곳을 돌려준다."""
    from otai.paths import blocking_candidates, evaluate_reachability, find_paths
    bad = []
    brute = _f18_brute(topo, target, max_hops)
    found = find_paths(topo, target, as_of=AS_OF, max_hops=max_hops)
    if sorted((p.entry, p.edge_keys, p.is_confirmed) for p in found) != sorted(
            (entry, keys, _f18_confirmed(es)) for entry, keys, es, _ in brute):
        bad.append(f"{label}: 경로 목록 {len(found)}개(확인 {sum(p.is_confirmed for p in found)}) ≠ 전수 {len(brute)}개"
                   f"(확인 {sum(_f18_confirmed(es) for _, _, es, _ in brute)})")
    node = topo.nodes[target]
    if node.asset_id:
        for cap in (None, "control_write"):
            got = evaluate_reachability(topo, node.asset_id, as_of=AS_OF, max_hops=max_hops, require_capability=cap)
            want = _f18_expected_verdict(topo, target, max_hops, cap)
            if got.verdict is not want:
                bad.append(f"{label}: 판정(능력 {cap}) {got.verdict} ≠ 전수 {want}")
            if got.verdict is Tri.FALSE and _f18_brute(topo, target, len(topo.edges)):
                bad.append(f"{label}: '아니오' 인데 홉 수를 풀면 경로가 있다")
            if got.verdict is Tri.TRUE and not all(p.is_confirmed for p in got.confirmed_paths):
                bad.append(f"{label}: 확인 경로 목록에 확인되지 않은 경로가 있다")
    blocks = blocking_candidates(topo, [target], as_of=AS_OF, top=10_000, max_hops=max_hops)
    if {c.edge.key for c in blocks} != {k for _, keys, _, _ in brute for k in keys}:
        bad.append(f"{label}: 차단 후보 {len(blocks)}개 ≠ 전수 경로에 나오는 엣지")
    for c in blocks:
        pruned = topo.without(c.edge.key)
        after = len(_f18_brute(pruned, target, max_hops))
        if (c.paths_cut, c.paths_remaining) != (len(brute) - after, after):
            bad.append(f"{label}: 차단 {c.edge.key} (끊김 {c.paths_cut} · 남음 {c.paths_remaining}) ≠ 전수 "
                       f"({len(brute) - after} · {after})")
        if after == 0 and getattr(c, "longer_remains", False) is not _f18_reachable_at_any_length(pruned, target):
            bad.append(f"{label}: 차단 {c.edge.key} 뒤 남는 경로 0 — '더 긴 길이 남는다' 표시가 전수와 다르다")
    return bad


def _f18_random_topology(seed: int):
    """작은 무작위 그래프: 능력 요구/부여 · 엣지 상태 셋 · 진입점 1~2개 · 순환 · 같은 두 노드 사이의 다른 관계."""
    import random
    from otai.topology import Edge, Node, Topology
    rnd = random.Random(seed)
    n = rnd.randint(4, 8)
    names = ["n%d" % i for i in range(n)]
    entries = set(rnd.sample(names, rnd.choice((1, 1, 2))))
    target = rnd.choice(names)
    nodes = {x: Node(node_id=x, node_type="server", purdue_level=3.0, zone="Z", label=x,
                     asset_id=("tgt" if x == target else None), is_entry_point=x in entries) for x in names}
    edges = []
    for _ in range(rnd.randint(n, int(n * 2.5))):
        edges.append(Edge(
            src=rnd.choice(names), dst=rnd.choice(names),
            edge_type=rnd.choice(("can_reach", "can_reach", "can_reach", "administers")),
            status=rnd.choice(("observed",) * 6 + ("inferred",) * 3 + ("unknown",)),
            requires=rnd.choice(((),) * 6 + (("network",),) * 2 + (("credentials",),) * 2 + (("code_exec",),)),
            grants=rnd.choice(((),) * 3 + (("network",),) * 2 + (("credentials",),) * 3 + (("code_exec",),) * 2
                              + (("control_write",),)),
            evidence=dict(F18_EV)))
    return Topology(nodes=nodes, edges=tuple(edges), provenance={"synthetic": True}, source_path="random"), target


F18_SEEDS = range(400)


def test_f18_control_the_random_graphs_cover_every_verdict_and_the_hard_cases():
    """대조군: 무작위 그래프 400개가 판정 셋과 '상한 안에는 경로가 없고 더 긴 길만 있는' 경우를 담고 있다."""
    seen, beyond = set(), 0
    for seed in F18_SEEDS:
        topo, target = _f18_random_topology(seed)
        for hops in (3, 5):
            seen.add(_f18_expected_verdict(topo, target, hops))
            if not _f18_brute(topo, target, hops) and _f18_reachable_at_any_length(topo, target):
                beyond += 1
    assert seen == {Tri.TRUE, Tri.UNKNOWN, Tri.FALSE} and beyond >= 10, (seen, beyond)


def test_f18_search_matches_brute_force_on_random_graphs():
    """무작위 그래프 400개 × 3·5홉: 경로 목록 · 확인/미확인 · 판정(능력 유무) · 차단 후보의 두 수가 전수 열거와 같다."""
    bad = []
    for seed in F18_SEEDS:
        topo, target = _f18_random_topology(seed)
        for hops in (3, 5):
            bad += _f18_compare(topo, target, hops, f"seed {seed} · {hops}홉")
    assert bad == [], "%d곳이 다르다 — 처음 10곳: %s" % (len(bad), bad[:10])


def test_f18_a_capped_listing_says_so_on_random_graphs(monkeypatch):
    """목록 상한을 3으로 줄여도: 넘으면 '잘렸다' 를 싣고, 판정은 상한 없는 전수 열거와 같다."""
    from otai import paths
    bad = []
    for seed in F18_SEEDS:
        topo, target = _f18_random_topology(seed)
        brute = _f18_brute(topo, target, 5)
        found = paths.find_paths(topo, target, as_of=AS_OF, max_hops=5, max_paths=3)
        if (len(found), getattr(found, "truncated", False)) != (min(len(brute), 3), len(brute) > 3):
            bad.append(f"seed {seed}: {len(found)}개 · 잘림 {getattr(found, 'truncated', None)} ≠ 전수 {len(brute)}개")
    monkeypatch.setattr(paths, "MAX_PATHS", 3)
    for seed in F18_SEEDS:
        topo, target = _f18_random_topology(seed)
        for cap in (None, "control_write"):
            got = paths.evaluate_reachability(topo, "tgt", as_of=AS_OF, max_hops=5, require_capability=cap).verdict
            if got is not _f18_expected_verdict(topo, target, 5, cap):
                bad.append(f"seed {seed}: 상한 3 에서 판정(능력 {cap}) {got} ≠ 전수")
    assert bad == [], "%d곳이 다르다 — 처음 10곳: %s" % (len(bad), bad[:10])


@pytest.mark.parametrize("name", sorted(p.name for p in (REPO / "fixtures" / "topology").glob("*.json")))
def test_f18_control_committed_topologies_match_brute_force(name):
    """회귀 방지: 커밋된 토폴로지에서는 5·8홉 모두 전수 열거와 같다 (진입점이 아닌 표적은 F18 전에도 같았다)."""
    from otai.topology import load_topology
    topo = load_topology(REPO / "fixtures" / "topology" / name)     # 사이트 프로파일 둘은 노드 0개로 읽힌다
    bad = []
    for hops in (5, 8):
        for node in sorted(topo.nodes):
            bad += [m for m in _f18_compare(topo, node, hops, f"{name} · {node} · {hops}홉") if "표시가 전수와" not in m]
    assert bad == []


def test_f18_control_reference_path_counts_are_pinned():
    """대조군: 참조 토폴로지의 경로 수(5홉 → 8홉). F14 가 적어 둔 수 그대로다 — 탐색을 바꿔도 움직이지 않는다."""
    from otai.paths import find_paths
    from otai.topology import load_topology
    topo = load_topology(REPO / TOPOLOGY)
    count = lambda t, h: len(find_paths(topo, t, as_of=AS_OF, max_hops=h))        # noqa: E731
    assert {t: (count(t, 5), count(t, 8)) for t in ("cell-press", "plc-fw48", "plc-r08pcpu", "hmi-l2-003")} == {
        "cell-press": (2, 10), "plc-fw48": (6, 6), "plc-r08pcpu": (4, 4), "hmi-l2-003": (4, 4)}


# ── F20 · 외부 진입점이 추론 엣지로만 닿는데 H03 이 '진입점이 모두 내부'(아니오)라고 한다
def _f20_topology(tmp_path, outside_level, status):
    """내부 진입점 ENG(L3)는 확인 경로 1홉(제어 쓰기 근거 없음), 다른 진입점 OUT 은 2홉 — 첫 엣지의 상태를 바꿔 본다."""
    return _f18_load(tmp_path, [("ENG", "T", {"grants": ["network"]}), ("OUT", "A", {"status": status}), ("A", "T")],
                     entries=("ENG", "OUT"), levels={"ENG": 3.0, "OUT": outside_level})


@pytest.mark.parametrize("status", ["inferred", "unknown"])
@pytest.mark.parametrize("level", [5.0, 4.0, None], ids=["L5", "L4", "level-unknown"])
def test_f20_h03_is_pending_when_an_outside_entry_reaches_over_unconfirmed_edges(tmp_path, level, status):
    """외부(또는 레벨 미상) 진입점이 상한 안에서 추론·미상 엣지로 닿으면 H03 은 '아니오' 가 아니라 보류다 (ADR-014)."""
    item = _f18_item(_f20_topology(tmp_path, level, status))
    assert _f18_rules(item) == ([], ["H02", "H03"])
    h03 = [p for p in item.pending_escalations if p.rule_id == "H03"][0]
    assert h03.missing == ["외부 상위 Zone 도달"] and h03.floor_if_confirmed in ("P0", "P1")


def test_f20_control_h03_fires_when_the_outside_route_is_observed(tmp_path):
    """대조군: 같은 길이 전부 관측 엣지면 H03 은 발화한다."""
    assert "H03" in _f18_rules(_f18_item(_f20_topology(tmp_path, 5.0, "observed")))[0]


@pytest.mark.parametrize("status", ["inferred", "unknown"])
def test_f20_control_an_unconfirmed_route_from_an_internal_entry_does_not_hold_h03(tmp_path, status):
    """대조군: 추론 엣지로 닿는 진입점이 **내부**(L3)면 H03 은 여전히 '아니오' 다 — 보류로 부풀리지 않는다."""
    assert _f18_rules(_f18_item(_f20_topology(tmp_path, 3.0, status))) == ([], ["H02"])


# ── F21 · 자산의 노드가 곧 진입점인데 '경로가 없습니다'(아니오)라고 한다
F21_SHAPES = {
    "alone": [],                                    # 엣지가 하나도 없다
    "only-outgoing": [("T", "A")],                  # 나가는 엣지뿐
    "another-entry-leads-here": [("E", "T")],       # 다른 진입점에서도 닿는다 (전에도 '예' 였지만 0홉은 말하지 않았다)
}


def _f21_topology(tmp_path, shape="alone", level=4.0):
    entries = ("E", "T") if shape == "another-entry-leads-here" else ("T",)
    return _f18_load(tmp_path, F21_SHAPES[shape], entries=entries, levels={"T": level, "E": 3.0})


@pytest.mark.parametrize("shape", sorted(F21_SHAPES))
def test_f21_an_asset_on_an_entry_point_is_reachable_and_says_why(tmp_path, shape):
    """진입점으로 선언된 노드의 자산은 닿는다 — 0홉 경로 하나가 확인 경로로 실리고, 이유가 '진입점' 이라고 말한다."""
    r = _f18_reach(_f21_topology(tmp_path, shape))
    assert r.verdict is Tri.TRUE and "진입점으로 선언" in r.reason and "0홉" in r.reason, r.reason
    assert [len(p.hops) for p in r.confirmed_paths if p.entry == "T"] == [0]
    assert getattr(r, "cause", None) == "entry_point"


def test_f21_an_entry_point_does_not_prove_control_write(tmp_path):
    """제어 쓰기 능력을 요구하면: 닿기는 하지만 그 능력의 근거가 없다 → '아니오' 가 아니라 '모름' (R06 — 능력을 지어내지 않는다)."""
    r = _f18_reach(_f21_topology(tmp_path), cap="control_write")
    assert r.verdict is Tri.UNKNOWN and "control_write 능력을 얻는다는 근거가 없습니다" in r.reason, r.reason


def test_f21_control_an_ordinary_node_without_a_route_is_still_unreachable(tmp_path):
    """대조군: 진입점이 아닌 노드는 들어오는 길이 없으면 여전히 '아니오' 다."""
    r = _f18_reach(_f18_load(tmp_path, [("T", "A")], entries=("E",)))
    assert (r.verdict, r.reason) == (Tri.FALSE, "토폴로지상 진입점에서 도달하는 경로가 없습니다")


@pytest.mark.parametrize("level,want", [(5.0, (["H03"], ["H02"])), (4.0, (["H03"], ["H02"])),
                                        (None, ([], ["H02", "H03"])), (3.0, ([], ["H02"]))],
                         ids=["L5", "L4", "level-unknown", "L3-internal"])
def test_f21_hard_rules_agree_with_the_entry_point(tmp_path, level, want):
    """H03: 그 진입점이 외부(L4 이상)면 발화 · 레벨 미상이면 보류 · 내부면 '아니오'. H02 는 제어 쓰기 근거가 없어 보류."""
    assert _f18_rules(_f18_item(_f21_topology(tmp_path, level=level))) == want


def test_f21_paths_lists_the_zero_hop_route_and_blocking_never_reports_it_cut(tmp_path):
    """find_paths 는 0홉 경로를 싣는다. 엣지를 끊어도 그 경로는 남는다 — 차단 후보의 '남는 경로' 가 0 이 되지 않는다."""
    from otai.paths import blocking_candidates, find_paths
    topo = _f21_topology(tmp_path, "another-entry-leads-here")
    found = find_paths(topo, "T", as_of=AS_OF, max_hops=5)
    blocks = blocking_candidates(topo, ["T"], as_of=AS_OF, top=9, max_hops=5)
    assert sorted((p.entry, len(p.hops), p.is_confirmed) for p in found) == [("E", 1, True), ("T", 0, True)]
    assert [(b.edge.key, b.paths_cut, b.paths_remaining) for b in blocks] == [("E->T:can_reach", 1, 1)]


def test_f21_exposure_controls_paths_and_render_agree(sandbox):
    """노출 찾기 · controls · paths · render 가 같은 말을 한다: 닿는다(0홉) · 제어 쓰기는 근거 없음 — 어디도 '닿지 않는다' 고 하지 않는다."""
    from otai import exposure
    from otai.model import load_asset
    from otai.topology import load_topology
    path = _f18_topology(sandbox, [("T", "A")], entries=("T",), levels={"T": 4.0}, name="f21.json")
    check = exposure._reachable(load_asset(REPO / asset_path(FW48)), load_topology(path), AS_OF, 5)
    c = run_cli("controls", "--asset", asset_path(FW48), "--advisory", A1, "--topology", "f21.json", "--kev", KEV,
                "--standards", "data/controls", "--as-of", AS_OF, "--json")
    p = run_cli("paths", "--topology", "f21.json", "--target", "T", "--as-of", AS_OF)
    r = run_cli("render", "--topology", "f21.json", "--target", "T", "--as-of", AS_OF, "--out", "out/f21.html", "--no-attack")
    if c.rc != 0 or p.rc != 0 or r.rc != 0:
        pytest.fail(f"전제 깨짐: 실행 실패 {c.rc} {c.err} {p.rc} {p.err} {r.rc} {r.err}")
    assert check.value is Tri.UNKNOWN, check
    assert "닿는 길을 찾지 못했습니다. " not in c.out
    assert "도달성: 예" in p.out and "경로 1개" in p.out and "0홉" in p.out and "진입점으로 선언" in p.out, p.out
    html = (sandbox / "out/f21.html").read_text(encoding="utf-8")
    assert "경로 1개" in html and "진입점으로 선언" in html


def test_f21_web_attack_paths_and_mindmap_agree(sandbox, tmp_path, monkeypatch):
    """웹: 공격 경로 응답에 0홉 경로가 실리고, 마인드맵의 도달성은 '예' 다."""
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient
    from otai import api
    from otai.repo import Repo
    path = _f18_topology(sandbox, [("T", "A")], entries=("T",), levels={"T": 4.0}, name="f21.json")
    monkeypatch.setattr(api, "find_bundle", lambda *a, **k: None)
    monkeypatch.setattr(api, "ROOT", sandbox)
    db = str(tmp_path / "otai.db")
    repo = Repo(db)
    repo.put(support.load_body(asset_path(FW48)), AS_OF)
    repo.close()
    app = api.build_app(db=db, advisory_paths=[sandbox / A1], as_of=AS_OF, topology=path, kev_path=sandbox / KEV)
    try:
        c = TestClient(app)
        if c.get("/api/exposures").status_code != 200:          # 전수 계산이 끝날 때까지 기다린다 (conftest 와 같은 방법)
            pytest.fail("전제 깨짐: 전수 계산이 끝나지 않았습니다")
        body = c.get(f"/api/graphs/attack-paths?asset_id={FW48}").json()
        mindmap = json.dumps(c.get(f"/api/assets/{FW48}/mindmap").json(), ensure_ascii=False)
        item = [i for i in c.get("/api/actions").json()["items"] if i["asset_id"] == FW48][0]
        assert [(p["status"], p["nodes"], p["hops"]) for p in body["paths"]] == [("confirmed", ["T"], [])]
        assert "search" not in body and "도달성 예" in mindmap and "0홉" in mindmap
        assert "H03" in item["fired_rules"], (item["bucket"], item["fired_rules"])
    finally:
        for key in ("repo", "store"):
            if api.CTX.get(key) is not None:
                api.CTX[key].close()


# ── O11 · 노출 찾기 · controls 가 모든 '모름' 을 "일부 구간이 추론" 이라고 말한다 · 풀리지 않는 것을 풀린다고 말한다
def _o11_exposure_words(topo) -> str:
    from otai import exposure
    from otai.model import load_asset
    check = exposure._reachable(load_asset(REPO / asset_path(FW48)), topo, AS_OF, 5)
    if check.value is not Tri.UNKNOWN:
        pytest.fail(f"전제 깨짐: 이 토폴로지에서 도달성이 '모름' 이 아니다 — {check}")
    return check.evidence


O11_CASES = {
    # 까닭 → (토폴로지, 문장에 있어야 하는 말)
    "no-entry-point": (dict(edges=[("E", "T")], entries=()), "진입점이 적혀 있지 않습니다"),
    "edges-incomplete": (dict(edges=[("E", "A")], provenance={"synthetic": True, "edges_may_be_incomplete": True}),
                         "연결 목록이 전부가 아닙니다"),
    "no-capability-evidence": (dict(edges=[("E", "T", {"grants": ["network"]})]), "제어 쓰기를 할 수 있다는 근거가 없습니다"),
    "route-reuses-a-connection": (dict(edges=F18_REUSE), "같은 연결을 두 번 지나야"),
}


@pytest.mark.parametrize("case", sorted(O11_CASES))
def test_o11_exposure_says_why_reachability_is_unknown(tmp_path, case):
    """노출 찾기의 '모름' 문장이 실제 까닭을 말한다 — 추론 구간이 없는데 "일부 구간이 추론" 이라고 하지 않는다."""
    kw, want = O11_CASES[case]
    words = _o11_exposure_words(_f18_load(tmp_path, **kw))
    assert want in words and "추론" not in words and "더 긴 길" not in words, words


def test_o11_control_an_inferred_route_is_still_described_as_inferred(tmp_path):
    """대조군: 정말 추론 구간 때문에 모르는 경우의 문장은 그대로다."""
    topo = _f18_load(tmp_path, [("E", "T", {"status": "inferred"})])
    assert _o11_exposure_words(topo) == "일부 구간이 추론이라 확정할 수 없습니다"


def _o11_controls(sandbox, **kw) -> str:
    _f18_topology(sandbox, name="o11.json", **kw)
    r = run_cli("controls", "--asset", asset_path(FW48), "--advisory", A1, "--topology", "o11.json", "--kev", KEV,
                "--standards", "data/controls", "--as-of", AS_OF)
    if r.rc != 0:
        pytest.fail(f"전제 깨짐: controls 실행 실패 {r.rc} {r.err}")
    return r.out


@pytest.mark.parametrize("case", ["no-entry-point", "edges-incomplete", "route-reuses-a-connection"])
def test_o11_controls_says_why_reachability_is_unknown(sandbox, case):
    """controls 의 도달성 근거 줄도 실제 까닭을 말한다."""
    kw, want = O11_CASES[case]
    out = _o11_controls(sandbox, **kw)
    assert want in out and "경로 일부가 추론이라" not in out and "더 긴 길이 있어" not in out, out


def test_o11_control_controls_still_describes_an_inferred_route_as_inferred(sandbox):
    """대조군: 추론 구간 때문에 모르는 경우 controls 의 문장은 그대로다."""
    assert "경로 일부가 추론이라" in _o11_controls(sandbox, edges=[("E", "T", {"status": "inferred"})])


def test_o11_a_route_that_needs_a_connection_twice_is_never_promised_to_resolve(sandbox):
    """같은 연결을 두 번 지나야만 닿는 길(5홉): 4홉으로 본 판정도, 5홉으로 본 `paths` 도 'max_hops 를 올리면' 풀린다고 말하지 않는다."""
    path = _f18_topology(sandbox, F18_REUSE, name="reuse.json")
    from otai.topology import load_topology
    r = _f18_reach(load_topology(path), max_hops=4)
    p = run_cli("paths", "--topology", "reuse.json", "--target", "T", "--as-of", AS_OF)
    if r.verdict is not Tri.UNKNOWN or p.rc != 0:
        pytest.fail(f"전제 깨짐: {r.verdict} {p.rc} {p.err}")
    assert getattr(r, "cause", None) == "unlisted_path" and "올리면" not in r.reason and "올려도" in r.reason, r.reason
    assert "경로 0개" in p.out and "올리면" not in p.out and "같은 연결을 두 번" in p.out, p.out


def test_o11_the_listing_note_does_not_promise_either(tmp_path):
    """목록 옆의 주의 문장(상한 밖의 길)도 '올리면 찾는다' 고 약속하지 않는다 — 그 길이 열거되는 길인지 모르기 때문이다."""
    from otai import paths
    found = paths.find_paths(_f18_load(tmp_path, F18_REUSE), "T", as_of=AS_OF, max_hops=4)
    note = getattr(paths, "search_note", lambda _: None)(found) or ""
    assert "더 긴 길이 있습니다" in note and "올리면" not in note, note


def test_o11_control_a_listable_longer_route_still_names_the_hop_count_to_raise(tmp_path):
    """대조군: 올리면 정말 열거되는 길(6홉 사슬)은 여전히 'max_hops 를 6 이상으로' 를 말한다."""
    r = _f18_reach(_f18_load(tmp_path, F18_CHAIN6))
    assert r.cause == "beyond_max_hops" and "max_hops 를 6 이상으로 올리면" in r.reason, r.reason


# ── F19 · 우선순위 엔진의 판이 정의만 있고 어느 출력에도 없다 — 같은 지문에 다른 등급을 가를 수 없다
ENGINE_KEY = "priority_engine_version"


def _f19_engine_version():
    from otai import priority
    return getattr(priority, "PRIORITY_ENGINE_VERSION", None)


def test_f19_the_engine_version_is_declared_once_and_was_bumped():
    """판은 `priority/<숫자.숫자.숫자>` 이고 1.0.0 이 아니다(이 PR 에서 등급이 바뀌었다). 옛 이름 POLICY_VERSION 은 없다."""
    from otai import priority
    version = _f19_engine_version()
    assert version is not None and re.fullmatch(r"priority/\d+\.\d+\.\d+", version) and version != "priority/1.0.0"
    assert not hasattr(priority, "POLICY_VERSION")       # 정책의 판이 아니다 — 헷갈리는 이름을 남기지 않는다


def test_f19_the_engine_version_is_assigned_in_exactly_one_place():
    """판의 값은 `priority.py` 의 한 줄에서만 정한다 — `otai/` · `scripts/` 의 다른 곳은 그 이름을 가져다 쓰고, `priority/1.2.3`
    모양의 글자를 따로 적어 두지 않는다(적어 두면 판을 올릴 때 한 곳이 남는다). 위의 테스트는 '있다' 만 본다."""
    assigned, literals = [], []
    for path in sorted((REPO / "otai").glob("*.py")) + sorted((REPO / "scripts").glob("*.py")):
        for n in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            targets = n.targets if isinstance(n, ast.Assign) else [n.target] if isinstance(n, (ast.AnnAssign, ast.AugAssign)) else []
            if any(getattr(t, "id", None) == "PRIORITY_ENGINE_VERSION" for t in targets):
                assigned.append(path.name)
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and re.fullmatch(r"priority/\d+\.\d+\.\d+", n.value):
                literals.append(path.name)
    assert (assigned, literals) == (["priority.py"], ["priority.py"])


def test_f19_control_changing_only_the_engine_version_does_not_move_the_hash(monkeypatch):
    """대조군: 지문은 입력의 지문이다 — 엔진의 판을 읽지 않는다. 판을 `priority/9.9.9` 로 바꿔 놓고 다시 매겨도 지문이 같다
    (판을 지문에 넣는 코드는 그 이름을 읽으므로 여기서 걸린다). 골든에 적힌 값과 견주는 아래 대조군은 골든을 고치면 같이 움직인다."""
    from otai import priority
    before = priority_item(FW48, with_topology=True).priority_input_hash
    monkeypatch.setattr(priority, "PRIORITY_ENGINE_VERSION", "priority/9.9.9")
    assert priority_item(FW48, with_topology=True).priority_input_hash == before


def test_f19_the_report_csv_names_the_engine_version_in_its_own_column(sandbox):
    """보고서 CSV: '우선순위 엔진' 열의 **모든 행**이 엔진의 판이다 — 파일 어딘가에 그 글자가 있는 것만으로는 모자라다."""
    r = run_cli("report", "--assets", "fixtures/assets", "--advisory", A1, "--kev", KEV, "--topology", TOPOLOGY,
                "--data", "empty", "--as-of", AS_OF, "--out", "out/f19-col.csv")
    if r.rc != 0:
        pytest.fail(f"전제 깨짐: report 실행 실패 {r.rc} {r.err}")
    rows = list(csv.reader(io.StringIO((sandbox / "out/f19-col.csv").read_text(encoding="utf-8-sig"))))
    col = rows[0].index("우선순위 엔진")
    assert len(rows) > 1 and {row[col] for row in rows[1:]} == {_f19_engine_version()}


def test_f19_queue_json_carries_the_engine_version_beside_the_hash(sandbox):
    """`queue --json` 의 모든 항목이 지문 바로 옆에 엔진 판을 싣는다."""
    rows = list(_queue_json(topo=True).values())
    assert rows and all(r.get(ENGINE_KEY) == _f19_engine_version() is not None for r in rows)
    assert all("priority_input_hash" in r and "policy_version" in r for r in rows)


def test_f19_queue_text_names_the_engine_version(sandbox):
    """`queue` 의 글 출력: 정책 판을 적는 줄이 엔진 판도 적는다."""
    r = run_cli("queue", "--assets", *[asset_path(a) for a in ASSET_IDS], "--advisory", A1, "--kev", KEV, "--data", "empty", "--as-of", AS_OF)
    if r.rc != 0:
        pytest.fail(f"전제 깨짐: queue 실행 실패 {r.rc} {r.err}")
    assert re.search(r"^정책=policy/\S+  엔진=%s  " % re.escape(str(_f19_engine_version())), r.out, re.M), r.out[-300:]


def test_f19_web_actions_and_findings_carry_the_engine_version(client):
    """웹: 행동 큐 항목과 자산별 판정이 엔진 판을 싣는다."""
    items = client.get("/api/actions").json()["items"]
    findings = client.get(f"/api/assets/{FW48}/findings").json()
    rows = findings["findings"] if isinstance(findings, dict) else findings
    assert items and all(i.get(ENGINE_KEY) == _f19_engine_version() is not None for i in items)
    assert rows and all(f.get(ENGINE_KEY) == _f19_engine_version() is not None for f in rows)


@pytest.mark.parametrize("ext", ["html", "csv", "xlsx"])
def test_f19_reports_carry_the_engine_version(sandbox, ext):
    """보고서 셋(HTML · CSV · XLSX) 모두 정책 판 옆에 엔진 판을 적는다."""
    out = f"out/f19.{ext}"
    r = run_cli("report", "--assets", *[asset_path(a) for a in ASSET_IDS], "--advisory", A1, "--kev", KEV, "--topology", TOPOLOGY,
                "--data", "empty", "--as-of", AS_OF, "--out", out)
    if r.rc != 0:
        pytest.fail(f"전제 깨짐: report 실행 실패 {r.rc} {r.err}")
    version = str(_f19_engine_version())
    if ext == "xlsx":
        with zipfile.ZipFile(sandbox / out) as z:
            text = "".join(z.read(n).decode("utf-8") for n in z.namelist() if n.endswith(".xml"))
    else:
        text = (sandbox / out).read_text(encoding="utf-8-sig")
    assert "우선순위 엔진" in text and version in text


def test_f19_control_the_hash_is_still_the_inputs_only():
    """대조군: 지문은 입력의 지문 그대로다 — 엔진 판을 넣지 않았다 (판은 옆에 싣는다). 골든에 적힌 값과 같다."""
    golden = json.loads((REPO / "tests/golden/cli/queue/default-topo.json").read_text(encoding="utf-8"))
    want = {(g["asset_id"], g["advisory_id"]): g["priority_input_hash"] for g in golden}
    item = priority_item(FW48, with_topology=True)
    if (FW48, item.advisory_id) not in want:
        pytest.fail("전제 깨짐: 골든에 fw48 항목이 없습니다")
    assert item.priority_input_hash == want[(FW48, item.advisory_id)]


# ── O9 · 명령줄이 입력 오류를 파이썬 추적 출력으로 낸다 — 문장은 맞지만 끝에 묻힌다
def _o9_process(sandbox: Path, *argv):
    """실제 프로세스로 `python -m otai …` 를 돌린다 — 종료 코드와 표준 오류에 찍히는 것을 그대로 본다."""
    import os
    import subprocess
    import sys
    env = {**os.environ, "PYTHONPATH": str(REPO), "PYTHONUTF8": "1"}
    p = subprocess.run([sys.executable, "-X", "utf8", "-m", "otai", *[str(a) for a in argv]],
                       cwd=sandbox, env=env, capture_output=True, timeout=120)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


def _o9_site_with_string_boolean(sandbox: Path):
    doc = support.load_body(support.SITE)
    doc["site"]["conduits_complete"] = "false"
    (sandbox / "o9-site.json").write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    return ["topology", "--assets", "fixtures/assets", "--site", "o9-site.json", "--as-of", AS_OF, "--out", "out/o9.json"]


def _o9_asset_with_unknown_method(sandbox: Path):
    doc = support.load_body(asset_path(FW48))
    doc["components"][0]["method"] = "pcap"
    (sandbox / "o9-asset.json").write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    return ["decide", "--asset", "o9-asset.json", "--advisory", A1, "--as-of", AS_OF, "--data", "empty"]


def _o9_seed_folder_with_a_broken_file(sandbox: Path):
    (sandbox / "o9-seed").mkdir()
    (sandbox / "o9-seed" / "broken.json").write_text("{not json", encoding="utf-8")
    # --no-open: 이 거부가 사라지면 명령은 서버를 띄운다 — 그때 브라우저까지 열지는 않게 (테스트는 시간 제한으로 실패한다)
    return ["web", "--seed", "o9-seed", "--db", "o9.db", "--advisory", A1, "--as-of", AS_OF, "--no-open"]


def _o9_json_nested_too_deep(sandbox: Path):
    (sandbox / "o9-deep.json").write_text("[" * 5000 + "]" * 5000, encoding="utf-8")
    return ["decide", "--asset", "o9-deep.json", "--advisory", A1, "--as-of", AS_OF, "--data", "empty"]


def _o9_approved_policy_below_the_safety_floor(sandbox: Path):
    _stuck_policy_dir(sandbox)
    return ["decide", "--asset", asset_path(FW48), "--advisory", A1, "--as-of", AS_OF, "--data", "pol"]


O9_FAMILIES = {
    # 입력 오류의 갈래 → (입력을 만들고 명령을 돌려주는 함수, 한 줄에 있어야 하는 말)
    "F1-string-boolean": (_o9_site_with_string_boolean, "true 또는 false 여야 합니다"),
    "F12-unknown-method": (_o9_asset_with_unknown_method, "method 값 'pcap' 을(를) 모릅니다"),
    "F17-seed-stop": (_o9_seed_folder_with_a_broken_file, "읽지 못하는 파일이 1개"),
    "safeio-unsafe-input": (_o9_json_nested_too_deep, "JSON 중첩 깊이"),
}


def _o9_one_line(sandbox, make):
    rc, out, err = _o9_process(sandbox, *make(sandbox))
    return rc, out, [ln for ln in err.splitlines() if ln.strip()]


@pytest.mark.parametrize("family", sorted(O9_FAMILIES))
def test_o9_an_input_error_is_one_line_and_exit_code_1(sandbox, family):
    """입력 오류는 표준 오류에 **한 줄** · 종료 코드 1 · 표준 출력은 비어 있다 — 추적 출력이 아니다."""
    make, want = O9_FAMILIES[family]
    rc, out, lines = _o9_one_line(sandbox, make)
    assert rc == 1 and out == "" and len(lines) == 1 and want in lines[0], (rc, lines[-3:])
    assert "Traceback" not in lines[0] and "Error:" not in lines[0].split(" ")[0]


def test_o9_control_a_policy_below_the_safety_floor_is_already_that_shape(sandbox):
    """대조군: 안전 하한을 어기는 승인된 정책(F3 · F14 의 `SystemExit("<이유>")`)은 원래 한 줄 · 종료 코드 1 이다 — 맞출 모양이 이것이다."""
    rc, out, lines = _o9_one_line(sandbox, _o9_approved_policy_below_the_safety_floor)
    assert rc == 1 and out == "" and len(lines) == 1 and "승인된 정책" in lines[0], (rc, lines[-3:])


def test_o9_control_a_flag_the_policy_refuses_is_a_usage_error_with_exit_code_2(sandbox):
    """대조군: 플래그 값이 틀린 것(F14 의 --freshness-days)은 사용법 오류다 — argparse 와 같은 한 줄 · 종료 코드 2."""
    rc, out, err = _o9_process(sandbox, "decide", "--asset", asset_path(FW48), "--advisory", A1, "--as-of", AS_OF,
                               "--data", "empty", "--freshness-days", "9999")
    lines = [ln for ln in err.splitlines() if ln.strip()]
    assert rc == 2 and len(lines) == 1 and lines[0].startswith("otai decide: error: "), (rc, lines[-3:])


def test_o9_control_a_bug_inside_the_engine_still_shows_its_traceback(sandbox, monkeypatch):
    """대조군: 입력 오류가 아닌 ValueError(엔진 안에 심은 결함)는 삼키지 않는다 — 그대로 올라와 추적 출력이 된다."""
    from otai import cli

    def planted(*a, **k):
        raise ValueError("심은 결함")

    monkeypatch.setattr(cli, "decide_applicability", planted)
    with pytest.raises(ValueError, match="심은 결함"):
        run_cli("decide", "--asset", asset_path(FW48), "--advisory", A1, "--as-of", AS_OF, "--data", "empty")


def test_o9_input_errors_are_one_class_and_still_value_errors():
    """입력 오류는 한 갈래(`safeio.InputError`)이고 여전히 ValueError 다 — 기존의 `except ValueError` · 테스트가 그대로 돈다."""
    from otai import model, repo, safeio
    base = getattr(safeio, "InputError", None)
    assert base is not None and issubclass(base, ValueError)
    assert issubclass(model.UnknownMethod, base) and issubclass(repo.SeedError, base)
    assert not issubclass(safeio.UnsafeInput, ValueError)      # 위험 입력 거부는 따로다 — `except ValueError` 에 삼켜지지 않는다


@pytest.mark.parametrize("columns", ["40", "72", "80", "200"])
def test_o9_help_documents_the_exit_codes(monkeypatch, columns):
    """`otai --help` 가 종료 코드 셋(0 · 1 · 2)의 뜻을 적는다 — 터미널 폭이 얼마든. argparse 는 도움말을 폭(COLUMNS)에 맞춰
    줄을 나눈다: 처음 판은 한 줄에 있는 글자를 찾아, 폭 70~75 의 터미널에서 '2' 와 '명령줄' 사이가 갈려 실패했다. 줄바꿈을 공백으로
    보고 같은 글자를 찾는다."""
    monkeypatch.setenv("COLUMNS", columns)
    r = run_cli("--help")
    text = " ".join(r.out.split())
    assert r.rc == 0 and "종료 코드: 0 성공 · 1 입력" in text and "2 명령줄 사용법 오류" in text, r.out[-300:]
    # `policy` 명령은 정책 · 고른 것을 받아들이지 않을 때 1 이 아니라 2 다(F52) — 도움말이 그 예외를 적는다
    assert re.search(r"policy 명령.*2", text[text.index("2 명령줄 사용법 오류"):]), r.out[-300:]


# ── O10 · 기획서(SPEC) 표의 관측 방법 어휘가 코드 · ADR 과 다르다
def test_o10_control_the_spec_row_keeps_its_original_words():
    """대조군: 기획서의 원래 값은 지우지 않는다 — 안내를 덧붙일 뿐이다."""
    row = [ln for ln in (REPO / "docs/SPEC_v1.0.md").read_text(encoding="utf-8").splitlines()
           if ln.startswith("| observation_method |")]
    assert len(row) == 1 and "manual OCR project pcap query" in row[0]


def test_o10_the_spec_row_points_to_the_vocabulary_in_force():
    """기획서의 observation_method 행이 지금 쓰는 어휘(코드의 KNOWN_METHODS)와 ADR-052 F12 를 가리킨다."""
    from otai.model import KNOWN_METHODS
    row = [ln for ln in (REPO / "docs/SPEC_v1.0.md").read_text(encoding="utf-8").splitlines()
           if ln.startswith("| observation_method |")][0]
    assert "ADR-052 F12" in row and "ADR-042" in row
    assert [m for m in KNOWN_METHODS if "`%s`" % m not in row] == []
    assert "빈칸" in row and "거부" in row


def _o10_methods_the_row_says_are_accepted(row: str) -> set:
    """그 행의 안내가 '지금 받는 값' 으로 적은 것 — "그 밖의 값" 앞에 백틱으로 적힌 낱말들."""
    head = row.split("그 밖의 값")[0]
    return set(re.findall(r"`([a-z_]+)`", head))


def test_o10_the_spec_row_lists_exactly_the_known_methods_and_says_what_it_covers():
    """안내가 받는다고 적은 값과 코드의 `KNOWN_METHODS` 가 **두 방향으로** 같다(행에만 있는 값도, 코드에만 있는 값도 없다).
    그리고 안내가 무엇에 대한 말인지 적는다: 부품 버전의 확인 방법(`components[].method` — ADR-038 · F12)이고, 주소의 출처
    (`network.addresses[].method` — ADR-042)는 검사하지 않는다. 처음 판은 한 방향만 봤고, 범위를 말하지 않은 채 주소의 ADR 을 가리켰다."""
    from otai.model import KNOWN_METHODS
    row = [ln for ln in (REPO / "docs/SPEC_v1.0.md").read_text(encoding="utf-8").splitlines()
           if ln.startswith("| observation_method |")][0]
    assert _o10_methods_the_row_says_are_accepted(row) == set(KNOWN_METHODS)
    assert "components[].method" in row and "ADR-038" in row
    assert "network.addresses[].method" in row and "검사하지 않는다" in row


def test_o10_control_the_two_way_check_sees_a_value_on_either_side_only():
    """대조군: 그 견줌은 행에만 있는 값과 코드에만 있는 값을 둘 다 잡는다."""
    from otai.model import KNOWN_METHODS
    row = "| observation_method | … `manual` · `import` · `capture` · `project_file` · `project` 이고, 그 밖의 값(`OCR`)은 거부 |"
    assert _o10_methods_the_row_says_are_accepted(row) == set(KNOWN_METHODS)
    assert _o10_methods_the_row_says_are_accepted(row.replace("`project` 이고", "`project` · `query` 이고")) != set(KNOWN_METHODS)
    assert _o10_methods_the_row_says_are_accepted(row.replace("`capture` · ", "")) != set(KNOWN_METHODS)


# ── F14c · web 과 policy show · preview 가 승인된 정책을 다른 자리에서 찾는다 — 승인한 정책이 띄워 둔 웹에 닿지 않는다
def _f14c_show(*extra):
    """`policy show` 가 말하는 신선도. 실패하면 (종료 코드, 마지막 줄)."""
    r = run_cli("policy", "show", *extra)
    m = re.search(r'"freshness_days": (\d+)', r.out)
    return int(m.group(1)) if r.rc == 0 and m else (r.rc, r.err.strip().splitlines()[-1:])


def _f14c_preview(*extra):
    """`policy preview`(후보 = 기본 정책)가 말하는 변경 건수 — 지금 정책이 기본 정책이면 0건이다.
    미리보기가 실패하면 **테스트를 실패시킨다** — 값을 돌려주면 두 번의 똑같은 실패가 '둘이 같다' 로 통과한다."""
    r = run_cli("policy", "preview", "--assets", "fixtures/assets", "--advisory", A1, "--as-of", AS_OF, *extra)
    m = re.search(r"검사 (\d+)건 · 변경 (\d+)건", r.out)
    if r.rc != 0 or not m:
        pytest.fail(f"전제 깨짐: policy preview 실패 rc={r.rc} {r.out[-200:]}{r.err[-200:]}")
    return int(m.group(2))


@pytest.fixture
def f14c_web(sandbox, tmp_path, monkeypatch):
    """`otai web` 을 실제 명령으로 돌려 만들어진 앱을 받는다 (서버는 띄우지 않는다). api.ROOT 는 **다른 폴더**다 —
    패키지가 놓인 자리와 명령을 돌린 자리가 다른 경우다. run(*더 줄 인자) → (결과, TestClient 또는 None)."""
    pytest.importorskip("httpx")
    uvicorn = pytest.importorskip("uvicorn")
    from fastapi.testclient import TestClient
    from otai import api
    (tmp_path / "package-home").mkdir()
    monkeypatch.setattr(api, "ROOT", tmp_path / "package-home")
    monkeypatch.setattr(api, "find_bundle", lambda *a, **k: None)
    apps = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **k: apps.append(app))
    seed = tmp_path / "f14c-seed"
    seed.mkdir()
    (seed / f"{FW49}.json").write_text(json.dumps(support.load_body(asset_path(FW49)), ensure_ascii=False), encoding="utf-8")

    def run(*extra):
        r = run_cli("web", "--advisory", A1, "--db", tmp_path / "w.db", "--topology", TOPOLOGY, "--kev", KEV,
                    "--seed", seed, "--as-of", AS_OF, "--no-open", *extra)
        return r, (TestClient(apps[0], raise_server_exceptions=False) if apps else None)

    yield run
    for t in _sweep_threads():
        t.join(20)
    for key in ("repo", "store"):
        if api.CTX.get(key) is not None:
            api.CTX[key].close()
            api.CTX[key] = None


def _f14c_web_says(c) -> object:
    """띄운 웹이 fw49 를 무엇이라고 하나 — 신선도 10일 정책이 닿았으면 stale 이다."""
    if c is None:
        return "웹앱이 만들어지지 않았습니다"
    r = c.get("/api/actions")
    if r.status_code != 200:
        return r.status_code, r.text[:160]
    return [i["status"] for i in r.json()["items"] if i["asset_id"] == FW49]


def test_f14c_policy_show_reads_dot_data_without_the_flag(sandbox):
    """판정 명령은 --data 를 안 주면 ./data 의 승인된 정책을 쓴다. show 가 다른 것을 보여 주면 '지금 정책' 을 잘못 안다."""
    _approve(sandbox, "data", freshness_days=SHORT)
    assert (_f14c_show(), _decide_status()) == (SHORT, (0, "stale"))


def test_f14c_policy_preview_compares_against_dot_data_without_the_flag(sandbox):
    """미리보기의 '지금' 은 판정 명령이 실제로 쓰는 정책이어야 한다 — 기본 정책과 견주면 일어나지 않을 변화를 말한다."""
    _approve(sandbox, "data", freshness_days=SHORT)
    seen = (_f14c_preview(), _f14c_preview("--data", "data"))
    assert seen[0] == seen[1] and seen[1] not in (0, None), seen


def test_f14c_control_show_and_preview_read_the_folder_given_with_data(sandbox):
    """대조군: --data 를 주면 원래 그 폴더를 읽었다."""
    _approve(sandbox, "pol", freshness_days=SHORT)
    assert _f14c_show("--data", "pol") == SHORT and _f14c_preview("--data", "pol") > 0


def test_f14c_control_show_and_preview_ignore_a_policy_in_another_folder(sandbox):
    """대조군: 다른 폴더(pol)의 정책은 --data 를 주지 않으면 닿지 않는다 — 판정 명령과 같다 (F14b 의 대조군)."""
    _approve(sandbox, "pol", freshness_days=SHORT)
    assert (_f14c_show(), _f14c_preview(), _decide_status()) == (365, 0, (0, "not_affected_confirmed"))


@pytest.mark.parametrize("action", ["approve", "rollback"])
def test_f14c_approve_and_rollback_write_to_dot_data_without_the_flag(sandbox, action):
    """승인 · 되돌리기도 같은 기본 자리(./data)에 쓴다 — --data 없이 승인한 정책을 --data 없는 판정이 읽는다.
    고치기 전: --data 를 안 주면 TypeError 추적 출력으로 죽었다."""
    (sandbox / "ten.json").write_text(json.dumps({"freshness_days": SHORT}), encoding="utf-8")
    (sandbox / "five.json").write_text(json.dumps({"freshness_days": 5}), encoding="utf-8")
    try:
        r = run_cli("policy", "approve", "--candidate", "ten.json")
        if action == "rollback":
            first = (sandbox / "data/policy/current").read_text(encoding="utf-8").strip()
            run_cli("policy", "approve", "--candidate", "five.json")
            r = run_cli("policy", "rollback", "--to", first)
    except TypeError as exc:
        raise AssertionError(f"--data 없는 policy {action} 가 예외로 죽었습니다: {exc}") from exc
    assert (r.rc, _f14c_show(), _decide_status()) == (0, SHORT, (0, "stale")), (r.rc, r.out, r.err)


def test_f14c_web_reads_dot_data_without_the_flag(sandbox, f14c_web):
    """`web` 도 안 주면 명령을 돌린 폴더의 ./data 다 — 패키지가 놓인 폴더(api.ROOT/data)가 아니다."""
    _approve(sandbox, "data", freshness_days=SHORT)
    r, c = f14c_web()
    assert (r.rc, _f14c_web_says(c)) == (0, ["stale"]), r.err[-200:]


def test_f14c_web_reads_the_folder_given_with_data(sandbox, f14c_web):
    """`web --data pol` — 다른 판정 명령과 같은 인자다. 고치기 전: argparse 가 거부했다(종료 코드 2)."""
    _approve(sandbox, "pol", freshness_days=SHORT)
    r, c = f14c_web("--data", "pol")
    assert (r.rc, _f14c_web_says(c)) == (0, ["stale"]), r.err[-200:]


def test_f14c_control_web_ignores_a_policy_in_another_folder(sandbox, f14c_web):
    """대조군: 다른 폴더(pol)의 정책은 --data 를 주지 않은 웹에 닿지 않는다."""
    _approve(sandbox, "pol", freshness_days=SHORT)
    r, c = f14c_web()
    assert (r.rc, _f14c_web_says(c)) == (0, ["not_affected_confirmed"]), r.err[-200:]


@pytest.mark.parametrize("flag", [(), ("--data", "pol")], ids=["dot-data", "data-pol"])
def test_f14c_a_policy_approved_from_the_command_line_reaches_the_running_web(sandbox, f14c_web, flag):
    """보고된 증상: 웹을 띄워 둔 채 같은 폴더에서 같은 인자로 `policy approve` 한 정책이 다음 요청부터 닿는다 —
    F15 가 지켜보는 자리가 승인이 쓰는 자리다. 고치기 전: 웹은 api.ROOT/data 만 봤다."""
    r, c = f14c_web(*flag)
    before = _f14c_web_says(c)
    (sandbox / "ten.json").write_text(json.dumps({"freshness_days": SHORT}), encoding="utf-8")
    try:
        a = run_cli("policy", "approve", "--candidate", "ten.json", *flag)
    except TypeError as exc:
        raise AssertionError(f"policy approve 가 예외로 죽었습니다: {exc}") from exc
    assert (r.rc, a.rc, before) == (0, 0, ["not_affected_confirmed"]), (r.rc, a.rc, before)
    assert _f14c_web_says(c) == ["stale"]


def test_f14c_the_running_web_keeps_watching_the_folder_it_started_with(sandbox, tmp_path, f14c_web, monkeypatch):
    """웹은 시작할 때의 폴더를 끝까지 본다 — 프로세스의 현재 폴더가 바뀌어도 다른 ./data 로 옮겨 가지 않는다."""
    r, c = f14c_web()
    before = _f14c_web_says(c)
    (tmp_path / "other-cwd").mkdir()
    monkeypatch.chdir(tmp_path / "other-cwd")
    (tmp_path / "other-cwd" / "ten.json").write_text(json.dumps({"freshness_days": SHORT}), encoding="utf-8")
    a = run_cli("policy", "approve", "--candidate", "ten.json", "--data", sandbox / "data")
    assert (r.rc, a.rc, before) == (0, 0, ["not_affected_confirmed"]), (r.rc, a.rc, before)
    assert _f14c_web_says(c) == ["stale"]


def test_f14c_web_says_which_policy_folder_it_reads(sandbox, f14c_web):
    """시작할 때 승인된 정책을 읽는 자리를 한 줄로 말한다 — `저장소 …` 줄 옆에."""
    r, _c = f14c_web("--data", "pol")
    assert r.rc == 0 and re.search(r"^  정책 .*pol$", r.out, re.M), (r.rc, r.out)


def test_f14c_web_data_flag_has_the_same_default_and_type_as_queue():
    queue = _parse("queue", "--assets", "a", "--advisory", "b", "--as-of", AS_OF, "--data", "pol")
    given, absent = _parse("web", "--as-of", AS_OF, "--data", "pol"), _parse("web", "--as-of", AS_OF)
    assert given != 2, "--data 를 받지 않습니다"
    assert (given.data, absent.data) == (queue.data, None) == (Path("pol"), None)


def test_f14c_every_command_that_reads_or_writes_the_policy_uses_one_default():
    """소스 검사: cli.py 에서 승인된 정책을 읽거나 쓰는 호출(active_policy · approve · rollback)은 전부 자리를
    `_data_dir(args)` 로 정한다 — 한 곳만 args.data 를 직접 보면 그 명령만 다른 자리를 본다. (웹은 위의 행동 테스트가 본다.)"""
    tree = ast.parse((REPO / "otai" / "cli.py").read_text(encoding="utf-8"))
    names = {"active_policy", "policy_approve", "policy_rollback"}
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "id", None) in names]
    odd = sorted((n.func.id, n.lineno) for n in calls
                 if not any(isinstance(v, ast.Call) and getattr(v.func, "id", None) == "_data_dir"
                            for a in n.args for v in ast.walk(a)))
    assert len(calls) >= 5 and odd == [], odd


# ── F15b · 다른 프로세스 · 다른 연결이 같은 DB 에 쓴 것을 웹이 모른다 — 변경 횟수가 메모리 안에 있었다 (ADR-052)
def _f15b_other_connection(tmp_path: Path, kind: str):
    """웹이 쓰는 SQLite 파일에 **다른 Repo 객체**로 쓴다 — `web --seed` 를 한 번 더 돌리거나 서버를 둘 띄운 것과 같은 길.
    (그 뒤 읽는 곳에 있어야 하는 자산, 없어야 하는 자산)."""
    from otai.repo import Repo
    other = Repo(str(tmp_path / "otai.db"))
    try:
        if kind == "put":
            other.put(_real_copy("t-other"), AS_OF)
            return {"t-other"}, set()
        if not other.delete(EOL):
            pytest.fail("전제 깨짐: 지울 자산이 없습니다")
        return {FW48}, {EOL}
    finally:
        other.close()


@pytest.mark.parametrize("reader", READERS)
@pytest.mark.parametrize("kind", ["put", "delete"])
def test_f15b_readers_follow_a_write_made_through_another_connection(web, tmp_path, kind, reader):
    """다른 연결이 자산을 넣거나 지운 뒤에도 읽는 곳은 **지금 저장소**로 답한다 (다시 계산하거나, 계산 중이면 503).
    고치기 전: /api/assets 에는 새 자산이 있는데 행동 큐 · 노출 목록은 그 자산 없이 200 이었다."""
    c = web()
    if not _lines(_read(c, reader), reader):
        pytest.fail("전제 깨짐: 쓰기 전 읽기가 비었습니다")
    present, absent = _f15b_other_connection(tmp_path, kind)
    listed = {r["asset_id"] for r in c.get("/api/assets").json()["items"]}
    if not (present <= listed and not (absent & listed)):
        pytest.fail(f"전제 깨짐: 다른 연결의 쓰기가 자산 목록에 보이지 않습니다 {sorted(listed)}")
    resp = _read(c, reader)
    got = set(_lines(resp, reader))
    assert resp.status_code == 200, f"{resp.status_code} {resp.text[:120]!r}"
    assert (sorted(present - got), sorted(absent & got)) == ([], []), "(빠진 자산, 남아 있는 지운 자산)"


def test_f15b_readers_follow_a_write_made_by_another_process(web, sandbox, tmp_path):
    """보고된 길 그대로: 서버를 띄워 둔 채 **다른 프로세스**가 같은 DB 에 자산 폴더를 넣는다 (`web --seed` 의 적재 단계)."""
    import os
    import subprocess
    import sys
    c = web()
    if "t-other" in _lines(c.get("/api/actions"), "actions"):
        pytest.fail("전제 깨짐")
    (tmp_path / "more").mkdir()
    (tmp_path / "more" / "t-other.json").write_text(json.dumps(_real_copy("t-other"), ensure_ascii=False), encoding="utf-8")
    code = "import sys; from otai.repo import Repo; r = Repo(sys.argv[1]); print(r.import_dir(sys.argv[2], sys.argv[3])); r.close()"
    p = subprocess.run([sys.executable, "-X", "utf8", "-c", code, str(tmp_path / "otai.db"), str(tmp_path / "more"), AS_OF],
                       cwd=sandbox, env={**os.environ, "PYTHONPATH": str(REPO), "PYTHONUTF8": "1"}, capture_output=True, timeout=120)
    if p.returncode != 0 or p.stdout.strip() != b"1":
        pytest.fail(f"전제 깨짐: 다른 프로세스의 적재 실패 {p.returncode} {p.stderr.decode('utf-8', 'replace')[-300:]}")
    assert "t-other" in _lines(c.get("/api/actions"), "actions")
    assert "t-other" in _lines(c.get("/api/exposures"), "exposures")


def test_f15b_the_change_count_lives_in_the_database(tmp_path):
    """변경 횟수는 DB 안에 있다 — 같은 파일을 연 두 객체가 같은 수를 보고, 닫았다 다시 열어도 이어진다."""
    from otai.repo import Repo
    a, b = Repo(str(tmp_path / "r.db")), Repo(str(tmp_path / "r.db"))
    try:
        a.put(support.load_body(asset_path(FW48)), AS_OF)
        b.put(support.load_body(asset_path(FW49)), AS_OF)
        a.delete(FW48)
        seen = (a.changes, b.changes)
    finally:
        a.close()
        b.close()
    again = Repo(str(tmp_path / "r.db"))
    try:
        assert seen + (again.changes,) == (3, 3, 3)
    finally:
        again.close()


def _f15b_fail_on(monkeypatch, repo, needle: str, exc: Exception):
    """저장소 연결에서 needle 이 든 SQL 만 실패하게 한다. 고치기 전에는 그런 SQL 이 없어 아무 일도 일어나지 않는다."""
    real = repo.conn.execute

    def execute(sql, args=()):
        if needle in sql:
            raise exc
        return real(sql, args)

    monkeypatch.setattr(repo.conn, "execute", execute)


@pytest.mark.parametrize("write", ["put", "delete"])
def test_f15b_the_count_and_the_row_are_written_together_or_not_at_all(tmp_path, monkeypatch, write):
    """변경 횟수를 올리지 못한 쓰기는 자산 행도 남기지 않는다 — 행만 들어가고 수는 그대로면 웹이 그 쓰기를 끝내 모른다."""
    import sqlite3
    from otai.repo import Repo
    r = Repo(str(tmp_path / "r.db"))
    try:
        r.put(support.load_body(asset_path(FW48)), AS_OF)
        _f15b_fail_on(monkeypatch, r, "repo_change SET", sqlite3.OperationalError("심은 실패"))
        failed = None
        try:
            r.put(support.load_body(asset_path(FW49)), AS_OF) if write == "put" else r.delete(FW48)
        except sqlite3.OperationalError as exc:
            failed = str(exc)
        r.conn.commit()                                # 다음 쓰기의 commit 이 반쪽을 함께 올리는 일이 없어야 한다
        assert (failed, sorted(x["asset_id"] for x in r.list())) == ("심은 실패", [FW48])
    finally:
        r.close()


def test_f15b_a_write_from_another_connection_during_a_sweep_is_in_the_answer(web, tmp_path, monkeypatch):
    """계산이 도는 중에 다른 연결이 쓴 자산도, 그것을 보지 못한 계산으로 답하지 않는다."""
    entered, release, _calls = _hold_sweep_at(monkeypatch, web, 2)
    c = web()
    if not entered.wait(20):
        pytest.fail("전제 깨짐: 전수 계산이 두 번째 자산까지 오지 않았습니다")
    _f15b_other_connection(tmp_path, "put")
    release.set()
    assert "t-other" in _lines(c.get("/api/actions"), "actions")


def test_f15b_the_time_comparison_follows_a_write_made_through_another_connection(web, tmp_path):
    """시점 비교가 기억해 둔 답의 열쇠에도 같은 수가 들어 있다 (F15) — 다른 연결의 쓰기 뒤에는 다시 판정한다."""
    c = web()
    url = "/api/timeline/diff?before=2026-02-01"
    before = c.get(url).json()
    _f15b_other_connection(tmp_path, "put")
    after = c.get(url).json()
    assert after["rows"]["after"] == before["rows"]["after"] + 1
    assert "t-other" in {x["asset_id"] for x in after["changes"]}


@pytest.mark.parametrize("reader", READERS)
def test_f15b_a_change_count_that_cannot_be_read_is_a_503_not_an_answer(web, monkeypatch, reader):
    """변경 횟수를 읽지 못하면(다른 프로세스가 DB 를 잠갔다 등) '바뀌지 않았다' 로 치지 않는다 — 이유를 말하는 503 이고,
    다시 읽히면 다시 답한다."""
    import sqlite3
    from otai import api
    c = web()
    if _read(c, reader).status_code != 200:
        pytest.fail("전제 깨짐: 읽는 곳이 답하지 않습니다")
    with monkeypatch.context() as m:
        _f15b_fail_on(m, api.CTX["repo"], "FROM repo_change", sqlite3.OperationalError("database is locked"))
        resp = _read(c, reader)
        assert resp.status_code == 503 and "database is locked" in resp.text and "변경 횟수" in resp.text, resp.text[:200]
    assert _read(c, reader).status_code == 200


def test_f15b_control_reading_does_not_start_a_new_sweep(web, monkeypatch):
    """대조군: 아무도 쓰지 않으면 요청마다 수를 읽어도 다시 계산하지 않는다 (F15 의 대조군과 같은 뜻 — 다른 연결을 연 뒤에도)."""
    from otai import api
    from otai.repo import Repo
    calls = []
    real_find = api.find_exposure
    monkeypatch.setattr(api, "find_exposure", lambda asset, **kw: calls.append(asset.asset_id) or real_find(asset, **kw))
    c = web()
    first = [_read(c, reader).status_code for reader in READERS]
    n = len(calls)
    Repo(api.CTX["repo"].dsn).close()               # 다른 연결을 열었다 닫기만 한다 — 쓰지 않는다
    again = [_read(c, reader).status_code for reader in READERS]
    assert (first, again, len(calls)) == ([200] * 4, [200] * 4, n)


class _FakePg:
    """psycopg 연결 흉내 — **서버 없이** PostgreSQL 갈래가 보내는 문장과 트랜잭션 경계만 적는다 (실제 PostgreSQL 이 아니다).
    log 의 한 줄 = (그 문장을 보낸 스레드 이름, 그때 열려 있던 트랜잭션 블록 수, SQL)."""

    def __init__(self):
        self.log, self.depth, self.on_sql = [], 0, None

    def _sent(self, sql: str) -> None:
        import threading
        self.log.append((threading.current_thread().name, self.depth, " ".join(str(sql).split())))
        if self.on_sql:
            self.on_sql(self.log[-1])

    def cursor(self):
        return _FakePgCursor(self)

    def execute(self, sql, *args):
        self._sent(sql)

    @contextlib.contextmanager
    def transaction(self):
        self.depth += 1
        try:
            yield
        finally:
            self.depth -= 1

    def close(self):
        pass


class _FakePgCursor:
    rowcount = 1
    description = ()                    # 행을 돌려주는 문장인 척한다 — `Conn.query` 가 이 칸을 본다 (ADR-052 F44)

    def __init__(self, conn):
        self.conn, self.sql = conn, ""

    def execute(self, sql, args=()):
        self.sql = sql
        self.conn._sent(sql)

    def fetchall(self):
        return [{"n": 7}] if "FROM repo_change" in self.sql else []

    def fetchone(self):
        return {"id": 1}


@pytest.fixture
def fake_pg(monkeypatch):
    """`psycopg.connect` 를 흉내 연결로 바꾼다. psycopg 가 깔려 있지 않아도 돈다 (건너뛰지 않는다)."""
    import sys
    import types
    fake = _FakePg()
    mod, rows = types.ModuleType("psycopg"), types.ModuleType("psycopg.rows")
    mod.connect = lambda dsn, **kw: fake
    rows.dict_row = object()
    mod.rows = rows
    monkeypatch.setitem(sys.modules, "psycopg", mod)
    monkeypatch.setitem(sys.modules, "psycopg.rows", rows)
    return fake


def test_f15b_the_postgres_path_sends_the_row_and_the_count_inside_one_transaction_block(fake_pg):
    """PostgreSQL 연결은 autocommit 이라 문장마다 따로 커밋된다 — 자산 행과 변경 횟수를 **명시적인 트랜잭션 블록** 안에서
    보내야 한 묶음이 된다. 이 PC 에는 PostgreSQL 이 없어 보낸 문장과 블록 경계만 흉내 연결로 본다."""
    from otai.repo import Repo
    r = Repo("postgresql://fake/otai_test")
    assert r.backend == "postgresql"
    fake_pg.log.clear()
    r.put(support.load_body(asset_path(FW48)), AS_OF)
    r.delete(FW48)
    writes = [(depth, sql.split(" (")[0].split(" WHERE")[0]) for _t, depth, sql in fake_pg.log if not sql.startswith("SELECT")]
    assert writes == [(1, "INSERT INTO asset_row"), (1, "INSERT INTO zone"), (1, "UPDATE repo_change SET n = n + 1"),
                      (1, "DELETE FROM asset_row"), (1, "UPDATE repo_change SET n = n + 1")], writes
    assert r.changes == 7 and "?" not in "".join(sql for _t, _d, sql in fake_pg.log)       # 자리표시자는 %s 로 바뀐다


# ── F15c · 연결 하나를 요청 스레드들과 계산 스레드가 잠금 없이 같이 쓴다 — 한 스레드의 쓰기 묶음에 다른 스레드가 끼어든다 (ADR-052)
class _WatchedSqlite:
    """sqlite3 연결을 감싸 **쓰기 묶음 한가운데**(쓰는 문장을 보낸 뒤 · commit 전)에 다른 스레드가 같은 연결을 쓰는지 적는다.
    pause_on 이 든 문장을 처음 보낸 스레드는 그 자리에서 멈춰 기다린다(release 까지 · 길어야 wait 초) — 그 사이에 다른
    스레드가 문장을 보내거나 commit · close 를 하면 overlaps 에 남는다. close 는 적기만 하고 실제로 닫지 않는다."""

    def __init__(self, real, pause_on: str, wait: float = 5.0):
        import threading
        self.real, self.pause_on, self.wait = real, pause_on, wait
        self.mid, self.overlaps, self.paused = None, [], False
        self.entered, self.release = threading.Event(), threading.Event()

    def touch(self, what: str) -> str:
        import threading
        me = threading.current_thread().name
        if self.mid is not None and self.mid != me:
            self.overlaps.append((me, what))
        return me

    def sent(self, me: str, sql: str) -> None:
        if not self.paused and self.pause_on in sql:
            self.paused, self.mid = True, me
            self.entered.set()
            self.release.wait(self.wait)

    def cursor(self):
        return _WatchedCursor(self, self.real.cursor())

    def execute(self, sql, *args):
        self.touch(sql.split()[0])
        return self.real.execute(sql, *args)

    def executescript(self, sql):
        self.touch("script")
        return self.real.executescript(sql)

    def _end(self, what: str, fn):
        me = self.touch(what)
        fn()
        if self.mid == me:
            self.mid = None

    def commit(self):
        self._end("commit", self.real.commit)

    def rollback(self):
        self._end("rollback", self.real.rollback)

    def close(self):
        self.touch("close")


class _WatchedCursor:
    def __init__(self, watch, cur):
        self.watch, self.cur = watch, cur

    def execute(self, sql, args=()):
        me = self.watch.touch(sql.split()[0])
        self.cur.execute(sql, args)
        self.watch.sent(me, sql)
        return self

    def fetchall(self):
        return self.cur.fetchall()

    def fetchone(self):
        return self.cur.fetchone()

    @property
    def rowcount(self):
        return self.cur.rowcount

    @property
    def lastrowid(self):
        return self.cur.lastrowid

    @property
    def description(self):                  # `Conn.query` 가 '행을 돌려주는 문장인가' 를 이 칸으로 본다 (ADR-052 F44)
        return self.cur.description


def _f15c_race(first, second, watch) -> list:
    """first 를 한 스레드에서 시작해 쓰기 묶음 한가운데에 세워 두고, 다른 스레드에서 second 를 부른다.
    second 가 0.4초 안에 끝나면(끼어들었다) 또는 안 끝나면(기다린다) first 를 풀어 준다. 두 스레드의 예외를 돌려준다."""
    import threading
    errors = []

    def run(fn):
        try:
            fn()
        except Exception as exc:                # 테스트 스레드 밖의 예외는 pytest 가 못 본다 — 모아서 돌려준다
            errors.append("%s: %s" % (type(exc).__name__, exc))

    a = threading.Thread(target=run, args=(first,), name="f15c-first")
    b = threading.Thread(target=run, args=(second,), name="f15c-second")
    a.start()
    if not watch.entered.wait(10):
        watch.release.set()
        a.join(10)
        pytest.fail(f"전제 깨짐: 첫 스레드가 쓰기 묶음 한가운데에 오지 않았습니다 {errors}")
    b.start()
    b.join(0.4)
    watch.release.set()
    a.join(10)
    b.join(10)
    if a.is_alive() or b.is_alive():
        pytest.fail("전제 깨짐: 스레드가 끝나지 않았습니다 (교착)")
    return errors


F15C_SECOND = {
    # 두 번째 스레드가 하는 일 — 웹에서 실제로 같은 연결 위에서 겹치는 것들
    "another-put": lambda r: r.put(_real_copy("t-second"), AS_OF),              # 다른 요청이 자산을 넣는다
    "delete": lambda r: r.delete(FW48),                                         # 다른 요청이 자산을 지운다
    "sweep-reads-the-list": lambda r: r.list(),                                 # 계산 스레드가 목록을 읽는다
    "sweep-reads-an-asset": lambda r: r.asset(FW48),                            # 계산 스레드가 자산을 읽는다
    "request-reads-the-change-count": lambda r: r.changes,                      # 요청이 변경 횟수를 읽는다 (F15b)
    "close": lambda r: r.conn.close(),                                          # 닫기 — 쓰는 중에 닫으면 프로세스가 죽었다 (D1 실측)
}


@pytest.mark.parametrize("second", sorted(F15C_SECOND))
def test_f15c_nothing_gets_into_the_middle_of_an_asset_write(tmp_path, second):
    """자산 쓰기 묶음(자산 행 → 구역 행 → 변경 횟수 → commit) 한가운데에 다른 스레드의 문장 · commit · close 가 끼어들지 않는다.
    고치기 전: 연결은 `check_same_thread=False` 일 뿐이라 그대로 끼어들었다 — 남의 commit 이 반쪽 묶음을 올린다."""
    from otai.repo import Repo
    r = Repo(str(tmp_path / "r.db"))
    real = r.conn._c
    try:
        r.put(support.load_body(asset_path(FW48)), AS_OF)
        watch = _WatchedSqlite(real, "INSERT INTO asset_row")
        r.conn._c = watch
        errors = _f15c_race(lambda: r.put(_real_copy("t-first"), AS_OF), lambda: F15C_SECOND[second](r), watch)
        r.conn._c = real
        assert (watch.overlaps, errors) == ([], [])
        want = {"t-first"} | ({"t-second"} if second == "another-put" else set()) | (set() if second == "delete" else {FW48})
        assert {x["asset_id"] for x in r.list()} == want
        assert r.changes == 2 + (second in ("another-put", "delete"))
    finally:
        r.conn._c = real
        r.close()


def test_f15c_nothing_gets_into_the_middle_of_an_audit_write(tmp_path):
    """감사 기록(Store)도 같은 `db.Conn` 이다 — 웹의 쓰는 요청은 전부 감사 행을 남긴다. 넣기 → commit 사이에 다른 요청이 끼어들지 않는다."""
    from otai.store import Store
    s = Store(str(tmp_path / "audit.db"))
    real = s.conn._c
    try:
        watch = _WatchedSqlite(real, "INSERT INTO event")
        s.conn._c = watch
        errors = _f15c_race(lambda: s.log("import_applied", as_of=AS_OF, subject="first"),
                            lambda: s.log("import_applied", as_of=AS_OF, subject="second"), watch)
        s.conn._c = real
        assert (watch.overlaps, errors) == ([], [])
        assert sorted(e["subject"] for e in s.events()) == ["first", "second"]
    finally:
        s.conn._c = real
        s.close()


def test_f15c_the_postgres_path_holds_the_same_lock_across_its_transaction_block(fake_pg):
    """PostgreSQL 갈래: psycopg 연결은 문장 하나하나만 스스로 줄 세운다 — 트랜잭션 블록(BEGIN … COMMIT) 사이에 다른 스레드가 보낸
    문장은 **그 트랜잭션 안으로** 들어간다. 같은 잠금을 블록 전체에 쥔다. 서버 없이 흉내 연결로 문장의 순서만 본다."""
    import threading
    from otai.repo import Repo
    r = Repo("postgresql://fake/otai_test")
    entered, release = threading.Event(), threading.Event()

    def pause(entry):
        if entry[0] == "f15c-first" and entry[2].startswith("INSERT INTO asset_row"):
            entered.set()
            release.wait(5)

    fake_pg.on_sql = pause
    fake_pg.log.clear()
    watch = type("W", (), {"entered": entered, "release": release})()
    errors = _f15c_race(lambda: r.put(_real_copy("t-first"), AS_OF), lambda: r.delete(FW48), watch)
    inside = [(name, sql.split(" (")[0].split(" WHERE")[0]) for name, depth, sql in fake_pg.log if depth >= 1]
    first = [i for i, (name, _sql) in enumerate(inside) if name == "f15c-first"]
    assert errors == [] and first, (errors, fake_pg.log)
    cut_in = [x for x in inside[first[0]:first[-1]] if x[0] != "f15c-first"]
    assert cut_in == [], cut_in


def test_f15c_concurrent_writers_and_readers_end_in_the_right_state(tmp_path):
    """부하: 스레드 넷이 같은 연결로 자산을 넣고 지우고 읽고 감사 행을 남긴다 — 예외가 없고, 끝 상태와 변경 횟수가 한 스레드로 한 것과 같다.
    고치기 전(실측 · 열 번 가운데 열 번): `cannot start a transaction within a transaction` · `cannot commit - no transaction
    is active` · `SystemError` 가 났다. 이 테스트는 확률에 기댄다 — 겹침을 **반드시** 잡아내는 것은 위의 테스트들이다."""
    import threading
    from otai.repo import Repo
    from otai.store import Store
    r, s = Repo(str(tmp_path / "r.db")), Store(str(tmp_path / "audit.db"))
    errors, rounds = [], 40

    def worker(k: int):
        try:
            for i in range(rounds):
                r.put(_real_copy(f"t-{k}-{i}"), AS_OF)
                s.log("import_applied", as_of=AS_OF, subject=f"t-{k}-{i}")
                if i % 2:
                    r.delete(f"t-{k}-{i}")
                r.list()
                r.changes
        except Exception as exc:
            errors.append("%s: %s" % (type(exc).__name__, exc))

    threads = [threading.Thread(target=worker, args=(k,), name=f"f15c-load-{k}", daemon=True) for k in range(4)]
    try:
        for t in threads:
            t.start()
        _f44_join(threads, 60)                  # 끝나지 않은 스레드가 있으면 여기서 실패한다 — 아래 수를 세지 않는다 (교착은 '틀린 수' 가 아니다)
        assert errors == []
        assert sorted(x["asset_id"] for x in r.list()) == sorted(f"t-{k}-{i}" for k in range(4) for i in range(0, rounds, 2))
        assert (r.changes, len(s.events())) == (4 * rounds + 4 * rounds // 2, 4 * rounds)
    finally:
        r.close()
        s.close()


def _f15c_conn_class():
    tree = ast.parse((REPO / "otai" / "db.py").read_text(encoding="utf-8"))
    return [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Conn"][0]


def test_f15c_every_use_of_the_raw_connection_is_under_the_lock():
    """소스 검사: `db.Conn` 안에서 진짜 연결(`self._c`)을 만지는 곳은 `__init__` 을 빼고 전부 `with self._lock` 안이다 —
    잠금 없는 메서드가 하나 생기면 그 길로 다시 끼어든다."""
    bare = []
    for fn in _f15c_conn_class().body:
        if not isinstance(fn, ast.FunctionDef) or fn.name == "__init__":
            continue
        locked = set()
        for w in ast.walk(fn):
            if isinstance(w, ast.With) and any(ast.unparse(i.context_expr) == "self._lock" for i in w.items):
                locked |= {id(x) for x in ast.walk(w)}
        bare += [(fn.name, n.lineno) for n in ast.walk(fn)
                 if isinstance(n, ast.Attribute) and n.attr == "_c" and id(n) not in locked]
    assert bare == [], bare


def test_f15c_control_no_other_module_commits_or_writes_outside_a_bundle():
    """대조군(소스 검사): `otai/` 의 다른 모듈은 연결의 commit 을 직접 부르지 않고 진짜 연결(`_c`)을 만지지 않는다. 쓰는 문장은
    `with ….atomic()` 안에서 보내거나 `insert_returning_id` 로 보낸다 — 문장과 commit 이 떨어져 있으면 그 사이로 끼어든다."""
    odd = []
    for path in sorted((REPO / "otai").glob("*.py")):
        if path.name == "db.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        bundled = set()
        for w in ast.walk(tree):
            if isinstance(w, ast.With) and any(ast.unparse(i.context_expr).endswith(".atomic()") for i in w.items):
                bundled |= {id(x) for x in ast.walk(w)}
        for n in ast.walk(tree):
            if isinstance(n, ast.Attribute) and n.attr == "_c":
                odd.append((path.name, n.lineno, "_c"))
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and ast.unparse(n.func.value).endswith("conn"):
                if n.func.attr == "commit" or (n.func.attr == "execute" and id(n) not in bundled):
                    odd.append((path.name, n.lineno, n.func.attr))
    assert odd == [], odd


# ── F17b · --seed 가 같은 asset_id 를 말없이 덮어쓰고 · 없는 폴더를 '자산 0건' 으로 지나간다 (ADR-052)
def _f17b_folder(tmp_path: Path, name: str, **files) -> Path:
    """files = {파일 이름(확장자 없이): (asset_id, asset_type)} 인 자산 폴더."""
    d = tmp_path / name
    d.mkdir()
    for stem, (asset_id, asset_type) in files.items():
        body = support.load_body(asset_path(FW48))
        body["asset_id"], body["asset_type"] = asset_id, asset_type
        (d / f"{stem}.json").write_text(json.dumps(body, ensure_ascii=False), encoding="utf-8")
    return d


def _f17b_web_seed(sandbox: Path, tmp_path: Path, monkeypatch, *seeds):
    """`otai web --seed <폴더…>` 를 실제 명령으로 돌린다 (서버는 띄우지 않는다).
    (종료 코드 또는 종료 문장, 표준 출력, 서버를 띄우려 한 횟수, 그 뒤 저장소에 든 자산 {id: asset_type})."""
    pytest.importorskip("fastapi")
    uvicorn = pytest.importorskip("uvicorn")
    from otai import api
    from otai.repo import Repo
    monkeypatch.setattr(api, "find_bundle", lambda *a, **k: None)
    started = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: started.append(1))
    try:
        r = run_cli("web", "--advisory", A1, "--db", tmp_path / "w.db", "--topology", TOPOLOGY, "--kev", KEV,
                    "--seed", *seeds, "--as-of", AS_OF, "--no-open")
    except ValueError as exc:
        raise AssertionError(f"입력 오류가 명령 밖으로 예외로 나왔습니다: {exc}") from exc
    finally:
        for t in _sweep_threads():
            t.join(20)
        for key in ("repo", "store"):
            if api.CTX.get(key) is not None:
                api.CTX[key].close()
                api.CTX[key] = None
    repo = Repo(str(tmp_path / "w.db"))
    try:
        stored = {x["asset_id"]: x["asset_type"] for x in repo.list()}
    finally:
        repo.close()
    return r.rc, r.out, len(started), stored


def _f17b_stopped(result, *words) -> None:
    """한 줄로 멈췄다: 종료 문장 한 줄에 words 가 전부 있고 · 서버를 띄우지 않았고 · 표준 출력이 비었고 · 저장소가 비었다."""
    rc, out, started, stored = result
    assert isinstance(rc, str) and chr(10) not in rc and [w for w in words if w not in rc] == [], rc
    assert (out, started, stored) == ("", 0, {}), (out, started, stored)


def test_f17b_two_files_with_the_same_asset_id_in_one_folder_stop_the_seed(sandbox, tmp_path, monkeypatch):
    """한 폴더의 두 파일이 같은 asset_id 다. 고치기 전: 뒤 파일이 앞 파일을 말없이 덮고 '자산 3건' 이라고 했다 — 저장된 것은 2대다."""
    d = _f17b_folder(tmp_path, "seed", a=("t-dup", "plc"), b=("t-dup", "hmi"), c=("t-ok", "plc"))
    _f17b_stopped(_f17b_web_seed(sandbox, tmp_path, monkeypatch, d), "t-dup", "a.json", "b.json", "아무것도 넣지 않았습니다")


def test_f17b_the_same_asset_id_in_two_folders_stops_the_seed(sandbox, tmp_path, monkeypatch):
    """`--seed 폴더1 폴더2` 의 두 폴더에 같은 asset_id 가 있다 — 어느 폴더의 어느 파일인지 말하고 멈춘다."""
    d1 = _f17b_folder(tmp_path, "line1", a=("t-dup", "plc"), c=("t-ok", "plc"))
    d2 = _f17b_folder(tmp_path, "line2", b=("t-dup", "hmi"))
    _f17b_stopped(_f17b_web_seed(sandbox, tmp_path, monkeypatch, d1, d2),
                  "t-dup", str(Path("line1") / "a.json"), str(Path("line2") / "b.json"))


@pytest.mark.parametrize("what", ["missing", "a-file"])
def test_f17b_a_seed_folder_that_does_not_exist_stops_the_seed(sandbox, tmp_path, monkeypatch, what):
    """경로를 잘못 쳤다. 고치기 전: '자산 0건을 … 에서 불러왔습니다' 라고 하고 빈 저장소로 서버가 떴다 — 빈 행동 큐는 '할 일 없음' 으로 읽힌다."""
    good = _f17b_folder(tmp_path, "good", c=("t-ok", "plc"))
    wrong = tmp_path / "no-such-folder" if what == "missing" else good / "c.json"
    _f17b_stopped(_f17b_web_seed(sandbox, tmp_path, monkeypatch, good, wrong), wrong.name,
                  "없습니다" if what == "missing" else "폴더가 아닙니다")


def test_f17b_a_bad_file_in_the_second_folder_keeps_the_first_folder_out_too(sandbox, tmp_path, monkeypatch):
    """'아무것도 넣지 않는다' 는 한 번의 --seed 전체다. 고치기 전: 폴더를 하나씩 넣어 뒤 폴더가 멈춰도 앞 폴더는 들어가 있었다 (F17 의 한계)."""
    d1 = _f17b_folder(tmp_path, "line1", c=("t-ok", "plc"))
    d2 = _f17b_folder(tmp_path, "line2", d=("t-ok2", "plc"))
    (d2 / "broken.json").write_text("{", encoding="utf-8")
    _f17b_stopped(_f17b_web_seed(sandbox, tmp_path, monkeypatch, d1, d2), "broken.json", "읽지 못하는 파일이 1개")


def test_f17b_every_problem_is_named_at_once(sandbox, tmp_path, monkeypatch):
    """없는 폴더 · 읽지 못하는 파일 · 겹치는 id 를 한 번에 전부 말한다 — 하나 고치고 다시 돌리기를 시키지 않는다 (F17 과 같다)."""
    d1 = _f17b_folder(tmp_path, "line1", a=("t-dup", "plc"), b=("t-dup", "hmi"))
    (d1 / "broken.json").write_text("{", encoding="utf-8")
    _f17b_stopped(_f17b_web_seed(sandbox, tmp_path, monkeypatch, d1, tmp_path / "no-such-folder"),
                  "no-such-folder", "broken.json", "t-dup", "a.json", "b.json")


def test_f17b_the_same_folder_given_twice_is_read_once(sandbox, tmp_path, monkeypatch):
    """`--seed a a` 는 같은 파일을 두 번 가리킬 뿐이다 — 겹치는 id 가 아니고, 불러온 수도 두 배가 아니다."""
    d = _f17b_folder(tmp_path, "seed", a=("t-a", "plc"), b=("t-b", "hmi"))
    rc, out, started, stored = _f17b_web_seed(sandbox, tmp_path, monkeypatch, d, d)
    assert (rc, started, stored) == (0, 1, {"t-a": "plc", "t-b": "hmi"}) and "자산 2건" in out, (rc, out)


# (F17b 의 `test_f17b_a_store_failure_in_the_middle_leaves_nothing_behind` 는 F46 에서 바꿔 넣었다 — '반만 든 저장소가 남지
#  않는다' 는 그대로 보고(같은 폴더 · 같은 심은 실패 · 저장된 수와 변경 횟수 0), 그 실패가 **입력 오류**라고 적어 둔 것만
#  뒤집는다: 심은 RuntimeError 는 입력 탓이 아니다. → test_f46_a_store_failure_while_seeding_is_not_called_an_input_error ·
#  입력 오류인 실패는 test_f46_control_an_input_error_at_the_store_step_is_still_one_line)


def test_f17b_control_two_folders_with_different_ids_load_everything(sandbox, tmp_path, monkeypatch):
    """대조군: 겹치지 않는 두 폴더는 전부 들어가고 몇 건인지 말한다."""
    d1 = _f17b_folder(tmp_path, "line1", a=("t-a", "plc"))
    d2 = _f17b_folder(tmp_path, "line2", b=("t-b", "hmi"), c=("t-c", "plc"))
    rc, out, started, stored = _f17b_web_seed(sandbox, tmp_path, monkeypatch, d1, d2)
    assert (rc, started, sorted(stored)) == (0, 1, ["t-a", "t-b", "t-c"]) and "자산 3건" in out, (rc, out)


def test_f17b_control_seeding_again_updates_what_is_already_stored(sandbox, tmp_path, monkeypatch):
    """대조군: 이미 저장소에 있는 id 를 다시 넣는 것은 겹침이 아니다 — README 의 `web --seed` 를 다시 돌리는 평소의 길이다."""
    d = _f17b_folder(tmp_path, "seed", a=("t-a", "plc"))
    first = _f17b_web_seed(sandbox, tmp_path, monkeypatch, d)
    (d / "a.json").write_text((d / "a.json").read_text(encoding="utf-8").replace('"plc"', '"hmi"'), encoding="utf-8")
    again = _f17b_web_seed(sandbox, tmp_path, monkeypatch, d)
    assert (first[0], first[3], again[0], again[3]) == (0, {"t-a": "plc"}, 0, {"t-a": "hmi"})


def test_f17b_control_an_empty_folder_still_loads_nothing_and_says_so(sandbox, tmp_path, monkeypatch):
    """대조군: 있는 폴더가 비어 있으면 예전처럼 '자산 0건' 이라고 말하고 뜬다 — 이번에 바꾸지 않았다 (조각의 '새로 찾은 것')."""
    (tmp_path / "empty-seed").mkdir()
    rc, out, started, stored = _f17b_web_seed(sandbox, tmp_path, monkeypatch, tmp_path / "empty-seed")
    assert (rc, started, stored) == (0, 1, {}) and "자산 0건" in out, (rc, out)


# ── F23 · 웹의 입구가 엔진이 읽지 못하는 본문을 받아 웹 전체를 세운다 · 글자가 아닌 CSV 에 500 (ADR-052)
F23_BODIES = {
    # 이름 → (POST /api/assets 에 보내는 본문, 400 의 이유에 있어야 하는 말). 고치기 전의 응답은 조각의 표에 적었다.
    "components-is-a-string": ({"asset_id": "x1", "components": "oops"}, "x1"),
    "components-holds-a-number": ({"asset_id": "x4", "components": [1]}, "x4"),
    "component-version-is-a-string": ({"asset_id": "x9", "components": [{"version": "1.0"}]}, "x9"),
    "network-is-a-number": ({"asset_id": "x6", "network": 3}, "x6"),
    "identity-is-a-string": ({"asset_id": "x7", "identity": "s"}, "x7"),
    "operations-is-a-number": ({"asset_id": "x8", "operations": 3}, "x8"),
    "location-is-a-string": ({"asset_id": "x3", "location": "L"}, "location"),
    "asset-id-is-a-number": ({"asset_id": 5}, "asset_id"),
    # 표의 열에 그대로 들어가는 값 — location 이 글자인 것과 같은 모양이다 (그 요청이 500)
    "asset-type-is-a-list": ({"asset_id": "x10", "asset_type": ["plc"]}, "asset_type"),
    "zone-is-a-list": ({"asset_id": "x11", "location": {"zone": ["a"]}}, "location.zone"),
    "factory-is-an-object": ({"asset_id": "x12", "location": {"factory": {"a": 1}}}, "location.factory"),
}


def _f23_state(c) -> dict:
    """웹 전체가 서 있는가 — 자산 목록 · 첫 화면 · 행동 큐 · 노출 목록의 상태 코드와 저장된 자산 수."""
    codes = {u: c.get("/api/" + u).status_code for u in ("assets", "context", "actions", "exposures")}
    listed = c.get("/api/assets")
    return {**codes, "stored": listed.json()["total"] if listed.status_code == 200 else None}


@pytest.mark.parametrize("shape", sorted(F23_BODIES))
def test_f23_post_assets_refuses_a_body_the_engine_cannot_read(web, shape):
    """`POST /api/assets` 는 엔진이나 목록이 읽지 못하는 본문을 400 과 이유로 거절하고 아무것도 저장하지 않는다 — 웹은 그대로 선다.
    고치기 전: 200 으로 받은 뒤 자산 목록 · 첫 화면이 500, 행동 큐 · 노출 목록이 503 이 되거나(components · identity ·
    operations), 행동 큐 · 노출 목록만 503 이 되거나(network), 그 요청이 500 이거나(location 이 글자 · 표의 열에 들어가는
    asset_type · location.zone · location.factory 가 목록이나 객체), 숫자 id 가 그대로 저장됐다."""
    body, word = F23_BODIES[shape]
    client = web()
    before = _f23_state(client)
    r = client.post("/api/assets", json=body)
    assert r.status_code == 400 and word in r.json()["detail"], (r.status_code, r.text[:200])
    assert _f23_state(client) == before == {"assets": 200, "context": 200, "actions": 200, "exposures": 200, "stored": 12}


@pytest.mark.parametrize("shape", sorted(F23_BODIES))
def test_f23_the_store_door_itself_refuses_the_same_bodies(tmp_path, shape):
    """검사는 저장소의 문(`Repo.put`)에 있다 — 웹 POST 만이 아니라 그 문을 지나는 길 전부가 걸린다. 입력 오류 한 갈래(InputError)다."""
    from otai.repo import Repo
    from otai.safeio import InputError
    r = Repo(str(tmp_path / "r.db"))
    try:
        try:
            r.put(F23_BODIES[shape][0], AS_OF)
            raised = None
        except Exception as exc:                        # noqa: BLE001
            raised = exc
        assert isinstance(raised, InputError) and chr(10) not in str(raised), repr(raised)
        assert (r.count(), r.changes) == (0, 0)
    finally:
        r.close()


def test_f23_the_store_door_and_the_seed_folder_use_the_same_check(tmp_path):
    """저장소의 문과 --seed 폴더(F17)는 **같은 검사**다 — 한쪽이 받는 본문을 다른 쪽이 거절하지 않고, 이유의 문장도 같다.
    모양마다 폴더 하나 — --seed 의 문장은 읽지 못한 파일을 열 개까지만 이름으로 말한다."""
    from otai.repo import Repo
    r = Repo(str(tmp_path / "r.db"))
    try:
        odd = []
        for shape, (body, _word) in sorted(F23_BODIES.items()):
            d = tmp_path / shape
            d.mkdir()
            (d / "a.json").write_text(json.dumps(body), encoding="utf-8")
            try:
                r.put(body, AS_OF)
                why = "받았다"
            except Exception as exc:                    # noqa: BLE001
                why = str(exc)
            seed = _rejection(r.import_dir, d, AS_OF)
            if f"a.json: {why}" not in seed:
                odd.append((shape, why, seed))
        assert odd == []
    finally:
        r.close()


def test_f23_control_post_assets_still_accepts_readable_bodies(web):
    """대조군: 읽을 수 있는 본문은 그대로 받는다 — 최소 본문 · 예시 자산의 사본 · 모르는 키가 든 본문."""
    client = web()
    for body in ({"asset_id": "ok-min"}, _real_copy("ok-copy"), {"asset_id": "ok-extra", "note": {"a": [1, 2]}, "location": {}}):
        r = client.post("/api/assets", json=body)
        assert r.status_code == 200 and r.json()["asset_id"] == body["asset_id"], (body["asset_id"], r.text[:160])
    assert _f23_state(client) == {"assets": 200, "context": 200, "actions": 200, "exposures": 200, "stored": 15}


def test_f23_control_an_empty_asset_id_was_already_a_400(web):
    r = web().post("/api/assets", json={"asset_id": ""})
    assert r.status_code == 400 and "asset_id" in r.json()["detail"]


def test_f23_an_observation_on_a_stored_numeric_id_is_refused_with_the_reason(web):
    """검사 전에는 숫자 asset_id 가 그대로 저장됐다(열에는 '5', 본문에는 5). 그 행에 관측을 더하면 저장소의 문이 본문을 다시 보고
    거절한다 — 이유 없는 500 이 아니라 400 과 이유다(웹의 다른 문과 같다). 고치기 전: 200 으로 숫자 id 의 본문을 다시 저장했다."""
    def prepare(r):
        r.put({"asset_id": "x-num", "asset_type": "plc"}, AS_OF)
        r.conn.execute("UPDATE asset_row SET asset_id = ?, body_json = ? WHERE asset_id = ?",      # 검사를 거치지 않고 들어온 행
                       ("5", json.dumps({"asset_id": 5, "asset_type": "plc"}), "x-num"))
        r.conn.commit()
    r = web([FW48], prepare=prepare).post("/api/assets/5/observations", json={"field": "firmware", "value": "1.0"})
    assert r.status_code == 400 and "asset_id" in r.json()["detail"], (r.status_code, r.text[:200])


F23_CSV = {
    # 이름 → `POST /api/assets/import` 의 본문(JSON 글자 그대로) · 이유에 있어야 하는 말
    "csv-is-a-number": ('{"csv": 123}', "csv"),
    "csv-is-a-list": ('{"csv": ["a,b"]}', "csv"),
    "csv-has-a-lone-surrogate": ('{"csv": "id,model\\n\\ud800,x"}', "UTF-8"),
}


@pytest.mark.parametrize("shape", sorted(F23_CSV))
def test_f23_csv_import_refuses_what_is_not_text_with_a_400(web, shape):
    """`POST /api/assets/import` 는 글자가 아닌 `csv` 와 UTF-8 로 쓸 수 없는 글자(짝 없는 서러게이트)를 400 과 이유로 거절한다.
    고치기 전: 500 이었다(임시 파일에 쓰다가 죽었다)."""
    raw, word = F23_CSV[shape]
    client = web()
    r = client.post("/api/assets/import", content=raw.encode("ascii"), headers={"content-type": "application/json"})
    assert r.status_code == 400 and word in r.json()["detail"], (r.status_code, r.text[:200])
    assert _f23_state(client) == {"assets": 200, "context": 200, "actions": 200, "exposures": 200, "stored": 12}


def test_f23_control_csv_import_keeps_what_it_accepted(web, sandbox):
    """대조군: 빈 `csv` · 없는 `csv` · `null` 은 예전처럼 0행이고, 예시 CSV(5행)는 매핑 표가 있든 없든 그대로 읽는다."""
    text = (sandbox / support.CSV_SAMPLE).read_text(encoding="utf-8")
    client = web()
    seen = [client.post("/api/assets/import", json=payload) for payload in
            ({}, {"csv": ""}, {"csv": None}, {"csv": text}, {"csv": text, "mapping": {}}, {"csv": text, "mapping": None})]
    assert [(r.status_code, r.json()["rows"] if r.status_code == 200 else r.text[:80]) for r in seen] == [(200, 0)] * 3 + [(200, 5)] * 3


F23_LEGACY = {
    # 이 검사가 생기기 전에 저장소의 문(Repo.put)이 받던 본문 가운데 **목록**이 읽지 못하는 것 — 전부 JSON 객체다.
    "components-is-a-string": {"components": "oops"},
    "components-holds-a-number": {"components": [1]},
    "identity-is-a-string": {"identity": "s"},
    "operations-is-a-number": {"operations": 3},
}


def _f23_legacy(shape: str, asset_id: str = "x-legacy"):
    """검사가 생기기 전에 들어온 행을 만든다 — 지금의 문은 그 본문을 거절하므로, 멀쩡한 행을 넣은 뒤 본문 칸만 직접 바꾼다."""
    def prepare(r):
        r.put({"asset_id": asset_id, "asset_type": "plc", "location": {"factory": "F", "zone": "Z"}}, AS_OF)
        r.conn.execute("UPDATE asset_row SET body_json = ? WHERE asset_id = ?",
                       (json.dumps({"asset_id": asset_id, **F23_LEGACY[shape]}), asset_id))
        r.conn.commit()
    return prepare


@pytest.mark.parametrize("shape", sorted(F23_LEGACY))
def test_f23_a_stored_row_the_listing_cannot_read_is_listed_with_its_error(web, shape):
    """이미 저장된 읽지 못하는 행 하나가 자산 목록 전체를 500 으로 만들지도, 목록에서 사라지지도 않는다 — 그 행은 `error` 에
    이유를 달고 나온다(다른 행에는 그 키가 없다). 첫 화면도 뜬다. 고치기 전: 자산 목록 · 첫 화면이 500 이었다."""
    c = web([FW48, FW49], prepare=_f23_legacy(shape))
    r = c.get("/api/assets")
    assert r.status_code == 200 and c.get("/api/context").status_code == 200, (r.status_code, r.text[:160])
    rows = {x["asset_id"]: x for x in r.json()["items"]}
    assert sorted(rows) == [FW48, FW49, "x-legacy"] and r.json()["total"] == 3
    assert rows["x-legacy"].get("error") and (rows["x-legacy"]["zone"], rows["x-legacy"]["asset_type"]) == ("Z", "plc"), rows["x-legacy"]
    assert [a for a in (FW48, FW49) if "error" in rows[a]] == []


@pytest.mark.parametrize("reader", READERS)
def test_f23_the_readers_refuse_to_answer_around_an_unreadable_row_and_name_it(web, reader):
    """그 행을 빼고 답하면 그 장비는 행동 큐에서 조용히 사라진다 — 읽는 곳은 **어느 자산인지 말하는** 503 이다 (F12 의 결정과 같다).
    고치기 전: 목록 단계에서 죽어 자산을 말하지 못했다(`'str' object has no attribute 'get'`)."""
    c = web([FW48, FW49], prepare=_f23_legacy("components-is-a-string"))
    r = _read(c, reader)
    assert r.status_code == 503 and "x-legacy" in r.text and "고쳐 넣거나 지우면" in r.text, (r.status_code, r.text[:240])


@pytest.mark.parametrize("fix", ["delete", "post"])
def test_f23_control_deleting_or_fixing_the_unreadable_row_brings_everything_back(web, fix):
    """대조군(F15 의 복구 길): 그 행을 지우거나 고쳐 넣으면 목록과 읽는 곳이 다시 답한다 — 고치기 전에도 그랬다."""
    c = web([FW48, FW49], prepare=_f23_legacy("components-is-a-string"))
    if c.get("/api/actions").status_code != 503:
        pytest.fail("전제 깨짐: 읽지 못하는 행이 있는데 503 이 아닙니다")
    w = c.delete("/api/assets/x-legacy") if fix == "delete" else c.post("/api/assets", json=_real_copy("x-legacy"))
    assert w.status_code == 200, (w.status_code, w.text[:160])
    rows = c.get("/api/assets").json()["items"]
    assert [x for x in rows if "error" in x] == [] and len(rows) == (2 if fix == "delete" else 3)
    assert [_read(c, reader).status_code for reader in READERS] == [200] * 4


def test_f23_every_unreadable_row_is_named_at_once(web):
    def prepare(r):
        _f23_legacy("components-is-a-string", "x-legacy-a")(r)
        _f23_legacy("identity-is-a-string", "x-legacy-b")(r)
    r = web([FW48], prepare=prepare).get("/api/actions")
    assert r.status_code == 503 and "x-legacy-a" in r.text and "x-legacy-b" in r.text and "2건" in r.text, r.text[:300]


F23_PAGES = {
    # 그 자산을 엔진으로 읽어야 하는 곳 — (주소, 저장소에 둘 행). 시점 비교는 목록이 읽는 행(network 가 숫자)도 본다.
    "findings": ("/api/assets/x-legacy/findings", _f23_legacy("components-is-a-string")),
    "mindmap": ("/api/assets/x-legacy/mindmap", _f23_legacy("components-is-a-string")),
    "timeline-diff": ("/api/timeline/diff?before=2026-02-01", _f23_legacy("components-is-a-string")),
    "timeline-diff-engine-only": ("/api/timeline/diff?before=2026-02-01", _stored_unreadable_row),
}


@pytest.mark.parametrize("page", sorted(F23_PAGES))
def test_f23_pages_that_read_the_unreadable_asset_say_so_instead_of_a_500(web, page):
    """그 자산을 엔진으로 읽어야 하는 화면(발견 · 마인드맵 · 시점 비교)도 이유 없는 500 이 아니라 자산을 말하는 503 이다."""
    url, prepare = F23_PAGES[page]
    who = FW49 if prepare is _stored_unreadable_row else "x-legacy"
    r = web([FW48, FW49], prepare=prepare).get(url)
    assert r.status_code == 503 and who in r.json()["detail"], (r.status_code, r.text[:200])


def test_f23_control_the_raw_body_of_the_unreadable_row_can_still_be_fetched(web):
    """대조군: 고치려면 무엇이 들어 있는지 봐야 한다 — 본문 조회는 고치기 전에도 그대로 답했다."""
    got = web([FW48], prepare=_f23_legacy("components-is-a-string")).get("/api/assets/x-legacy")
    assert got.status_code == 200 and got.json()["body"]["components"] == "oops", got.text[:160]


def test_f23_purging_the_examples_leaves_the_unreadable_row_and_does_not_die(web):
    """'예시 지우기' 는 읽지 못하는 행을 예시로 치지 않는다 — 지우지 않고(지울지는 사람이 본다) 죽지도 않는다. 고치기 전: 500."""
    c = web([FW48], prepare=_f23_legacy("components-is-a-string"))
    purge = c.post("/api/assets/purge-demo")
    assert purge.status_code == 200 and (purge.json()["deleted"], purge.json()["remaining"]) == (1, 1), purge.text[:160]
    assert [x["asset_id"] for x in c.get("/api/assets").json()["items"]] == ["x-legacy"]


def test_f23_control_an_engine_level_unreadable_row_is_still_named_by_the_sweep(web):
    """대조군(F15): 목록은 읽지만 엔진이 읽지 못하는 행(network 가 숫자)은 전수 계산이 자산을 말하며 멈춘다 — 그대로다."""
    c = web([FW49, FW48], prepare=_stored_unreadable_row)
    r = c.get("/api/actions")
    assert c.get("/api/assets").status_code == 200 and r.status_code == 503 and FW49 in r.json()["detail"], r.text[:200]


# ── F24 · ask 가 저장한 장비가 커밋된 예시 폴더(fixtures/assets)에 섞인다 — 기본 자리를 git 이 무시하는 out/assets 로 (ADR-052)
def _f24_ask(sandbox: Path, monkeypatch, *extra) -> str:
    """`otai ask` 를 실제 명령으로 돌리고(소켓은 열지 않는다) 화면의 '자산 파일로 저장' 이 부르는 `save_asset` 으로 장비 하나를
    `my-plc-01`(화면이 처음 제안하는 id)로 저장한다. 저장된 파일의 sandbox 기준 경로를 돌려준다."""
    import dataclasses
    from otai import server
    from otai.model import load_asset

    class NoSocket:
        def __init__(self, *a, **k): pass
        def serve_forever(self): pass
        def server_close(self): pass

    monkeypatch.setattr(server, "HTTPServer", NoSocket)
    monkeypatch.setattr(server, "STATE", dict(server.STATE))       # 이 테스트가 띄운 서버의 자리가 다른 테스트에 남지 않게
    r = run_cli("ask", "--advisory", A1, "--as-of", AS_OF, "--no-open", *extra)
    assert r.rc == 0, (r.rc, r.err.strip().splitlines()[-1:])
    device = dataclasses.replace(load_asset(sandbox / asset_path(FW48)), asset_id="my-plc-01")
    return Path(server.save_asset(device)).resolve().relative_to(sandbox.resolve()).as_posix()


def test_f24_ask_saves_a_device_outside_the_committed_examples_by_default(sandbox, tmp_path, monkeypatch):
    """`ask` 의 '자산 파일로 저장' 은 기본으로 out/assets 에 쓴다 — 커밋된 예시 폴더(fixtures/assets)는 한 바이트도 바뀌지 않는다.
    README 대로 그 폴더를 --seed 로 주면 그 장비가 들어간다. 고치기 전: fixtures/assets 에 썼다 — 예시와 섞여
    `web --seed fixtures/assets` · scripts/build_ui.py · demo.py 가 함께 읽었고, 실수로 커밋하면 실제 설비 정보가 공개된다."""
    from otai.repo import Repo
    examples = {p.name: p.read_bytes() for p in (sandbox / "fixtures/assets").iterdir()}
    where = _f24_ask(sandbox, monkeypatch)
    assert where == "out/assets/my-plc-01.json", where
    assert {p.name: p.read_bytes() for p in (sandbox / "fixtures/assets").iterdir()} == examples
    r = Repo(str(tmp_path / "seed.db"))
    try:
        assert (r.import_dir(sandbox / "out/assets", AS_OF), [x["asset_id"] for x in r.list()]) == (1, ["my-plc-01"])
    finally:
        r.close()


def _f24_in_the_examples(value: str) -> bool:
    """그 글자가 커밋된 예시 폴더(`fixtures/assets`) 자체이거나 그 안의 경로인가."""
    v = value.replace("\\", "/")
    v = v[2:] if v.startswith("./") else v
    return v.rstrip("/") == "fixtures/assets" or v.startswith("fixtures/assets/")


def test_f24_no_default_in_otai_points_into_the_examples():
    """기본값은 두 군데에 있었다 — 명령의 --out 과 ask 서버의 STATE. 명령의 기본값은 out/assets 이고, otai/ 의 어느 곳도
    fixtures/assets 로 시작하는 경로를 글자 상수로 적어 두지 않는다(소스 검사)."""
    found = []
    for path in sorted((REPO / "otai").glob("*.py")):
        for n in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and _f24_in_the_examples(n.value):
                found.append((path.name, n.lineno))
    assert (_parse("ask", "--as-of", AS_OF).out.as_posix(), found) == ("out/assets", [])


def test_f24_the_two_defaults_are_the_same_folder():
    """기본 자리는 두 군데에 적혀 있다 — 명령의 `--out`(cli.py)과 서버의 `STATE["outdir"]`(server.py). 명령은 늘 자기 값을 서버에
    넘기지만, 서버를 코드에서 바로 쓰면 서버의 값이 쓰인다. 둘이 어긋나면 여기서 안다(위의 소스 검사는 '예시 폴더가 아니다' 만 본다)."""
    from otai import server
    assert Path(server.STATE["outdir"]).as_posix() == _parse("ask", "--as-of", AS_OF).out.as_posix() == "out/assets"


def test_f24_control_the_examples_check_reads_that_folder_and_nothing_else():
    """대조군: 소스 검사가 가리는 것 — 예시 폴더와 그 안은 잡고, 이름이 그렇게 시작할 뿐인 다른 폴더(`fixtures/assets-scale`)는
    잡지 않는다(처음 판은 접두어만 봐서 그것도 잡았다)."""
    inside = ["fixtures/assets", "fixtures/assets/", "fixtures/assets/a.json", "fixtures\\assets\\a.json", "./fixtures/assets"]
    outside = ["fixtures/assets-scale", "fixtures/assets_2/a.json", "out/assets", "fixtures/topology/x.json", "my/fixtures/assets"]
    assert [v for v in inside if not _f24_in_the_examples(v)] == [] and [v for v in outside if _f24_in_the_examples(v)] == []


def test_f24_the_default_folder_has_its_own_line_in_gitignore():
    """기본 자리는 `.gitignore` 에 제 줄이 있고, 그 아래를 다시 들이는 줄(!)이 없다 — `out/` 규칙을 풀더라도 남는다.
    git 을 부르지 않는다(사본이 git 저장소가 아니어도 돈다). git 이 실제로 무시하는지는 계획의 손 확인 단계(git check-ignore)가 본다."""
    default = _parse("ask", "--as-of", AS_OF).out.as_posix().rstrip("/")
    lines = [ln.strip() for ln in (REPO / ".gitignore").read_text(encoding="utf-8").splitlines()]
    reincluded = [ln for ln in lines if _f24_reincludes(ln, default)]
    assert (default + "/" in lines, reincluded) == (True, []), default


def _f24_reincludes(line: str, default: str) -> bool:
    """`.gitignore` 의 그 줄이 기본 자리(또는 그 위 폴더)를 다시 들이는 줄인가 — `!out/` · `!/out/assets` · `!**/out/` · `!**/assets/`."""
    if not line.startswith("!"):
        return False
    pattern = line[1:].strip().lstrip("/")
    while pattern.startswith("**/"):
        pattern = pattern[3:]
    first = pattern.rstrip("/").split("/")[0]
    return first in default.split("/") or first in ("*", "**")


def test_f24_control_the_gitignore_check_reads_every_spelling_of_a_reinclude():
    """대조군: 다시 들이는 줄의 여러 표기를 다 읽고(처음 판은 `!out…` 으로 시작하는 줄만 봤다), 상관없는 줄은 읽지 않는다."""
    hit = ["!out/", "!/out/", "!out/assets/", "!/out/assets", "!**/out/", "!**/assets/", "!*"]
    miss = ["out/", "out/assets/", "!data/csaf/", "!fixtures/", "# !out/", "!outline/"]
    assert [ln for ln in hit if not _f24_reincludes(ln, "out/assets")] == [] and [ln for ln in miss if _f24_reincludes(ln, "out/assets")] == []


def test_f24_help_and_readme_say_where_ask_saves():
    """`ask --help` 와 README 의 ask 절이 저장하는 자리(명령의 기본값)를 말한다 — 기본값이 다시 바뀌면 이 테스트가 먼저 안다."""
    default = _parse("ask", "--as-of", AS_OF).out.as_posix()
    help_text = run_cli("ask", "--help").out
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    section = readme[readme.index("### 장치 하나를 직접 넣어보기"):]
    section = section[:section.index("<details>")]
    # 'git' 은 낱말로 찾는다 — 'github' 주소가 있는 것으로 통과하지 않게
    says_git = re.search(r"(?<![A-Za-z])git(?![A-Za-z])", section) is not None
    assert (default in help_text, default in section, says_git) == (True, True, True), (default, section[-400:])


def test_f24_the_ask_page_says_what_to_do_with_the_saved_folder():
    """저장한 뒤 화면이 그 폴더를 어디에 주는지 말한다(`otai web --seed` · `otai queue --assets`) — 저장 자리를 옮긴 까닭이
    '예시와 섞이지 않게' 이므로, 그 폴더를 쓰는 길을 화면이 안내해야 한다. 글은 화면의 소스에 있다."""
    from otai import askpage
    source = Path(askpage.__file__).read_text(encoding="utf-8")
    saved = source[source.index("저장했습니다"):][:400]
    assert "d.path" in source[source.index("저장했습니다") - 200:][:600] and "otai web --seed" in saved and "otai queue --assets" in saved


def test_f24_control_ask_out_still_saves_where_it_is_told(sandbox, monkeypatch):
    """대조군: --out 을 주면 그 폴더에 쓴다 — 고치기 전에도 그랬다."""
    assert _f24_ask(sandbox, monkeypatch, "--out", "mine/devices") == "mine/devices/my-plc-01.json"


# ── O9b · 읽는 곳이 틀린 입력을 그냥 ValueError 로 거부한다 — O9 가 닿지 않아 추적 출력으로 나온다
def _o9b_write(sandbox: Path, name: str, doc) -> str:
    (sandbox / name).write_text(doc if isinstance(doc, str) else json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    return name


def _o9b_topology(sandbox: Path, name: str, change) -> str:
    doc = support.load_body(TOPOLOGY)
    change(doc)
    return _o9b_write(sandbox, name, doc)


def _o9b_site(sandbox: Path, name: str, change) -> str:
    doc = support.load_body(support.SITE)
    change(doc)
    return _o9b_write(sandbox, name, doc)


def _o9b_paths(topology: str):
    return ["paths", "--topology", topology, "--target", "cell-press", "--as-of", AS_OF, "--data", "empty"]


def _o9b_edge_status(sandbox: Path):
    return _o9b_paths(_o9b_topology(sandbox, "o9b-status.json", lambda d: d["edges"][0].__setitem__("status", "seen")))


def _o9b_edge_to_a_missing_node(sandbox: Path):
    return _o9b_paths(_o9b_topology(sandbox, "o9b-missing.json", lambda d: d["edges"][0].__setitem__("dst", "nowhere")))


def _o9b_topology_level_is_text(sandbox: Path):
    return _o9b_paths(_o9b_topology(sandbox, "o9b-level.json", lambda d: d["nodes"][0].__setitem__("purdue_level", "abc")))


def _o9b_site_level_is_text(sandbox: Path):
    site = _o9b_site(sandbox, "o9b-site-level.json", lambda d: d["zones"][0].__setitem__("purdue_level", "abc"))
    return ["topology", "--assets", "fixtures/assets", "--site", site, "--as-of", AS_OF, "--out", "out/o9b.json"]


def _o9b_as_of_is_not_a_date(sandbox: Path):
    return ["decide", "--asset", asset_path(FW48), "--advisory", A1, "--as-of", "banana", "--data", "empty"]


def _o9b_merge_without_an_approver(sandbox: Path):
    return ["merge", "--store", "o9b.db", "--source", "a", "--into", "b", "--approver", "", "--as-of", AS_OF,
            "--reason", "test"]


O9B_FAMILIES = {
    # 갈래 → (입력을 만들고 명령을 돌려주는 함수, 한 줄에 있어야 하는 말들)
    "topology-edge-status": (_o9b_edge_status, ("알 수 없는 엣지 상태: 'seen'", "o9b-status.json")),
    "topology-edge-to-a-missing-node": (_o9b_edge_to_a_missing_node,
                                        ("엣지가 참조하는 노드가 없습니다", "nowhere", "o9b-missing.json")),
    "topology-level-is-text": (_o9b_topology_level_is_text, ("purdue_level", "숫자여야 합니다", "'abc'", "o9b-level.json")),
    "site-level-is-text": (_o9b_site_level_is_text, ("purdue_level", "숫자여야 합니다", "'abc'", "o9b-site-level.json")),
    "as-of-is-not-a-date": (_o9b_as_of_is_not_a_date, ("as_of 를 날짜로 읽을 수 없습니다", "'banana'")),
    "merge-without-an-approver": (_o9b_merge_without_an_approver, ("병합에는 승인자가 필요합니다",)),
}


@pytest.mark.parametrize("family", sorted(O9B_FAMILIES))
def test_o9b_a_value_a_reader_refuses_is_one_line_and_exit_code_1(sandbox, family):
    """읽는 곳이 '이 값은 받을 수 없다' 고 멈추면 O9 와 같은 모양이다 — 표준 오류 한 줄 · 종료 코드 1 · 파일을 말한다."""
    make, wants = O9B_FAMILIES[family]
    rc, out, lines = _o9_one_line(sandbox, make)
    assert rc == 1 and out == "" and len(lines) == 1, (rc, lines[-3:])
    assert [w for w in wants if w not in lines[0]] == [], lines[0]
    assert "Traceback" not in lines[0]


def _o9b_rejection(fn, *args, **kw):
    """`fn` 이 던진 예외를 돌려준다. 던지지 않으면 None."""
    try:
        fn(*args, **kw)
    except Exception as exc:                                    # noqa: BLE001
        return exc
    return None


def _o9b_reader_cases(sandbox: Path):
    """(이름, 부를 것, 문장에 있어야 하는 파일 이름 또는 None) — 읽는 곳마다 틀린 값 하나."""
    from otai import applicability, site, store, topology, zonemap
    from otai.csaf import load_advisory
    from otai.model import load_asset
    st = store.Store(sandbox / "o9b-cases.db")
    zones = support.load_body("fixtures/topology/4sics-zones.json")
    rules = zones["zones"] if isinstance(zones, dict) else zones
    rules[0]["purdue_level"] = "abc"
    return [
        ("topology · 모르는 엣지 상태", lambda: topology.load_topology(sandbox / _o9b_edge_status(sandbox)[2]), "o9b-status.json"),
        ("topology · 없는 노드를 가리키는 엣지", lambda: topology.load_topology(sandbox / _o9b_edge_to_a_missing_node(sandbox)[2]),
         "o9b-missing.json"),
        ("topology · 숫자가 아닌 purdue_level", lambda: topology.load_topology(sandbox / _o9b_topology_level_is_text(sandbox)[2]),
         "o9b-level.json"),
        ("site · 숫자가 아닌 purdue_level", lambda: site.load_site(sandbox / _o9b_site_level_is_text(sandbox)[4]),
         "o9b-site-level.json"),
        ("site · 숫자가 아닌 port", lambda: site.load_site(sandbox / _o9b_site(
            sandbox, "o9b-site-port.json", lambda d: d["conduits"][0].__setitem__("port", "https"))), "o9b-site-port.json"),
        ("zonemap · 숫자가 아닌 purdue_level", lambda: zonemap.load_zonemap(sandbox / _o9b_write(sandbox, "o9b-zones.json", zones)),
         "o9b-zones.json"),
        ("decide · 날짜가 아닌 as_of", lambda: applicability.decide_applicability(
            load_asset(sandbox / asset_path(FW48)), load_advisory(sandbox / A1), as_of="banana"), None),
        ("store · 승인자 없는 병합", lambda: st.merge_identity("a", "b", approver="", as_of=AS_OF, reason="t"), None),
        ("store · 승인자 없는 분리", lambda: st.split_identity("a", "b", approver="", as_of=AS_OF, reason="t"), None),
    ]


def test_o9b_readers_refuse_with_the_input_error_type_and_name_the_file(sandbox):
    """읽는 곳의 '입력이 틀렸다' 는 전부 `safeio.InputError` 다 — 파일에서 읽은 값이면 문장에 파일 이름이 있다."""
    from otai.safeio import InputError
    wrong = []
    for name, call, file_name in _o9b_reader_cases(sandbox):
        exc = _o9b_rejection(call)
        if not isinstance(exc, ValueError):
            pytest.fail("전제 깨짐: %s 가 ValueError 로 거부되지 않습니다 (%r)" % (name, exc))
        if not isinstance(exc, InputError) or (file_name and file_name not in str(exc)):
            wrong.append((name, type(exc).__name__, str(exc)))
    assert wrong == []


def test_o9b_the_depth_refusal_names_the_file(sandbox):
    """JSON 깊이 거부도 크기 · 파싱 거부처럼 **어느 파일인지** 말한다 — 이유(`reason`)는 그대로, 이름은 `member` 에."""
    from otai.safeio import UnsafeInput, bounded_json_loads
    rc, out, lines = _o9_one_line(sandbox, _o9_json_nested_too_deep)
    if rc != 1 or len(lines) != 1 or "JSON 중첩 깊이" not in lines[0]:
        pytest.fail("전제 깨짐: 깊이 거부가 한 줄이 아닙니다 (%r)" % (lines[-3:],))
    assert "o9-deep.json" in lines[0], lines[0]
    exc = _o9b_rejection(bounded_json_loads, "[" * 65 + "]" * 65, name="x.json")
    assert isinstance(exc, UnsafeInput) and exc.reason == "JSON 중첩 깊이 > 상한 64" and exc.member == "x.json"


def _o9b_control_asset_is_not_json(sandbox: Path):
    return ["decide", "--asset", _o9b_write(sandbox, "o9b-asset.json", "{nope"), "--advisory", A1, "--as-of", AS_OF,
            "--data", "empty"]


def _o9b_control_advisory_is_not_json(sandbox: Path):
    return ["decide", "--asset", asset_path(FW48), "--advisory", _o9b_write(sandbox, "o9b-advisory.json", "{nope"),
            "--as-of", AS_OF, "--data", "empty"]


def _o9b_control_site_zones_is_not_a_list(sandbox: Path):
    site = _o9b_site(sandbox, "o9b-site-zones.json", lambda d: d.__setitem__("zones", "x"))
    return ["topology", "--assets", "fixtures/assets", "--site", site, "--as-of", AS_OF, "--out", "out/o9b.json"]


def _o9b_control_kev_is_not_json(sandbox: Path):
    return ["queue", "--assets", "fixtures/assets", "--advisory", A1, "--kev", _o9b_write(sandbox, "o9b-kev.json", "{nope"),
            "--as-of", AS_OF, "--data", "empty"]


O9B_CONTROLS = {
    # 읽는 곳의 갈래마다 하나 — 이 거부들은 O9 뒤로 이미 한 줄이다 (`UnsafeInput` 이 파일 이름을 들고 다닌다)
    "asset": (_o9b_control_asset_is_not_json, ("JSON 파싱 실패", "o9b-asset.json")),
    "advisory": (_o9b_control_advisory_is_not_json, ("JSON 파싱 실패", "o9b-advisory.json")),
    "site": (_o9b_control_site_zones_is_not_a_list, ("zones 와 conduits 는 목록이어야 합니다", "o9b-site-zones.json")),
    "kev": (_o9b_control_kev_is_not_json, ("JSON 파싱 실패", "o9b-kev.json")),
}


@pytest.mark.parametrize("family", sorted(O9B_CONTROLS))
def test_o9b_control_refusals_that_were_already_one_line(sandbox, family):
    """대조군: 자산 · 권고문 · 사이트 프로파일 · KEV 를 읽다 나는 위험 입력 거부는 이미 한 줄 · 종료 코드 1 · 파일 이름이다."""
    make, wants = O9B_CONTROLS[family]
    rc, out, lines = _o9_one_line(sandbox, make)
    assert rc == 1 and out == "" and len(lines) == 1, (rc, lines[-3:])
    assert [w for w in wants if w not in lines[0]] == [], lines[0]


def test_o9b_control_the_zone_declaration_reader_already_names_the_file(sandbox):
    """대조군: 구역 선언(zonemap)의 모양 거부는 이미 파일 이름을 든 `UnsafeInput` 이다."""
    from otai.safeio import UnsafeInput
    from otai.zonemap import load_zonemap
    exc = _o9b_rejection(load_zonemap, sandbox / _o9b_write(sandbox, "o9b-zones-shape.json", {"zones": "x"}))
    assert isinstance(exc, UnsafeInput) and exc.member == "o9b-zones-shape.json" and "목록이어야 합니다" in str(exc)


def test_o9b_control_a_planted_engine_bug_still_prints_its_traceback(sandbox):
    """대조군: 엔진 안의 그냥 ValueError 는 한 줄로 둔갑하지 않는다 — 실제 프로세스에서 추적 출력이 그대로 나온다."""
    import os
    import subprocess
    import sys
    code = ("import sys\n"
            "from otai import cli\n"
            "def planted(*a, **k):\n"
            "    raise ValueError('planted-bug')\n"
            "cli.find_paths = planted\n"
            "sys.exit(cli.main(sys.argv[1:]))\n")
    env = {**os.environ, "PYTHONPATH": str(REPO), "PYTHONUTF8": "1"}
    p = subprocess.run([sys.executable, "-X", "utf8", "-c", code, *_o9b_paths(TOPOLOGY)],
                       cwd=sandbox, env=env, capture_output=True, timeout=120)
    lines = [ln for ln in p.stderr.decode("utf-8", "replace").splitlines() if ln.strip()]
    assert p.returncode == 1 and p.stdout == b"" and len(lines) > 3, (p.returncode, lines[-3:])
    assert lines[0].startswith("Traceback (most recent call last)") and lines[-1] == "ValueError: planted-bug"


def test_o9b_control_program_errors_are_not_input_errors(sandbox):
    """대조군: 프로그램의 결함을 알리는 ValueError 는 입력 오류 갈래가 아니다 — 전제조건 없는 강제규칙 · 등록되지 않은 감사 행위."""
    from otai import priority, store
    from otai.safeio import InputError
    for call in (lambda: priority.HardRule("HXX", "조건", "P1", ()),
                 lambda: store.Store(sandbox / "o9b-control.db").log("no_such_action", as_of=AS_OF)):
        exc = _o9b_rejection(call)
        assert isinstance(exc, ValueError) and not isinstance(exc, InputError), repr(exc)


def test_o9b_control_values_that_were_read_are_still_read(sandbox):
    """대조군: 받는 값은 그대로다 — 숫자로 읽히는 글자("3.5")는 전처럼 숫자로 읽고, 빈칸은 미상(None)이다."""
    from otai.topology import load_topology

    def change(doc):
        doc["nodes"][0]["purdue_level"] = "3.5"
        doc["nodes"][1]["purdue_level"] = None

    topo = load_topology(sandbox / _o9b_topology(sandbox, "o9b-ok.json", change))
    ids = [n["node_id"] for n in support.load_body(TOPOLOGY)["nodes"][:2]]
    assert topo.nodes[ids[0]].purdue_level == 3.5 and topo.nodes[ids[1]].purdue_level is None


# ── O12 · 진입점에 놓인 자산(F21 · 0홉)인데 controls 가 "모든 구간이 확인된 경로" · "경로를 끊는 차단 후보" 라고 한다
O12_OLD_REACH = "모든 구간이 확인된 경로"
O12_OLD_BLOCK = "경로를 끊는 차단 후보와"


def _o12_basis(sandbox: Path, edges, entries, levels=None, name="o12.json"):
    """fw48 을 노드 T 에 둔 합성 토폴로지로 `controls --json` 을 돌려 (도달성 근거 줄, 차단 후보 근거 줄, 상태 표)를 돌려준다."""
    _f18_topology(sandbox, edges, entries=entries, levels=levels or {"T": 4.0, "E": 3.0}, name=name)
    r = run_cli("controls", "--asset", asset_path(FW48), "--advisory", A1, "--topology", name, "--kev", KEV,
                "--standards", "data/controls", "--as-of", AS_OF, "--json", "--data", "empty")
    if r.rc != 0:
        pytest.fail(f"전제 깨짐: controls 실행 실패 {r.rc} {r.err}")
    lines, status = [], {}
    for cs in json.loads(r.out):
        for c in cs["controls"]:
            status[(cs["standard"], c["code"])] = c["status"]
            lines.extend(c["basis"])
    reach = sorted({ln for ln in lines if "진입점으로 선언" in ln or O12_OLD_REACH in ln})
    block = sorted({ln for ln in lines if "차단 후보" in ln or "끊을 연결" in ln})
    return reach, block, status


def _o12_shape(sandbox: Path, shape: str):
    entries = ("E", "T") if shape == "another-entry-leads-here" else ("T",)
    return _o12_basis(sandbox, F21_SHAPES[shape], entries)


@pytest.mark.parametrize("shape", sorted(F21_SHAPES))
def test_o12_controls_says_the_device_is_an_entry_point(sandbox, shape):
    """진입점에 놓인 장비의 도달성 근거는 '진입점으로 선언 · 지나야 할 연결이 없다(0홉)' 다 — '모든 구간이 확인된 경로' 가 아니다."""
    reach, _, _ = _o12_shape(sandbox, shape)
    assert reach and all("진입점으로 선언" in ln and "0홉" in ln and O12_OLD_REACH not in ln for ln in reach), reach
    # 표준마다의 말(분리 · 경계)은 그대로 붙는다
    assert any("분리되어 있지 않다는 근거입니다" in ln for ln in reach) and any("경계가 서 있지 않다는 근거입니다" in ln for ln in reach)


@pytest.mark.parametrize("shape", ["alone", "only-outgoing"])
def test_o12_controls_says_there_is_no_connection_to_cut(sandbox, shape):
    """들어오는 연결이 없는 진입점 장비: 끊을 연결이 없다고 말한다 — '경로를 끊는 차단 후보' 를 센다고 하지 않는다."""
    from otai.paths import blocking_candidates
    from otai.topology import load_topology
    _, block, _ = _o12_shape(sandbox, shape)
    if blocking_candidates(load_topology(sandbox / "o12.json"), ["T"], as_of=AS_OF, top=9, max_hops=5):
        pytest.fail("전제 깨짐: 이 모양에 차단 후보가 있습니다")
    assert len(block) == 1 and "끊을 연결이 없습니다" in block[0] and O12_OLD_BLOCK not in block[0], block


def test_o12_controls_says_cutting_other_routes_does_not_separate_an_entry_point(sandbox):
    """다른 진입점에서도 닿는 진입점 장비: 그 경로의 차단 후보는 있지만 끊어도 이 장비는 진입점으로 남는다고 말한다."""
    _, block, _ = _o12_shape(sandbox, "another-entry-leads-here")
    assert len(block) == 1 and "경로 1개" in block[0] and "끊어도 이 장비는 진입점으로 남습니다" in block[0], block
    assert O12_OLD_BLOCK not in block[0]


@pytest.mark.parametrize("shape", sorted(F21_SHAPES))
def test_o12_control_the_evidence_status_does_not_move(sandbox, shape):
    """대조군: 문장만 바뀐다 — 도달성 · 차단 후보를 근거로 삼는 항목은 진입점 장비에서도 '근거 있음' 그대로다."""
    _, _, status = _o12_shape(sandbox, shape)
    doc = {cs["standard"]["id"]: cs for cs in (support.load_body("data/controls/kisa-2026-ics.json"),
                                               support.load_body("data/controls/nist-800-82r3-ot-overlay.json"))}
    uses = [key for key in status
            if set(next(c for c in doc[key[0]]["controls"] if c["code"] == key[1])["evidence_kind"])
            & {"reachability", "blocking_candidates"}]
    if len(uses) < 4:
        pytest.fail(f"전제 깨짐: 도달성 · 차단 후보를 근거로 삼는 항목이 {len(uses)}개뿐입니다")
    assert {status[k] for k in uses} == {"evidence_present"}, {k: status[k] for k in uses}


def test_o12_control_an_ordinary_confirmed_path_keeps_its_sentences(sandbox):
    """대조군: 진입점이 아닌 자리의 장비(E→T 확인 경로)는 전과 같은 두 문장이다."""
    reach, block, _ = _o12_basis(sandbox, [("E", "T")], ("E",), levels={"T": 1.0, "E": 4.0})
    assert reach and all(O12_OLD_REACH in ln and "진입점으로 선언" not in ln for ln in reach), reach
    assert len(block) == 1 and block[0].startswith(O12_OLD_BLOCK), block


# ── O13 · '모름' 의 이유와 경로 목록이 홉 수 밖의 더 긴 길을 말하지 않는다
O13_NO_CAP = "능력을 얻는다는 근거가 없습니다"
O13_INFERRED = "모두 추론·미상 엣지를 포함합니다"
O13_CHAIN6 = [("A", "B"), ("B", "C"), ("C", "D"), ("D", "F"), ("F", "T")]      # 앞에 진입점 → A 를 붙이면 6홉이다

O13_LONGER = {
    # 이름 → (토폴로지, 요구 능력, 지금 이유에 있는 말, 더 긴 길을 가리키는 말)
    # 내부 진입점 1홉(제어 쓰기 근거 없음) + 외부 진입점 6홉(제어 쓰기 있음) — D2 가 적은 예
    "capability-from-another-entry": (F18_TWO_ENTRIES, "control_write", O13_NO_CAP, "control_write 능력을 얻고 닿는"),
    # 같은 진입점에서: 1홉(근거 없음) + 6홉(제어 쓰기 있음) — 진입점별 최소 홉 수(1)만 봐서는 보이지 않는다
    "capability-from-the-same-entry": (dict(edges=[("E", "T", {"grants": ["network"]}), ("E", "A")] + O13_CHAIN6),
                                       "control_write", O13_NO_CAP, "control_write 능력을 얻고 닿는"),
    # 1홉은 추론 엣지 · 6홉은 전부 관측 엣지
    "confirmed-from-another-entry": (dict(edges=[("E", "T", {"status": "inferred"}), ("NET", "A")] + O13_CHAIN6,
                                          entries=("E", "NET")), None, O13_INFERRED, "관측 엣지만으로 닿는"),
}


@pytest.mark.parametrize("case", sorted(O13_LONGER))
def test_o13_an_unknown_names_the_longer_route_that_would_settle_it(tmp_path, case):
    """홉 수 안의 경로로는 확정하지 못했는데 **상한 없이 보면 확정할 길이 있으면** 이유가 그 길(6홉)과 max_hops 를 말한다."""
    kw, cap, now, want = O13_LONGER[case]
    topo = _f18_load(tmp_path, **kw)
    r = _f18_reach(topo, cap=cap)
    if r.verdict is not Tri.UNKNOWN or now not in r.reason:
        pytest.fail(f"전제 깨짐: {r.verdict} {r.reason}")
    assert "더 긴 길이 있습니다" in r.reason and want in r.reason and "가장 짧은 것 6홉" in r.reason, r.reason
    assert "5홉 안의 경로만 본 것" in r.reason and "max_hops 를 6 이상으로" in r.reason, r.reason
    assert getattr(r, "longer_hops", None) == 6 and getattr(r, "longer_listable", None) is True
    # 약속한 대로다: 그 홉 수로 보면 '예' 가 된다
    assert _f18_reach(topo, max_hops=6, cap=cap).verdict is Tri.TRUE


def test_o13_a_longer_route_that_needs_a_connection_twice_is_not_promised(tmp_path):
    """능력을 주는 길이 같은 연결을 두 번 지나야 하는 길이면 그렇다고 말하고, 'max_hops 를 올리면' 을 약속하지 않는다."""
    topo = _f18_load(tmp_path, [("E", "T", {"grants": ["network"]})] + F18_REUSE)
    r = _f18_reach(topo, cap="control_write")
    if r.verdict is not Tri.UNKNOWN or O13_NO_CAP not in r.reason:
        pytest.fail(f"전제 깨짐: {r.verdict} {r.reason}")
    assert "같은 연결을 두 번 지나야" in r.reason and "가장 짧은 것(5홉)" in r.reason and "올리면" not in r.reason, r.reason
    assert getattr(r, "longer_hops", None) == 5 and getattr(r, "longer_listable", None) is False
    assert _f18_reach(topo, max_hops=12, cap="control_write").verdict is Tri.UNKNOWN


def test_o13_a_shorter_route_through_a_connection_twice_does_not_rule_out_a_longer_one(tmp_path):
    """능력을 주는 가장 짧은 길(5홉)이 같은 연결을 두 번 지나야 해도, 두 번 지나지 않는 더 긴 길(7홉)이 따로 있을 수 있다.
    그 길을 찾지 않았으면 'max_hops 를 올려도 확인되지 않는다' 고 단정하지 않는다 — 여기서는 7홉으로 보면 '예' 다."""
    simple7 = [("E", "P1"), ("P1", "P2"), ("P2", "P3"), ("P3", "P4"), ("P4", "P5"), ("P5", "P6"),
               ("P6", "T", {"grants": ["control_write"]})]
    topo = _f18_load(tmp_path, [("E", "T", {"grants": ["network"]})] + F18_REUSE + simple7)
    if _f18_reach(topo, max_hops=7, cap="control_write").verdict is not Tri.TRUE:
        pytest.fail("전제 깨짐: 7홉으로 보면 '예' 가 아닙니다")
    r = _f18_reach(topo, cap="control_write")
    if r.verdict is not Tri.UNKNOWN or O13_NO_CAP not in r.reason:
        pytest.fail(f"전제 깨짐: {r.verdict} {r.reason}")
    assert "같은 연결을 두 번 지나야" in r.reason and "올려도" not in r.reason and "올리면" not in r.reason, r.reason


O13_NOTHING_LONGER = {
    # 더 긴 길이 없거나, 있어도 판정을 바꾸지 못한다 → 이유는 한 글자도 바뀌지 않는다
    "no-longer-route": (dict(edges=[("E", "T", {"grants": ["network"]})]), "control_write",
                        "경로 1개가 있으나 control_write 능력을 얻는다는 근거가 없습니다 — 능력은 CVSS 벡터에서만 도출하고, "
                        "없는 능력을 지어내지 않습니다 (R06)"),
    "longer-route-without-the-capability": (
        dict(edges=[("E", "T", {"grants": ["network"]}), ("E", "A")] + O13_CHAIN6[:-1] + [("F", "T", {"grants": ["network"]})]),
        "control_write",
        "경로 1개가 있으나 control_write 능력을 얻는다는 근거가 없습니다 — 능력은 CVSS 벡터에서만 도출하고, "
        "없는 능력을 지어내지 않습니다 (R06)"),
    "longer-route-is-inferred-too": (
        dict(edges=[("E", "T", {"status": "inferred"}), ("E", "A")] + O13_CHAIN6[:-1] + [("F", "T", {"status": "inferred"})]),
        None, "경로 1개가 있으나 모두 추론·미상 엣지를 포함합니다 (추론은 확정으로 승격하지 않습니다)"),
}


@pytest.mark.parametrize("case", sorted(O13_NOTHING_LONGER))
def test_o13_control_reasons_without_a_decisive_longer_route_do_not_change(tmp_path, case):
    """대조군: 확정할 수 있는 더 긴 길이 없으면 이유는 전과 같다 — 더 긴 길이 있어도 판정을 바꾸지 못하면 말하지 않는다."""
    kw, cap, want = O13_NOTHING_LONGER[case]
    r = _f18_reach(_f18_load(tmp_path, **kw), cap=cap)
    assert (r.verdict, r.reason) == (Tri.UNKNOWN, want)
    assert getattr(r, "longer_hops", None) is None


def test_o13_control_the_verdict_and_the_rules_do_not_move(tmp_path):
    """대조군: 바뀌는 것은 문장이다 — 판정('모름')과 강제규칙(보류 H02 · H03)은 그대로다."""
    topo = _f18_load(tmp_path, **F18_TWO_ENTRIES)
    r = _f18_reach(topo, cap="control_write")
    assert (r.verdict, getattr(r, "cause", None)) == (Tri.UNKNOWN, "no_capability_evidence")
    assert _f18_rules(_f18_item(topo)) == ([], ["H02", "H03"])


def test_o13_exposure_and_controls_name_the_longer_route_too(sandbox):
    """노출 찾기 · controls 의 '모름' 문장도 같은 것을 말한다 — 홉 수 밖에 확정할 수 있는 더 긴 길(6홉)이 있다."""
    from otai.topology import load_topology
    words = _o11_exposure_words(load_topology(_f18_topology(sandbox, name="o13.json", **F18_TWO_ENTRIES)))
    if "제어 쓰기를 할 수 있다는 근거가 없습니다" not in words:
        pytest.fail(f"전제 깨짐: {words}")
    assert "더 긴 길이 있습니다" in words and "6홉" in words and "max_hops" in words, words
    kw, _, _, _ = O13_LONGER["confirmed-from-another-entry"]
    out = _o11_controls(sandbox, **kw)
    assert "경로 일부가 추론이라" in out and "더 긴 길이 있습니다" in out and "6홉" in out, out


def _o13_paths(*extra):
    r = run_cli("paths", "--topology", TOPOLOGY, "--as-of", AS_OF, *extra)
    if r.rc != 0:
        pytest.fail(f"전제 깨짐: paths 실행 실패 {r.rc} {r.err}")
    return r.out.splitlines()


def test_o13_control_cell_press_has_more_routes_beyond_five_hops(sandbox):
    """대조군(사실 확인): cell-press 는 5홉에 2개 · 8홉에 10개다 — 두 진입점 모두 5홉 경로가 있어 F18 의 주의 문장은 없다."""
    from otai.paths import find_paths, search_note
    from otai.topology import load_topology
    topo = load_topology(sandbox / TOPOLOGY)
    five, eight = find_paths(topo, "cell-press", as_of=AS_OF, max_hops=5), find_paths(topo, "cell-press", as_of=AS_OF, max_hops=8)
    assert (len(five), len(eight), search_note(five), five.unlisted) == (2, 10, None, ())
    assert not [ln for ln in _o13_paths("--target", "cell-press") if ln.startswith("[주의]")]


@pytest.mark.parametrize("target,count", [("cell-press", 2), ("plc-fw48", 6)])
def test_o13_paths_always_states_the_hop_limit_of_the_list(sandbox, target, count):
    """`paths` 는 목록 머리에 **몇 홉까지 본 목록인지** 늘 적는다 — 더 긴 경로가 있는지와 무관하게."""
    lines = _o13_paths("--target", target)
    head = [i for i, ln in enumerate(lines) if ln.startswith("경로 %d개" % count)]
    if len(head) != 1:
        pytest.fail(f"전제 깨짐: '경로 {count}개' 줄이 {len(head)}개입니다")
    scope = [ln for ln in lines if ln.startswith("[범위]")]
    assert len(scope) == 1 and lines[head[0] + 1] == scope[0], lines[head[0]:head[0] + 3]
    assert "5홉까지" in scope[0] and "max_hops" in scope[0] and "더 긴 경로" in scope[0], scope


def test_o13_paths_states_the_hop_limit_of_the_approved_policy(sandbox):
    """적는 홉 수는 승인된 정책의 값이다 — 8홉 정책이면 "8홉까지" 이고 cell-press 의 경로는 10개다."""
    _approve(sandbox, "pol", max_hops=8)
    lines = _o13_paths("--target", "cell-press", "--data", "pol")
    if not any(ln.startswith("경로 10개") for ln in lines):
        pytest.fail("전제 깨짐: 8홉 정책에서 경로가 10개가 아닙니다")
    scope = [ln for ln in lines if ln.startswith("[범위]")]
    assert len(scope) == 1 and "8홉까지" in scope[0], scope


def test_o13_render_states_the_hop_limit_of_the_list(sandbox):
    """`render` 의 HTML 도 같은 문장을 싣는다."""
    from otai import paths
    from otai.topology import load_topology
    r = run_cli("render", "--topology", TOPOLOGY, "--target", "cell-press", "--as-of", AS_OF, "--out", "out/o13.html",
                "--no-attack")
    if r.rc != 0:
        pytest.fail(f"전제 깨짐: render 실행 실패 {r.rc} {r.err}")
    html = (sandbox / "out/o13.html").read_text(encoding="utf-8")
    make = getattr(paths, "hop_limit_note", None)
    assert make is not None, "paths.hop_limit_note 가 없습니다"
    note = make(paths.find_paths(load_topology(sandbox / TOPOLOGY), "cell-press", as_of=AS_OF, max_hops=5))
    assert "5홉까지" in note and "max_hops" in note and note in html


def test_o13_an_empty_list_states_its_hop_limit_too(sandbox):
    """경로가 0개인 목록에도 범위를 적는다 — '0개' 는 그 홉 수까지 본 결과다."""
    _f18_topology(sandbox, [("E", "A"), ("B", "T")], name="o13-island.json")
    r = run_cli("paths", "--topology", "o13-island.json", "--target", "T", "--as-of", AS_OF, "--data", "empty")
    if r.rc != 0 or "경로 0개" not in r.out:
        pytest.fail(f"전제 깨짐: {r.rc} {r.err} {r.out}")
    assert [ln for ln in r.out.splitlines() if ln.startswith("[범위]") and "5홉까지" in ln], r.out


def test_o13_a_longer_capable_route_through_an_inferred_edge_is_not_called_confirmed(tmp_path):
    """능력을 주는 더 긴 길이 추론 구간을 지나면: 그 길을 말하되 '확인된다' 고 약속하지 않는다 — 올려도 '모름'(추론)이다."""
    from otai.paths import why_unknown
    edges = [("E", "T", {"grants": ["network"]}), ("E", "A", {"status": "inferred"})] + O13_CHAIN6
    topo = _f18_load(tmp_path, edges)
    r = _f18_reach(topo, cap="control_write")
    if r.verdict is not Tri.UNKNOWN or O13_NO_CAP not in r.reason:
        pytest.fail(f"전제 깨짐: {r.verdict} {r.reason}")
    assert "control_write 능력을 얻고 닿는 **더 긴 길이 있습니다** (가장 짧은 것 6홉)" in r.reason, r.reason
    assert "그 길까지 봅니다" in r.reason and "확인된 경로로 잡힙니다" not in r.reason, r.reason
    words = why_unknown(r)
    assert "제어 쓰기를 할 수 있는 더 긴 길이 있습니다" in words and "모든 구간이 확인된" not in words, words
    after = _f18_reach(topo, max_hops=6, cap="control_write")
    assert (after.verdict, getattr(after, "cause", None)) == (Tri.UNKNOWN, "unconfirmed_path")


# ── F22 · priority_input_hash 가 토폴로지를 파일 이름으로만 적는다 — 내용이 달라도 지문이 같다
def _f22_doc(edges=None, **kw) -> dict:
    """`_f18_topology` 가 쓰는 것과 같은 합성 토폴로지를 dict 로 (기본: E→A→C→D→T 4홉 확인 경로)."""
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        return json.loads(_f18_topology(Path(tmp), F18_SHORT_ONLY if edges is None else edges, **kw).read_text(encoding="utf-8"))


def _f22_item(folder: Path, doc: dict, name="site.json"):
    from otai.topology import load_topology
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    return _f18_item(load_topology(folder / name))


def test_f22_control_the_two_topologies_give_different_buckets(tmp_path):
    """대조군(전제): 이름이 같은 `site.json` 둘 — 4홉 확인 경로가 있는 것과 길이 없는 것 — 은 등급이 다르다 (P0 [H02] · P2 [])."""
    a, b = _f22_item(tmp_path / "a", _f22_doc()), _f22_item(tmp_path / "b", _f22_doc([("E", "A")]))
    assert [(i.bucket, i.fired_rules, i.topology_source) for i in (a, b)] == [("P0", ["H02"], "site.json"), ("P2", [], "site.json")]


def test_f22_same_file_name_with_different_content_gives_a_different_fingerprint(tmp_path):
    """같은 이름 · 다른 내용의 토폴로지는 지문이 다르다 — 등급이 갈리는 두 입력이 같은 지문을 갖지 않는다."""
    a, b = _f22_item(tmp_path / "a", _f22_doc()), _f22_item(tmp_path / "b", _f22_doc([("E", "A")]))
    if a.bucket == b.bucket:
        pytest.fail("전제 깨짐: 두 토폴로지의 등급이 같습니다")
    assert a.priority_input_hash != b.priority_input_hash


def _f22_edge(doc, src, dst):
    return next(e for e in doc["edges"] if (e["src"], e["dst"]) == (src, dst))


def _f22_node(doc, node_id):
    return next(n for n in doc["nodes"] if n["node_id"] == node_id)


F22_CHANGES = {
    # 엔진이 읽는 칸 하나씩 — 바꾸면 지문이 달라져야 한다
    "edge-status": lambda d: _f22_edge(d, "A", "C").__setitem__("status", "inferred"),
    "edge-grants": lambda d: _f22_edge(d, "D", "T").__setitem__("grants", ["network"]),
    "edge-requires": lambda d: _f22_edge(d, "D", "T").__setitem__("requires", ["credentials"]),
    "edge-removed": lambda d: d["edges"].remove(_f22_edge(d, "A", "C")),
    "edge-doubled": lambda d: d["edges"].append(dict(_f22_edge(d, "A", "C"))),
    "edge-evidence": lambda d: _f22_edge(d, "A", "C")["evidence"].__setitem__("observed_at", "2020-01-01T00:00:00Z"),
    "edge-legitimate": lambda d: _f22_edge(d, "A", "C").__setitem__("legitimate", False),
    "node-level": lambda d: _f22_node(d, "E").__setitem__("purdue_level", 5.0),
    "node-level-unknown": lambda d: _f22_node(d, "E").__setitem__("purdue_level", None),
    "node-entry-point": lambda d: _f22_node(d, "A").__setitem__("is_entry_point", True),
    "node-safety": lambda d: _f22_node(d, "T").__setitem__("safety_criticality", "low"),
    "node-asset": lambda d: _f22_node(d, "A").__setitem__("asset_id", "other-asset"),
    "node-label": lambda d: _f22_node(d, "A").__setitem__("label", "다른 이름표"),
    "provenance-incomplete": lambda d: d["provenance"].__setitem__("edges_may_be_incomplete", True),
    "provenance-source": lambda d: d["provenance"].__setitem__("source", "pcap"),
}


@pytest.mark.parametrize("change", sorted(F22_CHANGES))
def test_f22_every_part_of_the_topology_the_engine_reads_is_in_the_fingerprint(tmp_path, change):
    """노드 · 엣지 · 출처(provenance)의 칸 하나를 바꾸면 지문이 달라진다 — 파일 이름은 그대로다."""
    doc = _f22_doc()
    base = _f22_item(tmp_path / "a", doc)
    F22_CHANGES[change](doc)
    assert _f22_item(tmp_path / "b", doc).priority_input_hash != base.priority_input_hash


def test_f22_same_content_under_another_file_name_gives_the_same_fingerprint(tmp_path):
    """같은 내용이면 파일 이름 · 폴더가 달라도 지문이 같다 — 지문은 내용의 지문이고, 이름은 옆의 `topology_source` 가 적는다."""
    a, b = _f22_item(tmp_path / "a", _f22_doc(), "site.json"), _f22_item(tmp_path / "b", _f22_doc(), "site-copy.json")
    assert (a.topology_source, b.topology_source) == ("site.json", "site-copy.json")
    assert a.priority_input_hash == b.priority_input_hash


def test_f22_control_what_the_engine_does_not_read_does_not_move_the_fingerprint(tmp_path):
    """대조군: 엔진이 읽지 않는 것(노드 · 엣지를 적은 순서 · 설명 키 · 들여쓰기)은 지문을 움직이지 않는다."""
    doc = _f22_doc()
    base = _f22_item(tmp_path / "a", doc)
    doc["nodes"].reverse()
    doc["edges"].reverse()
    doc["_설명"] = ["사람이 읽으라고 적은 줄"]
    (tmp_path / "b").mkdir()
    (tmp_path / "b" / "site.json").write_text(json.dumps(doc, ensure_ascii=False, indent=3, sort_keys=True), encoding="utf-8")
    from otai.topology import load_topology
    assert _f18_item(load_topology(tmp_path / "b" / "site.json")).priority_input_hash == base.priority_input_hash


def test_f22_control_without_a_topology_the_fingerprint_is_what_it_was():
    """대조군: 토폴로지 없이 매긴 항목의 지문은 한 글자도 바뀌지 않는다 (고치기 전 `94331a9` 에서 잰 값)."""
    item = priority_item(FW48)
    assert item.topology_source is None
    assert item.priority_input_hash == "55f27a9b2ec1267bf41da6fab16bf9f49125b1bdd52e7b423b66d2012ded5e46"


def test_f22_the_topology_carries_a_digest_of_its_content(tmp_path):
    """`Topology.sha256` — 읽은 내용의 지문. 다시 읽어도 같고, 엣지 하나를 뺀 사본(`without`)은 다르고, 코드로 만든 것에도 있다."""
    from otai.topology import Topology, load_topology
    path = _f18_topology(tmp_path, F18_SHORT_ONLY)
    one, two = load_topology(path), load_topology(path)
    digest = getattr(one, "sha256", None)
    assert isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest), digest
    assert getattr(two, "sha256", None) == digest
    assert getattr(one.without(one.edges[0].key), "sha256", None) not in (None, digest)
    made = Topology(nodes=dict(one.nodes), edges=one.edges, provenance=dict(one.provenance), source_path="")
    assert getattr(made, "sha256", None) == digest


def test_f22_a_copy_made_with_replace_does_not_inherit_the_digest(tmp_path):
    """`dataclasses.replace` 로 만든 사본은 옛 지문을 물려받지 않는다 — 지문을 이미 계산한 객체에서 엣지를 뺀 사본의 지문이 다르다.
    (`_sha256` 은 생성자가 받지 않는 칸이다. 받게 바꾸면 사본이 원본의 지문을 들고 다닌다.)"""
    import dataclasses
    from otai.topology import load_topology
    topo = load_topology(_f18_topology(tmp_path, F18_SHORT_ONLY))
    digest = topo.sha256
    copy = dataclasses.replace(topo, edges=topo.edges[1:])
    assert copy.sha256 != digest and copy.sha256 == topo.without(topo.edges[0].key).sha256
    assert dataclasses.replace(topo).sha256 == digest


def test_f22_the_digest_covers_every_content_field_of_the_topology():
    """`Topology` 의 칸은 내용 셋(`nodes` · `edges` · `provenance`)과 내용이 아닌 넷(파일 이름 · 인접 인덱스 둘 · 지문 자신)이다.
    칸을 더하면 이 테스트가 먼저 실패한다 — 더한 칸이 내용이면 지문에 넣고(아래의 칸별 테스트는 Node · Edge 만 센다), 아니면 여기에 적는다."""
    import dataclasses
    from otai.topology import Topology
    assert sorted(f.name for f in dataclasses.fields(Topology)) == sorted(
        ["nodes", "edges", "provenance"] + ["source_path", "_out", "_in", "_sha256"])


def test_f22_a_value_that_is_not_json_stops_the_digest_instead_of_being_guessed(tmp_path):
    """지문의 재료는 JSON 으로 적을 수 있는 값이다. 아닌 값(객체 · 집합)은 글자로 바꿔 넣지 않고 `TypeError` 로 멈춘다 —
    처음 판은 `default=str` 로 바꿔 넣어, 실행마다 글자가 달라지는 값(객체의 주소)이면 같은 내용이 다른 지문을 받았다.
    파일에서 읽은 토폴로지에는 그런 값이 없다(JSON 에서 왔다)."""
    import dataclasses
    from otai.topology import Topology, load_topology
    topo = load_topology(_f18_topology(tmp_path, F18_SHORT_ONLY))
    got = []
    for odd in (object(), {"a", "b"}):
        edge = dataclasses.replace(topo.edges[0], evidence={**topo.edges[0].evidence, "odd": odd})
        made = Topology(nodes=dict(topo.nodes), edges=(edge,) + topo.edges[1:], provenance=dict(topo.provenance))
        try:
            got.append(made.sha256)
        except TypeError:
            got.append("TypeError")
    assert got == ["TypeError", "TypeError"], got


def test_f22_control_order_moves_neither_the_digest_nor_the_bucket_and_twin_edges_are_order_free(tmp_path):
    """대조군: 노드 · 엣지를 적은 순서를 뒤집어도 지문만이 아니라 **등급과 발화한 규칙**도 같다(지문이 같다고 한 두 입력이다).
    양 끝과 관계가 같고 내용이 다른 엣지 둘(같은 `key`)은 어느 쪽을 먼저 적든 지문이 같고, 하나를 다른 하나로 바꾸면 다르다."""
    import dataclasses
    from otai.topology import Topology, load_topology
    doc = _f22_doc()
    base = _f22_item(tmp_path / "a", doc)
    doc["nodes"].reverse()
    doc["edges"].reverse()
    flipped = _f22_item(tmp_path / "b", doc)
    assert (flipped.priority_input_hash, flipped.bucket, flipped.fired_rules) == (base.priority_input_hash, base.bucket, base.fired_rules)
    topo = load_topology(tmp_path / "a" / "site.json")
    one = topo.edges[0]
    twin = dataclasses.replace(one, protocol="다른-프로토콜")
    if one.key != twin.key:
        pytest.fail("전제 깨짐: 두 엣지의 key 가 다릅니다")

    def digest(*head):
        return Topology(nodes=dict(topo.nodes), edges=tuple(head) + topo.edges[1:], provenance=dict(topo.provenance)).sha256

    assert digest(one, twin) == digest(twin, one) and len({digest(one, twin), digest(one, one), digest(twin, twin)}) == 3


def _f22_other(value):
    """같은 칸에 넣을 **다른** 값."""
    if isinstance(value, bool):
        return not value
    if isinstance(value, (int, float)):
        return value + 1
    if isinstance(value, str):
        return value + "-다름"
    if isinstance(value, tuple):
        return value + ("다름",)
    if isinstance(value, dict):
        return {**value, "다름": 1}
    return "다름"                                               # None


def test_f22_every_field_of_a_node_and_an_edge_is_in_the_digest(tmp_path):
    """`Node` · `Edge` 의 칸을 **하나씩 전부** 바꿔 본다(`dataclasses.fields` 로 센다) — 지문에서 빠진 칸이 있으면 걸린다.
    나중에 칸을 더하고 지문에 넣지 않아도 여기서 걸린다(F22 와 같은 모양의 결함)."""
    import dataclasses
    from otai.topology import Edge, Node, Topology, load_topology
    topo = load_topology(_f18_topology(tmp_path, F18_SHORT_ONLY))
    base = getattr(topo, "sha256", None)
    assert isinstance(base, str), "Topology.sha256 이 없습니다"

    def digest(nodes, edges):
        return Topology(nodes=nodes, edges=edges, provenance=dict(topo.provenance), source_path=topo.source_path).sha256

    missed = []
    node = topo.nodes["T"]
    for f in dataclasses.fields(Node):
        changed = dataclasses.replace(node, **{f.name: _f22_other(getattr(node, f.name))})
        if digest({**topo.nodes, "T": changed}, topo.edges) == base:
            missed.append("Node." + f.name)
    edge = topo.edges[0]
    for f in dataclasses.fields(Edge):
        changed = dataclasses.replace(edge, **{f.name: _f22_other(getattr(edge, f.name))})
        if digest(dict(topo.nodes), (changed,) + topo.edges[1:]) == base:
            missed.append("Edge." + f.name)
    assert missed == []
    assert digest(dict(topo.nodes), topo.edges) == base       # 바꾸지 않으면 같다


# ── F19b · 우선순위 출력 셋이 엔진의 판을 싣지 않는다 — 시점 비교 · 할 일 CSV · 정적 화면(build_ui)
F19B_CSV_HEAD = ["등급", "자산", "구역", "공장", "식별 완성도", "권고문", "판정", "강제규칙", "KEV", "확정 시 최소", "기준 시점"]


def test_f19b_the_timeline_diff_carries_the_engine_version(client):
    """`/api/timeline/diff` 는 등급의 변화를 말한다 — 정책의 판 옆에 엔진의 판을 싣는다."""
    body = client.get("/api/timeline/diff?before=2026-02-01").json()
    if not body.get("policy_version", "").startswith("policy/"):
        pytest.fail(f"전제 깨짐: 정책의 판이 없습니다 {sorted(body)}")
    assert body.get(ENGINE_KEY) == _f19_engine_version() is not None


def _f19b_csv(client):
    r = client.get("/api/actions.csv")
    if r.status_code != 200:
        pytest.fail(f"전제 깨짐: actions.csv {r.status_code}")
    rows = list(csv.reader(io.StringIO(r.content.decode("utf-8-sig"))))
    return rows[0], rows[1:]


def test_f19b_the_actions_csv_carries_the_policy_and_engine_versions(client):
    """`/api/actions.csv` 의 모든 행이 정책의 판과 엔진의 판을 싣는다 — 내려받은 파일만 보고도 무엇으로 매긴 등급인지 안다."""
    head, rows = _f19b_csv(client)
    policy = client.get("/api/context").json()["policy"]
    assert head[-2:] == ["정책 버전", "우선순위 엔진"], head
    assert rows and all(r[-2:] == [policy, _f19_engine_version()] for r in rows), rows[:2]


def test_f19b_control_the_actions_csv_keeps_its_columns_and_rows(client):
    """대조군: 전부터 있던 열 11개는 이름 · 순서 그대로 앞에 있고, 행 수는 행동 큐의 항목 수와 같다."""
    head, rows = _f19b_csv(client)
    items = client.get("/api/actions").json()["items"]
    assert head[:len(F19B_CSV_HEAD)] == F19B_CSV_HEAD
    assert [(r[0], r[1], r[5]) for r in rows] == [(i["bucket"], i["asset_id"], i["advisory_id"]) for i in items]


def test_f19b_control_every_one_of_the_eleven_old_columns_still_holds_its_value(client):
    """대조군: 앞의 열 11개가 **값까지** 그대로다 — 위의 대조군은 그 가운데 셋(등급 · 자산 · 권고문)만 본다. 행동 큐의 항목에서
    열마다의 값을 다시 만들어 견준다(예시 자산의 값에는 수식으로 읽힐 글자가 없어 무해화가 값을 바꾸지 않는다)."""
    head, rows = _f19b_csv(client)
    items = client.get("/api/actions").json()["items"]
    want = [[i.get("bucket", ""), i.get("asset_id", ""), i.get("zone", "") or "", i.get("factory", "") or "", i.get("level", "") or "",
             i.get("advisory_id", ""), i.get("status_ko") or i.get("status", ""), ", ".join(i.get("fired_rules") or ()),
             ", ".join((i.get("kev_cves") or ())[:3]), i.get("floor_if_confirmed") or "", AS_OF] for i in items]
    assert len(F19B_CSV_HEAD) == 11 and rows and [r[:11] for r in rows] == want
    assert len({tuple(r[:11]) for r in rows}) > 1 and all(r[2] and r[3] and r[4] for r in rows)      # 값이 실제로 차 있다


def _f19b_static_page(tmp_path, monkeypatch):
    """`scripts/build_ui.py` 를 돌린다 — **커밋된 입력만 담은 사본**을 읽고 tmp 에 쓴다. 돌려주는 것: (HTML, 그 안의 DATA).
    저장소의 `data/csaf` · `data/kev` 를 그대로 읽으면, 권고문을 더 받아 둔 작업 폴더(`scripts/fetch_advisories.py`)에서는 다른
    입력으로 돌게 된다(느려지고 결과가 달라진다)."""
    import importlib.util
    import sys
    inputs = support.make_sandbox(tmp_path / "ui-inputs")
    spec = importlib.util.spec_from_file_location("build_ui_script", REPO / "scripts" / "build_ui.py")
    mod = importlib.util.module_from_spec(spec)
    path_before = list(sys.path)
    try:
        # 이 스크립트는 읽히는 순간 sys.stdout 을 UTF-8 로 다시 감싼다 — StringIO 로 돌려 두면 감싸지 않는다
        with contextlib.redirect_stdout(io.StringIO()):
            spec.loader.exec_module(mod)
            monkeypatch.setattr(mod, "OUT", tmp_path / "ui")
            monkeypatch.setattr(mod, "ROOT", inputs)
            monkeypatch.setattr(mod, "ASSETS", inputs / "fixtures" / "assets")
            monkeypatch.setattr(mod, "CSAF", inputs / "data" / "csaf")
            monkeypatch.setattr(mod, "TOPO", inputs / TOPOLOGY)
            monkeypatch.setattr(sys, "argv", ["build_ui.py"])
            rc = mod.main()
    finally:
        sys.path[:] = path_before
    if rc != 0:
        pytest.fail(f"전제 깨짐: build_ui 실행 실패 {rc}")
    html = (tmp_path / "ui" / "index.html").read_text(encoding="utf-8")
    m = re.search(r"<script>const DATA=(\{.*\});</script>", html)
    if not m:
        pytest.fail("전제 깨짐: 정적 화면에서 DATA 를 찾지 못했습니다")
    return html, json.loads(m.group(1))


def test_f19b_control_the_static_page_names_the_rule_and_policy_versions(tmp_path, monkeypatch):
    """대조군: 정적 화면은 규칙의 판과 정책의 판을 도장에 적는다 (전부터)."""
    html, data = _f19b_static_page(tmp_path, monkeypatch)
    assert data["rule_version"], sorted(data)
    assert data["policy_version"].startswith("policy/") and "정책 ${D.policy_version}" in html and data["records"]


def test_f19b_the_static_page_carries_the_engine_version(tmp_path, monkeypatch):
    """`scripts/build_ui.py` 의 정적 화면도 엔진의 판을 싣는다 — 기록마다, 그리고 도장에."""
    html, data = _f19b_static_page(tmp_path, monkeypatch)
    version = _f19_engine_version()
    assert data.get(ENGINE_KEY) == version is not None
    assert data["records"] and all(r.get("engine") == version for r in data["records"])      # 빈 목록에 통과하지 않는다
    assert "엔진 ${D.priority_engine_version}" in html


def test_build_ui_reads_the_verification_table_as_it_is_now(tmp_path):
    """`scripts/build_ui.py` 의 '검증' 탭은 docs/VERIFICATION.md 의 테스트 표를 그 칸 순서(파일 · 종류 · 개수 · 무엇을 보나)대로,
    첫 칸이 `tests/` 파일인 줄만 읽는다. 2026-12-08: 칸이 셋인 다른 표의 줄이 `tests/` 를 담자 IndexError 로 멈췄고(README 의
    build_ui 명령이 실패했다), 그 전부터 칸을 엇갈려 읽고 있었다(0단계에서 표의 칸 순서가 바뀌었다). 위 정적 화면 테스트는
    커밋된 입력만 담은 사본을 읽어 이 문서를 지나지 않으므로 여기서 진짜 문서를 읽는다."""
    import importlib.util
    import sys
    spec = importlib.util.spec_from_file_location("build_ui_claims", REPO / "scripts" / "build_ui.py")
    mod = importlib.util.module_from_spec(spec)
    path_before = list(sys.path)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            spec.loader.exec_module(mod)
    finally:
        sys.path[:] = path_before
    claims = mod.read_claims(REPO / "docs" / "VERIFICATION.md")
    assert claims
    for c in claims:
        assert c["file"].startswith("tests/") and (REPO / c["file"]).exists(), c
        assert c["n"].isdigit() and c["kind"] and c["slice"], c
    odd = tmp_path / "odd.md"
    odd.write_text("| 영역 | `otai/x.py` | `tests/test_x.py` 가 본다 |\n| `tests/test_y.py` | **골든** | 3 | 본다 |\n",
                   encoding="utf-8")
    assert [(c["file"], c["kind"], c["n"]) for c in mod.read_claims(odd)] == [("tests/test_y.py", "골든", "3")]


def test_f19b_control_the_static_page_test_reads_only_committed_inputs(tmp_path, monkeypatch):
    """대조군: 정적 화면 테스트는 커밋된 입력만 읽는다 — 권고문 둘 · 예시 자산 열둘. 작업 폴더에 더 받아 둔 권고문이 있어도 같다."""
    _html, data = _f19b_static_page(tmp_path, monkeypatch)
    assert ({r["advisory"] for r in data["records"]}, len({r["asset"] for r in data["records"]})) == \
        ({"ICSA-26-036-02", "ICSA-26-071-04"}, len(ASSET_IDS))


# ── F41 · 읽는 곳이 Purdue 레벨이 아닌 값을 레벨로 받아 H03 을 껐고, 구역 선언의 '안전 중요' · 레벨 0 을 버렸다 (false safe)
F41_NOT_A_LEVEL = {
    # 이름 → 파일에 적히는 JSON 글자 그대로. NaN · Infinity 는 JSON 이 아니지만 파이썬의 json 은 읽어 준다.
    "token-NaN": "NaN", "token-Infinity": "Infinity", "token-minus-Infinity": "-Infinity",
    "text-nan": '"nan"', "text-inf": '"inf"', "text-minus-inf": '"-inf"', "text-infinity": '"Infinity"',
    "overflow-1e999": "1e999", "text-1e999": '"1e999"',
    "true": "true", "false": "false",
    "below-0": "-1", "just-below-0": "-0.5", "above-5": "6", "just-above-5": "5.5", "text-above-5": '"40"',
}
F41_A_LEVEL = {"0": ("0", 0.0), "0.0": ("0.0", 0.0), "1": ("1", 1.0), "3.5": ("3.5", 3.5), "text-3.5": ('"3.5"', 3.5),
               "5": ("5", 5.0), "5.0": ("5.0", 5.0), "null": ("null", None)}
F41_MARK = '"@@F41@@"'


def _f41_write(folder: Path, name: str, doc, token: str) -> Path:
    """`doc` 안의 자리표(`"@@F41@@"`)를 JSON 글자 `token` 으로 바꿔 쓴다 — `NaN` 같은 맨 글자를 그대로 적으려고."""
    text = json.dumps(doc, ensure_ascii=False)
    if text.count(F41_MARK) != 1:
        pytest.fail("전제 깨짐: 자리표가 한 번 있어야 합니다 (%d번)" % text.count(F41_MARK))
    path = folder / name
    path.write_text(text.replace(F41_MARK, token), encoding="utf-8")
    return path


def _f41_h03_topology(folder: Path, token: str) -> Path:
    """F20 의 모양(전부 관측 엣지 · 표적으로 들어가는 제어 쓰기 근거 없음)에서 외부 진입점 OUT 의 레벨만 바꾼다.
    OUT 이 5 면 H03 이 발화한다(P1). 레벨이 미상(null)이면 H03 은 보류다."""
    path = _f18_topology(folder, [("ENG", "T", {"grants": ["network"]}), ("OUT", "A"), ("A", "T", {"grants": ["network"]})],
                         entries=("ENG", "OUT"), levels={"ENG": 3.0, "OUT": 5.0}, name="f41-h03.json")
    doc = json.loads(path.read_text(encoding="utf-8"))
    [out] = [n for n in doc["nodes"] if n["node_id"] == "OUT"]
    out["purdue_level"] = "@@F41@@"
    return _f41_write(folder, "f41-h03.json", doc, token)


def _f41_level_files(folder: Path, token: str) -> dict:
    """같은 값을 Purdue 레벨을 읽는 세 파일(토폴로지 노드 · 사이트 프로파일 구역 · 구역 선언 규칙)에 적는다."""
    from otai.site import load_site
    from otai.topology import load_topology
    from otai.zonemap import load_zonemap
    topo, site, zones = support.load_body(TOPOLOGY), support.load_body(support.SITE), support.load_body(ZONEMAP)
    topo["nodes"][0]["purdue_level"] = site["zones"][0]["purdue_level"] = zones["zones"][0]["purdue_level"] = "@@F41@@"
    return {"topology": (load_topology, _f41_write(folder, "f41-topology.json", topo, token)),
            "site": (load_site, _f41_write(folder, "f41-site.json", site, token)),
            "zonemap": (load_zonemap, _f41_write(folder, "f41-zones.json", zones, token))}


def _f41_refused(exc, file_name: str) -> bool:
    """한 줄로 나가는 거부인가 — `InputError`(값이 틀렸다) 또는 `UnsafeInput`(JSON 이 아니다) 이고 파일을 말한다."""
    from otai.safeio import InputError, UnsafeInput
    return isinstance(exc, (InputError, UnsafeInput)) and file_name in str(exc)


@pytest.mark.parametrize("value", sorted(F41_NOT_A_LEVEL))
def test_f41_h03_is_not_switched_off_by_a_level_that_is_not_a_purdue_level(tmp_path, value):
    """외부 진입점의 레벨에 Purdue 레벨이 아닌 값을 적은 토폴로지는 **읽히지 않는다** — 읽히면 그 값이 '4 이상인가' 에
    답한다: NaN · `-inf` · `true`(1.0) · `-1` 은 '아니오' 라서 진입점이 내부가 되고 H03 이 발화도 보류도 아닌 채 사라졌다
    (같은 파일에 5 를 적으면 H03 발화 · P1). `inf` · `6` 은 '외부' 로 읽혀 지금도 H03 이 서지만 레벨이 아닌 것은 같다."""
    from otai.topology import load_topology
    path = _f41_h03_topology(tmp_path, F41_NOT_A_LEVEL[value])
    seen = None
    try:
        topo = load_topology(path)
    except Exception as exc:                                    # noqa: BLE001
        exc_seen = exc
    else:
        exc_seen, item = None, _f18_item(topo)
        seen = (topo.nodes["OUT"].purdue_level, item.bucket, _f18_rules(item))
    assert _f41_refused(exc_seen, "f41-h03.json"), (seen, exc_seen)


@pytest.mark.parametrize("token,rules", [("5", (["H03"], ["H02"])), ("4", (["H03"], ["H02"])), ("null", ([], ["H02", "H03"])),
                                         ("3", ([], ["H02"]))], ids=["L5", "L4", "level-unknown", "L3"])
def test_f41_control_the_same_file_with_a_real_level_decides_h03(tmp_path, token, rules):
    """대조군: 같은 파일에 진짜 레벨을 적으면 H03 이 그 레벨대로 선다 — 4 이상은 발화, 미상은 보류, 3 은 내부."""
    from otai.topology import load_topology
    assert _f18_rules(_f18_item(load_topology(_f41_h03_topology(tmp_path, token)))) == rules


@pytest.mark.parametrize("reader", ["topology", "site", "zonemap"])
@pytest.mark.parametrize("value", sorted(F41_NOT_A_LEVEL))
def test_f41_every_reader_of_a_purdue_level_refuses_what_is_not_a_level(tmp_path, reader, value):
    """Purdue 레벨을 읽는 세 곳이 같은 값을 같은 모양(파일을 말하는 한 줄 거부)으로 돌려보낸다 — 불리언 · 유한하지 않은 값 ·
    0 ~ 5 밖의 숫자. 한 파일은 막고 다른 파일은 받으면 같은 실수가 다른 문으로 들어온다(F1 과 같은 이유)."""
    load, path = _f41_level_files(tmp_path, F41_NOT_A_LEVEL[value])[reader]
    exc = _o9b_rejection(load, path)
    assert _f41_refused(exc, path.name), (reader, value, exc)


@pytest.mark.parametrize("reader", ["topology", "site", "zonemap"])
@pytest.mark.parametrize("value", sorted(F41_A_LEVEL))
def test_f41_control_real_levels_are_still_read(tmp_path, reader, value):
    """대조군: 0 · 3.5 · 5 · 숫자로 읽히는 글자 "3.5" · null(미상)은 전처럼 읽힌다 — **0 은 미상이 아니라 레벨 0 이다.**"""
    token, want = F41_A_LEVEL[value]
    load, path = _f41_level_files(tmp_path, token)[reader]
    loaded = load(path)
    first = support.load_body(TOPOLOGY)["nodes"][0]["node_id"]
    got = {"topology": lambda: loaded.nodes[first], "site": lambda: loaded.zones[0], "zonemap": lambda: loaded.rules[0]}[reader]()
    assert got.purdue_level == want and type(got.purdue_level) is type(want)


F41_NOT_A_PORT = {"true": "true", "fraction": "502.5", "text-inf": '"inf"'}


def _f41_site_port(folder: Path, token: str) -> Path:
    site = support.load_body(support.SITE)
    site["conduits"][0]["port"] = "@@F41@@"
    return _f41_write(folder, "f41-port.json", site, token)


@pytest.mark.parametrize("value", sorted(F41_NOT_A_PORT))
def test_f41_a_port_that_is_not_a_whole_number_is_refused(tmp_path, value):
    """정수 칸(사이트 프로파일 연결의 port)도 같다 — `true` 는 1 이, `502.5` 는 말없이 502 가 됐다. 거부의 문장은 '정수' 라고 말한다."""
    from otai.site import load_site
    exc = _o9b_rejection(load_site, _f41_site_port(tmp_path, F41_NOT_A_PORT[value]))
    assert _f41_refused(exc, "f41-port.json") and "정수여야 합니다" in str(exc), (value, exc)


@pytest.mark.parametrize("token", ["NaN", "1e999", '"502.5"', '"https"'], ids=["token-NaN", "overflow-1e999", "text-fraction", "text"])
def test_f41_control_ports_that_were_already_refused(tmp_path, token):
    """대조군: `int()` 가 읽지 못하는 값은 전부터 거부였다(O9b) — 고친 뒤에도 그렇다."""
    from otai.site import load_site
    assert _f41_refused(_o9b_rejection(load_site, _f41_site_port(tmp_path, token)), "f41-port.json")


@pytest.mark.parametrize("token,want", [("502", 502), ('"502"', 502), ("502.0", 502), ("null", None)])
def test_f41_control_whole_number_ports_are_still_read(tmp_path, token, want):
    """대조군: 정수 · 정수로 읽히는 글자 · 502.0 · null 은 전처럼 읽힌다."""
    from otai.site import load_site
    port = load_site(_f41_site_port(tmp_path, token)).conduits[0].port
    assert port == want and type(port) is type(want)


@pytest.mark.parametrize("token", ["NaN", "Infinity", "-Infinity"])
def test_f41_no_json_reader_accepts_the_nan_and_infinity_tokens(sandbox, token):
    """`NaN` · `Infinity` 는 JSON 이 아니다 — `safeio` 를 거치는 파일은 어느 칸에 있든 받지 않는다(자산 파일의 주소 칸으로 본다).
    명령줄은 파일을 말하는 한 줄 · 종료 코드 1 이다."""
    from otai.safeio import UnsafeInput, bounded_json_loads
    doc = support.load_body(asset_path(FW48))
    doc["network"]["addresses"] = [{"ip": "10.0.0.5", "vlan": "@@F41@@"}]
    _f41_write(sandbox, "f41-asset.json", doc, token)
    exc = _o9b_rejection(bounded_json_loads, '{"a": [1, %s]}' % token, name="f41.json")
    assert isinstance(exc, UnsafeInput) and exc.member == "f41.json" and token.lstrip("-") in str(exc), exc
    rc, out, lines = _o9_one_line(sandbox, lambda sb: ["decide", "--asset", "f41-asset.json", "--advisory", A1,
                                                       "--as-of", AS_OF, "--data", "empty"])
    assert rc == 1 and out == "" and len(lines) == 1 and "f41-asset.json" in lines[0], (rc, lines[-3:])


def test_f41_control_ordinary_numbers_and_the_word_nan_in_text_are_still_read():
    """대조군: 보통 숫자와, 글자 안의 NaN · Infinity 는 그대로 읽힌다."""
    from otai.safeio import bounded_json_loads
    assert bounded_json_loads('{"a": [1, -2.5, 1e3, "NaN", "Infinity"], "NaN": null}') == \
        {"a": [1, -2.5, 1000.0, "NaN", "Infinity"], "NaN": None}


def test_f41_a_level_that_is_not_a_level_is_one_line_and_exit_code_1(sandbox):
    """실제 프로세스: 레벨에 `true` 를 적은 토폴로지 · 6 을 적은 사이트 프로파일 — 표준 오류 한 줄 · 종료 코드 1 · 파일과 칸."""
    cases = [(_o9b_paths(_o9b_topology(sandbox, "f41-true.json", lambda d: d["nodes"][0].__setitem__("purdue_level", True))),
              ("purdue_level", "숫자여야 합니다", "True", "f41-true.json")),
             (["topology", "--assets", "fixtures/assets", "--as-of", AS_OF, "--out", "out/f41.json", "--site",
               _o9b_site(sandbox, "f41-six.json", lambda d: d["zones"][0].__setitem__("purdue_level", 6))],
              ("purdue_level", "0 이상 5 이하여야 합니다", "6", "f41-six.json"))]
    wrong = []
    for argv, wants in cases:
        rc, out, lines = _o9_one_line(sandbox, lambda sb: argv)
        if rc != 1 or out != "" or len(lines) != 1 or [w for w in wants if w not in lines[0]]:
            wrong.append((rc, lines[-2:]))
    assert wrong == []


# 구역 선언 — '적지 않았다' 와 '0 · false 라고 적었다'
def _f41_apply(tmp_path: Path, rules, nodes):
    """구역 선언을 파일로 써서 읽고(`load_zonemap`) 토폴로지 문서에 적용한 뒤, 그 문서를 다시 파일로 써서 토폴로지로 읽는다 —
    `capture --zones` · `zeek --zones` 가 하는 일 그대로다. 돌려주는 것: (적용 결과, 적용한 문서, 읽은 토폴로지)."""
    from otai.topology import load_topology
    from otai.zonemap import apply_zonemap, load_zonemap
    (tmp_path / "f41-rules.json").write_text(json.dumps({"zones": rules}, ensure_ascii=False), encoding="utf-8")
    doc = {"nodes": [dict(n) for n in nodes], "edges": [], "provenance": {"source": "test"}}
    res = apply_zonemap(doc, load_zonemap(tmp_path / "f41-rules.json"))
    (tmp_path / "f41-applied.json").write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    return res, doc, load_topology(tmp_path / "f41-applied.json")


def _f41_fresh(node_id="10.0.0.5", **kw):
    """캡처 · Zeek 이 만드는 노드의 모양 — 레벨과 구역이 비어 있다."""
    return {"node_id": node_id, "label": node_id, "node_type": "", "purdue_level": None, "zone": None, **kw}


def test_f41_a_zone_declared_critical_makes_its_nodes_critical(tmp_path):
    """구역 선언에 `is_critical: true` 를 적으면 그 노드는 토폴로지를 읽은 뒤에도 안전 중요 자산이다. 고치기 전: 노드에
    `is_critical` 키로 적었고 로더는 `safety_criticality` 만 읽어 — 선언이 말없이 사라졌다(H02 의 전제 '아니오')."""
    res, doc, topo = _f41_apply(tmp_path, [{"node_id": "10.0.0.5", "zone": "cell", "purdue_level": 1, "is_critical": True}],
                                [_f41_fresh()])
    assert topo.nodes["10.0.0.5"].is_critical is True and topo.nodes["10.0.0.5"].safety_criticality == "high"
    assert [n.node_id for n in topo.critical_nodes()] == ["10.0.0.5"]
    assert doc["nodes"][0]["evidence"]["declared_fields"] == ["zone", "purdue_level", "is_critical"] and res.declared == 1


def test_f41_a_zone_declared_not_critical_is_written_down_as_low(tmp_path):
    """`is_critical: false` 도 선언이다 — 노드에 "low" 로 남는다(사이트 프로파일과 같은 값). 적지 않은 것과 다르다."""
    res, doc, topo = _f41_apply(tmp_path, [{"node_id": "10.0.0.5", "is_critical": False}], [_f41_fresh()])
    assert topo.nodes["10.0.0.5"].safety_criticality == "low" and topo.nodes["10.0.0.5"].is_critical is False
    assert doc["nodes"][0]["evidence"]["declared_fields"] == ["is_critical"] and res.declared == 1


def test_f41_control_a_zone_that_does_not_mention_criticality_leaves_it_unknown(tmp_path):
    """대조군: `is_critical` 을 적지 않은 규칙은 안전 중요도를 채우지 않는다 — 미상(None)으로 남는다("low" 로 굳히지 않는다)."""
    res, doc, topo = _f41_apply(tmp_path, [{"node_id": "10.0.0.5", "zone": "cell", "purdue_level": 1}], [_f41_fresh()])
    assert "safety_criticality" not in doc["nodes"][0] and "is_critical" not in doc["nodes"][0]
    assert topo.nodes["10.0.0.5"].safety_criticality is None
    assert doc["nodes"][0]["evidence"]["declared_fields"] == ["zone", "purdue_level"]


def test_f41_a_declared_level_0_is_a_level(tmp_path):
    """`purdue_level: 0`(물리 공정)은 선언이다. 고치기 전: `0 in (None, False, "")` 가 참이라 적지 않은 것으로 버렸다 —
    노드는 레벨 미상으로 남았다."""
    res, doc, topo = _f41_apply(tmp_path, [{"node_id": "10.0.0.5", "zone": "press", "purdue_level": 0}], [_f41_fresh()])
    level = topo.nodes["10.0.0.5"].purdue_level
    assert level == 0.0 and level is not None and doc["nodes"][0]["evidence"]["declared_fields"] == ["zone", "purdue_level"]


def test_f41_a_level_0_the_node_already_has_is_not_overwritten(tmp_path):
    """이미 아는 값은 덮지 않는다 — 레벨 0 도 아는 값이다. 고치기 전: 0 을 '비어 있다' 로 보고 선언한 3 으로 덮었다."""
    res, doc, topo = _f41_apply(tmp_path, [{"node_id": "10.0.0.5", "zone": "ops", "purdue_level": 3}],
                                [_f41_fresh(purdue_level=0.0)])
    assert topo.nodes["10.0.0.5"].purdue_level == 0.0 and doc["nodes"][0]["evidence"]["declared_fields"] == ["zone"]


def test_f41_control_what_the_node_already_knows_is_kept_and_blanks_are_filled(tmp_path):
    """대조군: 이미 적힌 구역 · 레벨 · 종류는 그대로 두고, 빈 칸만 채운다. 진입점은 `true` 만 선언이다."""
    rule = {"cidr": "10.0.0.0/24", "zone": "선언", "purdue_level": 2, "is_entry_point": True, "node_type": "plc"}
    known = _f41_fresh("10.0.0.5", zone="원래", purdue_level=1.0, safety_criticality="low", node_type="hmi")
    res, doc, topo = _f41_apply(tmp_path, [rule], [known, _f41_fresh("10.0.0.6")])
    a, b = topo.nodes["10.0.0.5"], topo.nodes["10.0.0.6"]
    assert (a.zone, a.purdue_level, a.safety_criticality, a.node_type, a.is_entry_point) == ("원래", 1.0, "low", "hmi", True)
    assert (b.zone, b.purdue_level, b.node_type, b.is_entry_point) == ("선언", 2.0, "plc", True)
    assert doc["nodes"][0]["evidence"]["declared_fields"] == ["is_entry_point"] and res.declared == 2


def test_f41_control_a_blank_template_row_declares_nothing(tmp_path):
    """대조군: `--zones-template` 이 내보내는 빈 줄(zone "" · purdue_level null · is_entry_point false)은 아무것도 선언하지
    않는다 — 그 노드는 '규칙에 안 걸린 노드' 로 남고 증거에 선언이 적히지 않는다."""
    from otai.zonemap import template
    [row] = template({"nodes": [_f41_fresh()]})["zones"]
    if (row["zone"], row["purdue_level"], row["is_entry_point"]) != ("", None, False):
        pytest.fail("전제 깨짐: 서식의 빈 줄이 달라졌습니다 %r" % (row,))
    res, doc, topo = _f41_apply(tmp_path, [row], [_f41_fresh()])
    assert res.declared == 0 and res.untouched == ["10.0.0.5"] and "evidence" not in doc["nodes"][0]
    assert topo.nodes["10.0.0.5"].purdue_level is None and topo.nodes["10.0.0.5"].is_entry_point is False


def test_f41_a_criticality_the_node_already_has_is_not_overwritten(tmp_path):
    """이미 안전 중요도가 적힌 노드는 구역이 '안전 중요' 라고 선언해도 그대로다 — 아는 값을 덮지 않고, 채웠다고 적지도 않는다.
    고치기 전: 노드의 `safety_criticality` 를 보지 않고 `is_critical` 키를 따로 적어, 한 노드에 두 값이 어긋난 채 남았다."""
    res, doc, topo = _f41_apply(tmp_path, [{"node_id": "10.0.0.5", "zone": "cell", "is_critical": True}],
                                [_f41_fresh(safety_criticality="low")])
    assert "is_critical" not in doc["nodes"][0] and doc["nodes"][0]["evidence"]["declared_fields"] == ["zone"]
    assert topo.nodes["10.0.0.5"].safety_criticality == "low"


# 토폴로지 파일에 이미 적힌 `is_critical` — 고치기 전의 `--zones` 가 쓴 모양이고, 저장소의 4SICS 토폴로지가 그렇다
def _f41_topology_with(tmp_path: Path, **node_keys):
    from otai.topology import load_topology
    doc = {"nodes": [{"node_id": "n1", "label": "n1", "purdue_level": 1, "zone": "z", **node_keys}], "edges": []}
    (tmp_path / "f41-node.json").write_text(json.dumps(doc), encoding="utf-8")
    return load_topology, tmp_path / "f41-node.json"


def test_f41_a_topology_that_says_is_critical_is_read_as_critical(tmp_path, sandbox):
    """노드에 `is_critical: true` 가 적힌 토폴로지 파일(고치기 전의 `--zones` 가 쓴 모양)도 안전 중요로 읽는다 — 저장소의
    4SICS 토폴로지가 그 모양이고, 구역 선언이 '안전 중요' 라고 한 제어망 세 대가 전부 비중요로 읽히고 있었다."""
    from otai.topology import load_topology
    load, path = _f41_topology_with(tmp_path, is_critical=True)
    old_spelling = load(path)
    assert old_spelling.nodes["n1"].safety_criticality == "high"
    # 읽은 값이 바뀌므로 토폴로지의 지문도 바뀐다 — 같은 지문에 다른 등급이 나오지 않는다 (판을 올리지 않는 근거)
    assert old_spelling.sha256 == load(_f41_topology_with(tmp_path, safety_criticality="high")[1]).sha256
    assert old_spelling.sha256 != load(_f41_topology_with(tmp_path)[1]).sha256
    load, path = _f41_topology_with(tmp_path, is_critical=False)
    assert load(path).nodes["n1"].safety_criticality == "low"
    lab = load_topology(sandbox / "fixtures/topology/4sics-geeklounge-2015.json")
    declared = sorted(n["node_id"] for n in support.load_body("fixtures/topology/4sics-geeklounge-2015.json")["nodes"]
                      if n.get("is_critical") is True)
    assert declared == ["10.10.10.10", "10.10.10.20", "10.10.10.30"]
    assert sorted(n.node_id for n in lab.nodes.values() if n.is_critical) == declared


@pytest.mark.parametrize("flag,level", [(True, "low"), (True, "medium"), (False, "high")])
def test_f41_a_node_whose_two_criticality_fields_disagree_is_refused(tmp_path, flag, level):
    """`is_critical` 과 `safety_criticality` 가 서로 어긋나면 어느 쪽이 맞는지 짐작하지 않는다 — 파일과 노드를 말하고 멈춘다."""
    from otai.safeio import InputError
    exc = _o9b_rejection(*_f41_topology_with(tmp_path, is_critical=flag, safety_criticality=level))
    assert isinstance(exc, InputError) and "n1" in str(exc) and "f41-node.json" in str(exc), exc


@pytest.mark.parametrize("keys,want", [({}, None), ({"safety_criticality": "high"}, "high"), ({"safety_criticality": "low"}, "low"),
                                       ({"is_critical": True, "safety_criticality": "high"}, "high"),
                                       ({"is_critical": False, "safety_criticality": "medium"}, "medium")],
                         ids=["neither", "high", "low", "both-agree-high", "false-and-medium"])
def test_f41_control_safety_criticality_is_read_as_before(tmp_path, keys, want):
    """대조군: `safety_criticality` 만 적은 파일은 전처럼 읽히고, 아무것도 안 적으면 미상(None)이다. 두 칸이 맞으면 받는다."""
    load, path = _f41_topology_with(tmp_path, **keys)
    assert load(path).nodes["n1"].safety_criticality == want


@pytest.mark.parametrize("value", ["true", 1, None], ids=["str-true", "int-1", "null"])
def test_f41_is_critical_on_a_node_must_be_a_json_boolean(tmp_path, value):
    """노드의 `is_critical` 도 F1 의 규칙으로 읽는다 — JSON 불리언만. 고치기 전에는 읽지 않는 키라 무엇이든 지나갔다."""
    from otai.safeio import InputError
    exc = _o9b_rejection(*_f41_topology_with(tmp_path, is_critical=value))
    assert isinstance(exc, InputError) and "is_critical" in str(exc) and "f41-node.json" in str(exc), exc


# 끝까지 — `zeek --zones` · `capture --zones` 가 쓴 토폴로지로 `queue` 를 돌린다
F41_PLC, F41_EWS = "10.0.0.5", "10.0.0.9"


def _f41_pcap(path: Path) -> None:
    """패킷 하나짜리 pcap — 10.0.0.9 가 10.0.0.5 의 502(Modbus TCP)로 SYN 을 보냈다. 저장소에 캡처 견본이 없어 만든다."""
    import socket
    tcp = struct.pack("!HHIIBBHHH", 50000, 502, 1, 0, 5 << 4, 0x02, 8192, 0, 0)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0,
                     socket.inet_aton(F41_EWS), socket.inet_aton(F41_PLC))
    frame = bytes.fromhex("0a0000000005") + bytes.fromhex("0a0000000009") + b"\x08\x00" + ip + tcp
    path.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
                     + struct.pack("<IIII", 1757500000, 0, len(frame), len(frame)) + frame)


def _f41_observe(sandbox: Path, source: str, plc_rule: dict) -> dict:
    """관측(Zeek 로그 또는 캡처) + 구역 선언 → 명령이 쓴 토폴로지 문서. PLC 는 `plc_rule` 로, 접속한 쪽은 L4 진입점으로 선언한다."""
    zones = [{"node_id": F41_PLC, "zone": "제어망", "purdue_level": 1, **plc_rule},
             {"node_id": F41_EWS, "zone": "사무망", "purdue_level": 4, "is_entry_point": True}]
    (sandbox / "f41-zones.json").write_text(json.dumps({"zones": zones}, ensure_ascii=False), encoding="utf-8")
    if source == "zeek":
        (sandbox / "f41-logs").mkdir(exist_ok=True)
        (sandbox / "f41-logs" / "conn.log").write_text(json.dumps(
            {"ts": 1757500000.0, "id.orig_h": F41_EWS, "id.orig_p": 50000, "id.resp_h": F41_PLC, "id.resp_p": 502,
             "proto": "tcp", "service": "modbus"}) + "\n", encoding="utf-8")
        argv = ["zeek", "--logs", "f41-logs"]
    else:
        _f41_pcap(sandbox / "f41.pcap")
        argv = ["capture", "--file", "f41.pcap"]
    r = run_cli(*argv, "--zones", "f41-zones.json", "--out", "out/f41-observed.json", "--as-of", AS_OF)
    if r.rc != 0 or not (sandbox / "out/f41-observed.json").exists():
        pytest.fail("전제 깨짐: %s 가 토폴로지를 쓰지 못했습니다 (%s) %s" % (source, r.rc, r.err[-300:]))
    doc = json.loads((sandbox / "out/f41-observed.json").read_text(encoding="utf-8"))
    if sorted(n["node_id"] for n in doc["nodes"]) != [F41_PLC, F41_EWS] or len(doc["edges"]) != 1:
        pytest.fail("전제 깨짐: 관측에서 노드 둘 · 엣지 하나가 나와야 합니다 %r" % (doc["nodes"],))
    return doc


def _f41_queue(sandbox: Path, doc: dict, *, grants=None) -> dict:
    """그 토폴로지의 PLC 노드를 예시 자산 fw48 로 선언하고(`asset_id` — 관측에는 없어 사람이 적는 칸이다) `queue --json` 을 돌린다.
    `grants` 를 주면 관측된 엣지에 그 능력의 근거도 적는다(이것도 관측에는 없다)."""
    for n in doc["nodes"]:
        if n["node_id"] == F41_PLC:
            n["asset_id"] = FW48
    if grants:
        doc["edges"][0]["grants"] = list(grants)
    (sandbox / "f41-linked.json").write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    r = run_cli("queue", "--assets", asset_path(FW48), "--advisory", A1, "--topology", "f41-linked.json", "--as-of", AS_OF,
                "--data", "empty", "--json")
    if r.rc != 0:
        pytest.fail("전제 깨짐: queue 실패 (%s) %s" % (r.rc, r.err[-300:]))
    [item] = json.loads(r.out)
    return item


@pytest.mark.parametrize("source", ["zeek", "capture"])
def test_f41_a_device_declared_critical_with_zones_gets_h02(sandbox, source):
    """끝까지: 관측 → `--zones`(제어망을 안전 중요로 선언) → `queue`. 그 장비의 H02(무인증 원격 쓰기가 중요 자산에 도달)는
    **보류**다 — 확인하면 최소 P0. 관측된 엣지에 제어 쓰기 능력의 근거까지 적으면 **발화**해 P0 이다.
    고치기 전: 선언이 사라져 H02 의 전제가 '이 자산은 안전 중요 자산이 아닙니다' 였다 — 발화도 보류도 없이 P1."""
    doc = _f41_observe(sandbox, source, {"is_critical": True})
    [plc] = [n for n in doc["nodes"] if n["node_id"] == F41_PLC]
    held = _f41_queue(sandbox, json.loads(json.dumps(doc)))
    fired = _f41_queue(sandbox, json.loads(json.dumps(doc)), grants=["control_write"])
    assert plc.get("safety_criticality") == "high" and "is_critical" not in plc, plc
    assert [(p["rule_id"], p["missing"], p["floor_if_confirmed"]) for p in held["pending_escalations"]] == \
        [("H02", ["중요 자산 도달"], "P0")], held["pending_escalations"]
    assert "H02" in fired["fired_rules"] and fired["bucket"] == "P0", (fired["bucket"], fired["fired_rules"])


@pytest.mark.parametrize("source", ["zeek", "capture"])
@pytest.mark.parametrize("plc_rule", [{}, {"is_critical": False}], ids=["not-mentioned", "declared-not-critical"])
def test_f41_control_a_device_not_declared_critical_does_not_get_h02(sandbox, source, plc_rule):
    """대조군: 같은 흐름에서 안전 중요를 선언하지 않았거나 '아니다' 라고 선언하면 H02 는 서지도 보류되지도 않는다 —
    위 테스트의 H02 는 선언에서 온 것이다. (적지 않은 것을 '아니오' 로 읽는 것은 따로 올린 결함이다 — 이 과제는 바꾸지 않는다.)
    **`not-mentioned` 쪽은 지금의 동작을 적어 둔 것이다 — 알려진 결함 F55 를 고치면 그 두 매개변수가 실패한다. 그때 기대를
    '보류'(H02 가 pending 에 남는다)로 고쳐 쓴다. `declared-not-critical` 쪽은 그대로다.**"""
    item = _f41_queue(sandbox, _f41_observe(sandbox, source, plc_rule), grants=["control_write"])
    assert "H02" not in item["fired_rules"] and [p["rule_id"] for p in item["pending_escalations"]] == []
    assert item["fired_rules"] == ["H03"] and item["bucket"] == "P1"


def test_f41_an_edge_to_a_missing_node_with_a_numeric_id_is_one_line(tmp_path):
    """엣지가 없는 노드를 가리킬 때의 거부가 노드 id 가 숫자여도 한 줄이다 — 고치기 전: 글자와 숫자가 섞이면 정렬에서
    `TypeError`(추적 출력), 숫자뿐이면 이어 붙이다 `TypeError` 였다."""
    from otai.safeio import InputError
    from otai.topology import load_topology
    doc = {"nodes": [{"node_id": "a", "label": "a"}],
           "edges": [{"src": "a", "dst": 7, "status": "observed"}, {"src": "a", "dst": "ghost", "status": "observed"}]}
    (tmp_path / "f41-ids.json").write_text(json.dumps(doc), encoding="utf-8")
    exc = _o9b_rejection(load_topology, tmp_path / "f41-ids.json")
    assert isinstance(exc, InputError) and "7" in str(exc) and "ghost" in str(exc) and "f41-ids.json" in str(exc), repr(exc)


# ── F42 · 기준 시점을 여러 표기로 받아 글자로 견줬다 — `20260911` 은 다음 날 KEV 를 들이고 `" 2026-09-11"` 은 당일 KEV 를 뺐다
# 고치기 전에 **받아 주던** 표기들. 전부 2026-09-11 을 뜻하지만 `2026-09-11` 이 아니다.
F42_ACCEPTED_BEFORE = {"compact": "20260911", "leading-space": " 2026-09-11", "trailing-space": "2026-09-11 ",
                       "datetime": "2026-09-11T00:00:00Z", "iso-week": "2026-W37-5"}
# 고치기 전에도 거부되던 것들 — 대조군
F42_REFUSED_BEFORE = {"word": "banana", "no-zero-padding": "2026-9-11", "slashes": "2026/09/11", "day-first": "11-09-2026",
                      "no-such-day": "2026-02-30", "empty": ""}
F42_SAYS = "as_of 를 날짜로 읽을 수 없습니다"


def _f42_queue(sandbox: Path, as_of: str, kev_added: str):
    """`queue` 를 실제 프로세스로 — fw48 · A1 · CVE-2025-15080 을 `kev_added` 날 등재한 합성 KEV. 돌려주는 것: (종료 코드, 표준 출력, 표준 오류 줄들)."""
    kev = support.kev_file(sandbox / ("k-" + kev_added), [("CVE-2025-15080", kev_added)])
    rc, out, err = _o9_process(sandbox, "queue", "--assets", asset_path(FW48), "--advisory", A1, "--lens", "default",
                               "--data", "empty", "--kev", kev, "--as-of", as_of)
    return rc, out, [ln for ln in err.splitlines() if ln.strip()]


def test_f42_control_the_canonical_as_of_sees_the_same_day_kev_and_not_the_next_day(sandbox):
    """대조군: `2026-09-11` 로는 당일 등재된 KEV 가 보이고 다음 날 등재된 KEV 는 보이지 않는다 (F2). 아래 두 테스트의 기준이다."""
    same_day, next_day = _f42_queue(sandbox, AS_OF, "2026-09-11"), _f42_queue(sandbox, AS_OF, "2026-09-12")
    assert same_day[0] == 0 and "KEV: CVE-2025-15080" in same_day[1]
    assert next_day[0] == 0 and "KEV: CVE-2025-15080" not in next_day[1]


@pytest.mark.parametrize("spelling", sorted(F42_ACCEPTED_BEFORE))
def test_f42_queue_refuses_an_as_of_that_is_not_written_as_a_plain_date(sandbox, spelling):
    """`2026-09-11` 모양이 아닌 기준 시점은 판정하지 않고 한 줄로 돌려보낸다 — 표준 오류 한 줄 · 종료 코드 1 · 표준 출력 빈칸.
    고치기 전: 전부 종료 코드 0 으로 판정했고, 날짜를 글자로 견주는 자리(KEV)에서 순서가 틀렸다 — `20260911` 은 **다음 날**
    등재된 KEV 를 판정에 넣었고(F2 가 막으려던 것), 앞에 공백이 붙으면 **당일** 등재된 KEV 가 빠졌다(H01 이 꺼지는 쪽)."""
    as_of = F42_ACCEPTED_BEFORE[spelling]
    rc, out, lines = _f42_queue(sandbox, as_of, "2026-09-12")
    leaked = "KEV: CVE-2025-15080" in out                        # 다음 날 등재된 KEV 가 들어갔는가
    dropped = "KEV: CVE-2025-15080" not in _f42_queue(sandbox, as_of, "2026-09-11")[1]     # 당일 등재된 KEV 가 빠졌는가
    assert rc == 1 and out == "" and len(lines) == 1 and F42_SAYS in lines[0] and repr(as_of) in lines[0], \
        (rc, {"next-day KEV used": leaked, "same-day KEV missing": dropped}, lines[-2:])


@pytest.mark.parametrize("spelling", sorted(F42_REFUSED_BEFORE))
def test_f42_control_spellings_that_were_already_refused(sandbox, spelling):
    """대조군: 날짜로 읽히지 않는 글자는 전부터 한 줄로 거부였다(O9b) — 같은 문장이다."""
    as_of = F42_REFUSED_BEFORE[spelling]
    rc, out, lines = _f42_queue(sandbox, as_of, "2026-09-12")
    assert rc == 1 and out == "" and len(lines) == 1 and F42_SAYS in lines[0] and repr(as_of) in lines[0], (rc, lines[-2:])
    assert "2026-09-11 처럼 적어 주세요" in lines[0]


def _f42_commands_with_as_of():
    """`--as-of` 를 받는 모든 명령과, 그 명령을 부를 최소 인자. argparse 가 아는 것에서 만든다 — 명령이 늘면 같이 는다."""
    import argparse
    from otai import cli
    parser = cli.build_parser()
    [subs] = [a for a in parser._actions if isinstance(a, argparse._SubParsersAction)]
    out = {}
    for name, sp in subs.choices.items():
        if not any(a.dest == "as_of" for a in sp._actions):
            continue
        argv = [name]
        for a in sp._actions:
            if a.dest == "as_of" or isinstance(a, argparse._HelpAction):
                continue
            if not a.option_strings:                              # 위치 인자 (policy 의 하위 명령)
                argv.append(str(a.choices[0]) if a.choices else "x")
            elif a.required:
                argv += [a.option_strings[0], str(a.choices[0]) if a.choices else "1" if a.type is int else "x"]
        out[name] = argv
    return out


def _f42_ran(monkeypatch, argv):
    """그 명령의 본체를 '불렸다' 만 적는 것으로 바꿔 끼우고 `cli.main` 을 부른다 — 서버 · 파일을 건드리지 않고 문만 본다.
    돌려주는 것: (본체가 불렸는가, 종료 코드나 그 자리에 적힌 문장)."""
    from otai import cli
    real, ran = cli.build_parser, []

    def stubbed():
        import argparse
        parser = real()
        [subs] = [a for a in parser._actions if isinstance(a, argparse._SubParsersAction)]
        for sp in subs.choices.values():
            sp.set_defaults(func=lambda args: ran.append(args.as_of) or 0)
        return parser

    monkeypatch.setattr(cli, "build_parser", stubbed)
    r = run_cli(*argv)
    return bool(ran), r.rc


def test_f42_control_every_command_runs_with_the_canonical_as_of(monkeypatch):
    """대조군: 같은 방법으로 `2026-09-11` 을 주면 명령마다 본체가 불린다 — 아래 테스트가 사용법 오류로 통과하는 것이 아니다."""
    commands = _f42_commands_with_as_of()
    if len(commands) < 15 or not {"queue", "paths", "web", "ask", "policy", "merge", "capture"} <= set(commands):
        pytest.fail("전제 깨짐: --as-of 를 받는 명령 목록이 달라졌습니다 %s" % sorted(commands))
    assert {name: _f42_ran(monkeypatch, argv + ["--as-of", AS_OF]) for name, argv in commands.items()} == \
        {name: (True, 0) for name in commands}


@pytest.mark.parametrize("spelling", ["compact", "leading-space", "datetime"])
def test_f42_every_command_refuses_the_same_spellings_before_it_does_anything(monkeypatch, spelling):
    """기준 시점은 `--as-of` 를 받는 **모든** 명령이 같은 문에서 읽는다 — 읽을 수 없으면 본체가 불리기 전에 한 줄로 멈춘다.
    고치기 전: 명령마다 따로 읽거나(`decide` · `queue`) 읽지 않았다(`paths` · `render` · `merge` · `web` …)."""
    as_of = F42_ACCEPTED_BEFORE[spelling]
    got = {name: _f42_ran(monkeypatch, argv + ["--as-of", as_of]) for name, argv in _f42_commands_with_as_of().items()}
    wrong = {name: g for name, g in got.items() if g[0] or F42_SAYS not in str(g[1]) or repr(as_of) not in str(g[1])}
    assert wrong == {}


def test_f42_paths_refuses_an_as_of_that_is_not_a_date(sandbox):
    """실제 프로세스: `paths --as-of banana` 도 한 줄 · 종료 코드 1 이다(알려진 결함 F33 의 한 갈래였다 — 날짜로 거르지 않고
    종료 코드 0 으로 지나갔다). `lineage` 의 기본값(9999-12-31)은 받는 모양이다."""
    rc, out, lines = _o9_one_line(sandbox, lambda sb: ["paths", "--topology", TOPOLOGY, "--target", "cell-press",
                                                       "--as-of", "banana", "--data", "empty"])
    assert rc == 1 and out == "" and len(lines) == 1 and F42_SAYS in lines[0] and "'banana'" in lines[0], (rc, lines[-2:])
    rc, out, err = _o9_process(sandbox, "lineage", "--asset", "a", "--store", "f42-lineage.db")
    assert rc == 0 and "계보 (as_of 9999-12-31)" in out, (rc, err[-300:])


def test_f42_the_engine_reads_as_of_with_the_same_parser(sandbox):
    """명령줄을 거치지 않는 길(스크립트 · `ask` · 웹)도 같다 — 판정(`decide_applicability`) · KEV 거르기(`kev_at`) ·
    권고문 거르기(`known_at` · `visible_at`)가 같은 함수로 읽고 같은 문장으로 거부한다. KEV 가 없어도(None) 먼저 읽는다."""
    from otai.applicability import decide_applicability
    from otai.csaf import load_advisory
    from otai.kev import load_kev
    from otai.model import load_asset
    from otai.safeio import InputError
    from otai.timeline import kev_at, known_at, visible_at
    asset, adv, kev = load_asset(sandbox / asset_path(FW48)), load_advisory(sandbox / A1), load_kev(sandbox / KEV)
    calls = {"decide": lambda v: decide_applicability(asset, adv, as_of=v), "kev_at": lambda v: kev_at(kev, v),
             "kev_at-without-kev": lambda v: kev_at(None, v), "known_at": lambda v: known_at(adv, v),
             "visible_at": lambda v: visible_at([adv], [None], v)}
    wrong = []
    for name, call in calls.items():
        for value in [*F42_ACCEPTED_BEFORE.values(), "banana", "", None, 20260911]:
            exc = _o9b_rejection(call, value)
            if not isinstance(exc, InputError) or F42_SAYS not in str(exc) or repr(value) not in str(exc):
                wrong.append((name, value, repr(exc)[:80]))
    assert wrong == []


def test_f42_control_the_engine_reads_the_canonical_as_of(sandbox):
    """대조군: 같은 다섯 곳이 `2026-09-11` 은 읽는다. 지문에 들어가는 글자는 준 그대로다."""
    from otai.applicability import decide_applicability
    from otai.csaf import load_advisory
    from otai.kev import load_kev
    from otai.model import load_asset
    from otai.timeline import kev_at, known_at, visible_at
    asset, adv, kev = load_asset(sandbox / asset_path(FW48)), load_advisory(sandbox / A1), load_kev(sandbox / KEV)
    assert decide_applicability(asset, adv, as_of=AS_OF).as_of == AS_OF and kev_at(None, AS_OF) is None
    assert kev_at(kev, AS_OF) is not None and known_at(adv, AS_OF).existed is Tri.TRUE
    assert len(visible_at([adv], [None], AS_OF)) == 1


# KEV 의 등재일 — 날짜로 견준다
def _f42_catalog(dates: dict):
    """코드로 만든 KEV — {CVE: dateAdded}. 파일을 거치지 않으므로 읽을 수 없는 등재일도 들 수 있다."""
    from otai.kev import KevCatalog, KevEntry
    return KevCatalog("test", "", "0" * 64, "test.json",
                      {cve: KevEntry(cve, "v", "p", "n", added, None, None) for cve, added in dates.items()})


def test_f42_control_kev_at_keeps_what_was_listed_by_that_day():
    """대조군: 등재일이 그날이거나 그 전이면 남고(시각이 붙어 있어도 적힌 날로 본다), 다음 날이면 빠지고, 비어 있으면 남는다."""
    from otai.timeline import kev_at
    cat = _f42_catalog({"same-day": "2026-09-11", "same-day-late": "2026-09-11T23:59:59Z", "day-before": "2026-09-10",
                        "next-day": "2026-09-12", "next-day-midnight": "2026-09-12T00:00:00Z", "blank": ""})
    assert sorted(kev_at(cat, AS_OF).entries) == ["blank", "day-before", "same-day", "same-day-late"]


def test_f42_kev_at_does_not_drop_an_entry_whose_date_it_cannot_read():
    """등재일을 읽을 수 없는 항목은 '그 뒤에 등재됐다' 가 아니라 모르는 것이다 — 남긴다(배제는 '아니오' 일 때만).
    고치기 전: 글자로 견줘서 `"soon"` · `"9/12/2026"` 은 빠졌다 — H01 의 전제가 말없이 사라지는 쪽이다."""
    from otai.timeline import kev_at
    cat = _f42_catalog({"word": "soon", "us-style": "9/12/2026", "compact-next-day": "20260912", "next-day": "2026-09-12"})
    assert sorted(kev_at(cat, AS_OF).entries) == ["compact-next-day", "us-style", "word"]


F42_BAD_DATE_ADDED = {"word": "soon", "compact": "20260912", "no-zero-padding": "2026-9-12", "leading-space": " 2026-09-12",
                      "number": 20260912, "no-such-day": "2026-02-30"}


@pytest.mark.parametrize("value", sorted(F42_BAD_DATE_ADDED))
def test_f42_a_kev_file_with_a_date_that_cannot_be_read_is_refused(sandbox, value):
    """KEV 파일의 `dateAdded` 가 날짜가 아니면 읽을 때 멈춘다(오타는 오류) — 어느 항목의 어떤 값인지와 파일을 말한다.
    고치기 전: 그대로 읽어 글자로 견줬다 — 그 항목이 판정에 들어갈지 빠질지가 글자 순서에 달렸다."""
    from otai.kev import load_kev
    from otai.safeio import InputError
    path = support.kev_file(sandbox / "k-bad", [("CVE-2025-15080", F42_BAD_DATE_ADDED[value])])
    exc = _o9b_rejection(load_kev, path)
    assert isinstance(exc, InputError) and "CVE-2025-15080" in str(exc) and "dateAdded" in str(exc) \
        and repr(F42_BAD_DATE_ADDED[value]) in str(exc) and path.name in str(exc), repr(exc)


def test_f42_a_kev_file_with_a_date_that_cannot_be_read_is_one_line(sandbox):
    """실제 프로세스: 그 KEV 로 `queue` 를 돌리면 표준 오류 한 줄 · 종료 코드 1 이다."""
    kev = support.kev_file(sandbox / "k-bad", [("CVE-2025-15080", "soon")])
    rc, out, lines = _o9_one_line(sandbox, lambda sb: [*QUEUE_FW48, "--kev", kev])
    assert rc == 1 and out == "" and len(lines) == 1 and "dateAdded" in lines[0] and "'soon'" in lines[0], (rc, lines[-2:])


@pytest.mark.parametrize("added", ["2026-09-12", "2026-09-12T00:00:00Z", "", None], ids=["date", "datetime", "blank", "null"])
def test_f42_control_kev_files_with_a_readable_or_blank_date_load(sandbox, added):
    """대조군: 날짜 · 시각이 붙은 날짜는 읽히고, 빈칸 · null 은 등재일 미상으로 읽힌다(기준 시점과 무관하게 남는다).
    커밋된 KEV 스냅샷도 그대로 읽힌다."""
    from otai.kev import load_kev
    from otai.timeline import kev_at
    cat = load_kev(support.kev_file(sandbox / "k-ok", [("CVE-2025-15080", added)]))
    assert (cat.entries["CVE-2025-15080"].date_added or "") == (added or "")
    assert ("CVE-2025-15080" in kev_at(cat, AS_OF).entries) is (not added)
    assert len(load_kev(sandbox / KEV).entries) > 1000


# 권고문의 날짜 — 날짜로 견준다
def _f42_advisory(initial, current=None):
    from types import SimpleNamespace
    return SimpleNamespace(initial_release_date=initial, current_release_date=current)


@pytest.mark.parametrize("initial", ["soon", "20260912", "9/12/2026", "2026-9-1"])
def test_f42_an_advisory_whose_first_date_cannot_be_read_is_not_decided_by_letter_order(initial):
    """권고문이 처음 나온 날짜를 읽을 수 없으면 '그때 있었나' 는 모름이다 — 판정에 남고(`usable`), 두 시점 비교는 하지 않는다.
    고치기 전: 글자로 견줘 `"soon"` 은 '아직 나오지 않은 문서'(빠진다), `"20260912"` 는 '이미 있던 문서' 였다."""
    from otai.timeline import known_at
    k = known_at(_f42_advisory(initial, "2026-09-01"), AS_OF)
    assert (k.existed, k.usable, k.certain) == (Tri.UNKNOWN, True, False) and repr(initial) in k.reason, (k.existed, k.reason)


def test_f42_an_advisory_whose_revision_date_cannot_be_read_is_not_called_unrevised():
    """개정일을 읽을 수 없으면 우리가 든 사본이 그 시점의 내용인지 말할 수 없다 — 비교 불가 쪽이다.
    고치기 전: 글자로 견줘 `"10/01/2026"` 은 '그 뒤에 고쳐지지 않았다'(두 시점을 견줘도 된다) 였다."""
    from otai.timeline import known_at
    k = known_at(_f42_advisory("2026-02-01", "10/01/2026"), AS_OF)
    assert (k.existed, k.revision_uncertain, k.certain) == (Tri.TRUE, True, False) and "'10/01/2026'" in k.reason, \
        (k.revision_uncertain, k.reason)


def test_f42_control_advisories_with_readable_dates_are_decided_as_before():
    """대조군: 읽히는 날짜는 전과 같은 답이다 — 그날 나온 문서는 있었고, 다음 날 나온 문서는 없었고, 날짜가 없으면 모름이고,
    그 뒤에 고쳐진 사본은 '있었지만 내용은 그때 것이 아니다' 다. 돌려주는 날짜 글자(앞 열 글자)도 그대로다."""
    from otai.timeline import known_at
    same = known_at(_f42_advisory("2026-09-11T07:00:00.000Z", "2026-09-11T07:00:00.000Z"), AS_OF)
    later = known_at(_f42_advisory("2026-09-12T00:00:00Z", "2026-09-12T00:00:00Z"), AS_OF)
    blank = known_at(_f42_advisory(None, None), AS_OF)
    revised = known_at(_f42_advisory("2026-02-01", "2026-10-01T00:00:00Z"), AS_OF)
    assert (same.existed, same.revision_uncertain, same.initial, same.current) == (Tri.TRUE, False, "2026-09-11", "2026-09-11")
    assert (later.existed, later.usable) == (Tri.FALSE, False)
    assert (blank.existed, blank.usable, blank.initial) == (Tri.UNKNOWN, True, None)
    assert (revised.existed, revised.revision_uncertain, revised.current) == (Tri.TRUE, True, "2026-10-01")


# 웹 — 같은 함수로 읽는다
F42_WEB = {
    # 이름 → (방법, 주소. `{v}` 자리에 시점이 들어간다, 문장이 말하는 칸)
    "findings": ("GET", "/api/assets/melsec-iqr-fw48/findings?as_of={v}", "as_of"),
    "mindmap": ("GET", "/api/assets/melsec-iqr-fw48/mindmap?as_of={v}", "as_of"),
    "vulnerability": ("GET", "/api/vulnerabilities/ICSA-26-036-02?asset_id=melsec-iqr-fw48&as_of={v}", "as_of"),
    "actions": ("GET", "/api/actions?as_of={v}", "as_of"),
    "attack-paths": ("GET", "/api/graphs/attack-paths?asset_id=melsec-iqr-fw48&as_of={v}", "as_of"),
    "timeline-diff-before": ("GET", "/api/timeline/diff?before={v}", "before"),
    "timeline-diff-after": ("GET", "/api/timeline/diff?before=2026-02-01&after={v}", "after"),
    "decisions-preview": ("POST", "/api/decisions/preview", "as_of"),
}


def _f42_web(c, name: str, value):
    """그 요청의 (상태 코드, detail). 서버가 예외로 넘어지면 (예외 이름, 문장) 이다."""
    from urllib.parse import quote
    method, url, _field = F42_WEB[name]
    try:
        r = c.post(url, json={"as_of": value}) if method == "POST" else c.get(url.format(v=quote(str(value), safe="")))
    except Exception as exc:                                    # noqa: BLE001
        return type(exc).__name__, str(exc)
    return r.status_code, (r.json().get("detail") if r.status_code != 200 else None)


@pytest.mark.parametrize("name", sorted(F42_WEB))
def test_f42_the_web_reads_every_date_it_is_given_with_the_same_parser(client, name):
    """웹이 받는 시점(`as_of` · `before` · `after` · 본문의 `as_of`)도 명령줄과 같은 함수로 읽는다 — `2026-09-11` 모양이 아니면
    400 과 같은 문장(어느 칸인지 말한다). 고치기 전: `20260911` · 공백 붙은 날짜는 200 으로 판정했고(KEV 는 글자로 걸렀다),
    `banana` 는 이유 없는 500 이었다."""
    field = F42_WEB[name][2]
    got = {v: _f42_web(client, name, v) for v in ["20260911", " 2026-09-11", "2026-09-11T00:00:00Z", "banana"]}
    wrong = {v: g for v, g in got.items()
             if g[0] != 400 or "%s 를 날짜로 읽을 수 없습니다" % field not in str(g[1]) or repr(v) not in str(g[1])}
    assert wrong == {}


@pytest.mark.parametrize("name", sorted(set(F42_WEB) - {"timeline-diff-before"}))
def test_f42_control_the_web_answers_the_canonical_date_and_a_missing_one(client, name):
    """대조군: 같은 요청에 `2026-09-11` 을 주거나 비워 두면(서버를 띄울 때의 기준 시점) 200 이다."""
    assert [_f42_web(client, name, v)[0] for v in [AS_OF, ""]] == [200, 200]


def test_f42_a_blank_before_is_not_taken_for_the_servers_as_of(client):
    """`/api/timeline/diff` 의 `before` 는 꼭 줘야 하는 값이다 — 비워 두면 400 이다. 다른 칸처럼 '비우면 서버의 기준 시점' 으로
    읽으면 기준 시점을 자기 자신과 견줘 '달라진 것 0건' 을 200 으로 답한다(아무 일도 없었다고 읽힌다). 고치기 전: 빈칸을
    글자로 견줘 그 시점에는 권고문도 KEV 도 없던 것으로 치고 200 을 답했다 — 전부 '새로 생김' 이었다."""
    r = client.get("/api/timeline/diff?before=")
    assert r.status_code == 400 and "before 를 날짜로 읽을 수 없습니다" in str(r.json().get("detail")), \
        (r.status_code, {k: r.json().get(k) for k in ("before", "after", "counts")})


def test_f42_the_web_does_not_start_on_an_as_of_it_cannot_read(sandbox, tmp_path, monkeypatch):
    """`build_app` 도 띄울 때의 기준 시점을 같은 함수로 읽는다 — 읽을 수 없으면 저장소를 열기 전에 `InputError` 다."""
    from otai import api
    from otai.safeio import InputError
    opened = []

    class Stop(Exception):
        pass

    def no_repo(*a, **k):
        opened.append(a)
        raise Stop()

    monkeypatch.setattr(api, "Repo", no_repo)
    exc = _o9b_rejection(api.build_app, db=str(tmp_path / "f42.db"), advisory_paths=[sandbox / A1], as_of="20260911",
                         topology=None, kev_path=sandbox / KEV)
    assert isinstance(exc, InputError) and F42_SAYS in str(exc) and "'20260911'" in str(exc) and not opened, repr(exc)


def test_f42_usage_examples_give_as_of():
    """`--as-of` 는 기본값이 없다(F2) — 안내문의 예시 명령도 그것을 준다. 고치기 전: PostgreSQL 안내의 `otai web` 예시와
    `server.py` 머리말의 `otai ask` 예시에 `--as-of` 가 없어, 그대로 치면 사용법 오류였다."""
    from otai import cli, server
    examples = [ln for ln in (cli.PG_DOWN + "\n" + server.__doc__).splitlines() if "python -m otai " in ln]
    assert len(examples) == 2 and all("--as-of 2026-09-11" in ln for ln in examples), examples


# ── F43 · 기준 시점 뒤의 관측을 되돌릴 때 확인 방법(method)은 남겼다 — 그 시점에 아는 것이 같은데 지문과 카드가 달랐다
F43_PAST = "2026-08-01"          # fw48 의 펌웨어 관측(2026-08-20)보다 앞
F43_METHODS = {"manual": "manual", "import": "import", "capture": "capture", "project_file": "project_file",
               "project": "project", "null": None, "absent": support.ABSENT}
F43_METHOD_WORDS = ("확인 방법", "설정된")      # 확인 방법을 말하는 두 문장의 낱말


def _f43_asset(tmp_path: Path, method, **component):
    """fw48 의 펌웨어 부품에서 확인 방법만 바꾼 사본. `component` 로 그 부품의 다른 칸도 바꾼다(None 이면 그 키를 뺀다)."""
    from otai.model import load_asset
    body = support.load_body(asset_path(FW48))
    [comp] = body["components"]
    comp.pop("method", None)
    if method is not support.ABSENT:
        comp["method"] = method
    for key, value in component.items():
        comp.pop(key, None)
        if value is not None:
            comp[key] = value
    p = tmp_path / "f43-asset.json"
    p.write_text(json.dumps(body, ensure_ascii=False), encoding="utf-8")
    return load_asset(p)


def _f43_decide(asset, as_of=F43_PAST):
    from otai.applicability import decide_applicability
    from otai.csaf import load_advisory
    return decide_applicability(asset, load_advisory(REPO / A1), as_of)


def _f43_card(d) -> str:
    """지문을 뺀 카드 — 판정 · 문구 · 조건 · 맞은/어긋난/빠진 칸 · 다음 질문 · 식별 수준 · 마지막 확인 판정."""
    return json.dumps([d.status, d.phrase_ko, d.decisive_conditions, d.fields, d.next_best_question, d.identity_level,
                       d.last_confirmed_status, list(d.cves)], ensure_ascii=False, sort_keys=True)


def test_f43_control_the_verdict_at_a_past_as_of_never_depended_on_the_later_method(tmp_path):
    """대조군: 기준 시점 뒤에 관측한 버전은 그 시점 판정에 쓰이지 않는다 — 나중에 어떻게 확인했든 판정은 '정보 부족' 이다
    (고치기 전에도 그랬다). 달랐던 것은 아래의 지문과 카드 문장이다."""
    assert {name: _f43_decide(_f43_asset(tmp_path, m)).status for name, m in F43_METHODS.items()} == \
        {name: "insufficient_information" for name in F43_METHODS}


def test_f43_the_same_knowledge_at_as_of_gives_the_same_fingerprint_and_card(tmp_path):
    """그 시점에 아는 것이 같으면 지문(`input_hash`)도 카드도 같다 — 버전을 **나중에** 어떻게 확인했는지는 그 시점의 지식이
    아니다. 고치기 전: 되돌린 부품에 `method` 가 남아 지문이 확인 방법마다 달랐고(여섯 가지), 나중에 프로젝트 파일로 확인한
    자산의 과거 카드에만 '설정된 값' 문장이 붙었다."""
    got = {name: _f43_decide(_f43_asset(tmp_path, m)) for name, m in F43_METHODS.items()}
    assert len({d.input_hash for d in got.values()}) == 1, sorted({d.input_hash[:12] for d in got.values()})
    assert len({_f43_card(d) for d in got.values()}) == 1


def _f43_projected(tmp_path, method):
    from datetime import date
    [comp] = _f43_asset(tmp_path, F43_METHODS[method]).as_of(date(2026, 8, 1)).components
    return comp.type, comp.version_raw, comp.version_state, comp.observed_at, comp.evidence_id, comp.method


@pytest.mark.parametrize("method", ["manual", "import", "capture", "project_file", "project"])
def test_f43_the_projection_returns_the_method_of_a_later_observation_to_unknown(tmp_path, method):
    """`Asset.as_of` 는 기준 시점 뒤의 관측에 딸린 것을 전부 되돌린다 — 버전 · 관측 시각 · 근거 id, 그리고 확인 방법."""
    assert _f43_projected(tmp_path, method) == ("controller_firmware", None, "unknown", None, None, None)


@pytest.mark.parametrize("method", ["null", "absent"])
def test_f43_control_a_later_observation_without_a_method_was_already_returned_whole(tmp_path, method):
    """대조군: 확인 방법이 원래 비어 있던 관측은 전부터 그 모양으로 되돌려졌다 — 고친 뒤에는 모든 관측이 이 모양이 된다."""
    assert _f43_projected(tmp_path, method) == ("controller_firmware", None, "unknown", None, None, None)


def test_f43_a_projected_asset_is_judged_like_one_that_never_had_the_observation(tmp_path):
    """되돌린 자산은 그 관측이 처음부터 없던 자산(같은 부품 · 버전 미상 · 관측 시각과 확인 방법 없음)과 지문도 카드도 같다 —
    같은 지문이면 같은 카드다. 고치기 전: 지문이 달랐다(되돌린 쪽에 `method` 가 남았다)."""
    never = _f43_decide(_f43_asset(tmp_path, support.ABSENT, version=None, observed_at=None, evidence_id=None))
    later = _f43_decide(_f43_asset(tmp_path, "manual"))
    assert never.status == later.status == "insufficient_information"
    assert (never.input_hash, _f43_card(never)) == (later.input_hash, _f43_card(later))


def _f43_method_sentences(tmp_path, method) -> dict:
    """버전이 없는 두 카드 — 기준 시점 뒤의 관측을 되돌린 것(과거)과 버전을 아예 모르는 자산의 것(지금) — 이 확인 방법을
    말하는 문장. 둘 다 '정보 부족' 이고 '버전을 확인할 수 없어 …' 로 이유를 말해야 한다(아니면 전제가 깨진 것이다)."""
    cards = {"past": _f43_decide(_f43_asset(tmp_path, F43_METHODS[method])),
             "now": _f43_decide(_f43_asset(tmp_path, F43_METHODS[method], version=None), AS_OF)}
    for d in cards.values():
        if d.status != "insufficient_information" or not any("버전을 확인할 수 없어" in c for c in d.decisive_conditions):
            pytest.fail("전제 깨짐: 버전 없는 카드가 달라졌습니다 %s %s" % (d.status, d.decisive_conditions))
    return {when: [c for c in d.decisive_conditions if any(w in c for w in F43_METHOD_WORDS)] for when, d in cards.items()}


@pytest.mark.parametrize("method", ["project_file", "project", "null", "absent"])
def test_f43_a_card_without_a_version_does_not_say_how_the_version_was_confirmed(tmp_path, method):
    """확인 방법의 문장('이 버전은 … 설정된 값' · '이 버전을 어떻게 확인했는지 …')은 적힌 버전에 대한 말이다. 버전이 없는
    카드에는 붙지 않는다 — 가리킬 버전이 없다. 고치기 전: 나중에 프로젝트 파일로 확인한(또는 확인 방법을 적지 않은) 자산은
    버전이 되돌려진 과거 카드에도, 버전을 아예 모르는 지금 카드에도 그 문장이 붙었다."""
    assert _f43_method_sentences(tmp_path, method) == {"past": [], "now": []}


@pytest.mark.parametrize("method", ["manual", "import", "capture"])
def test_f43_control_a_card_without_a_version_never_spoke_of_an_observed_method(tmp_path, method):
    """대조군: 관측값(manual · import · capture)의 카드에는 전부터 확인 방법의 문장이 없었다."""
    assert _f43_method_sentences(tmp_path, method) == {"past": [], "now": []}


def test_f43_control_at_or_after_the_observation_the_method_still_decides(tmp_path):
    """대조군: 관측한 날부터는 확인 방법이 전처럼 판정 · 카드 · 지문을 가른다(F11 · F12) — 관측값은 '적용 확인', 설정값과
    빈칸은 '적용 가능성 높음' 이고 각자의 문장이 붙는다. 관측한 그날(2026-08-20)도 되돌리지 않는다."""
    for as_of in ("2026-08-20", AS_OF):
        got = {name: _f43_decide(_f43_asset(tmp_path, m), as_of) for name, m in F43_METHODS.items()}
        assert {n: d.status for n, d in got.items()} == {
            "manual": "affected_confirmed", "import": "affected_confirmed", "capture": "affected_confirmed",
            "project_file": "affected_likely", "project": "affected_likely", "null": "affected_likely",
            "absent": "affected_likely"}, as_of
        assert len({d.input_hash for d in got.values()}) == 6          # null 과 absent 는 같은 입력이다
        assert any("설정된** 값" in c for c in got["project_file"].decisive_conditions)
        assert any("확인 방법)가 적혀 있지 않습니다" in c for c in got["null"].decisive_conditions)
        assert not any(w in c for c in got["manual"].decisive_conditions for w in F43_METHOD_WORDS)


def test_f43_control_an_observation_before_as_of_keeps_its_method(tmp_path):
    """대조군: 기준 시점 **전**의 관측은 그대로 둔다 — 확인 방법도."""
    from datetime import date
    [comp] = _f43_asset(tmp_path, "project_file").as_of(date(2026, 9, 11)).components
    assert (comp.version_raw, comp.observed_at, comp.method) == ("48", "2026-08-20T09:00:00Z", "project_file")


# ── F49 · 명령줄이 기준 시점 뒤에 나온 권고문으로 그 시점을 판정했다 · 웹의 두 목록은 받은 as_of 를 쓰지 않았다
A2 = support.A2                       # ICSA-26-071-04 — 처음 나온 날 2026-03-10 (A1 은 2026-02-05)
F49_BETWEEN = "2026-02-20"            # A1 은 나왔고 A2 는 아직 나오지 않은 날
F49_S7 = "s7-1518-mfp-v316"           # A2 에 걸리는 예시 자산


def _f49_run(sandbox: Path, *argv):
    """실제 프로세스로 돌린다. 돌려주는 것: (종료 코드, 표준 출력, 표준 오류의 줄들)."""
    rc, out, err = _o9_process(sandbox, *argv)
    return rc, out, [ln for ln in err.splitlines() if ln.strip()]


def _f49_first_dates(sandbox: Path) -> dict:
    from otai.csaf import load_advisory
    return {p: load_advisory(sandbox / p).initial_release_date[:10] for p in (A1, A2)}


def test_f49_control_the_two_advisories_came_out_on_the_days_these_tests_assume(sandbox):
    """대조군(전제): A1 은 2026-02-05, A2 는 2026-03-10 에 처음 나왔다 — 아래 테스트의 날짜가 여기에 기댄다."""
    assert _f49_first_dates(sandbox) == {A1: "2026-02-05", A2: "2026-03-10"}


def test_f49_queue_does_not_judge_with_an_advisory_that_was_not_out_yet(sandbox):
    """`queue --as-of 2026-01-01` 은 2026-02-05 에 처음 나온 권고문으로 판정하지 않는다 — 목록에 그 줄이 없고, 표준 오류의
    한 줄이 어느 문서를 뺐는지 말한다. 고치기 전: 그 권고문으로 fw48 을 판정한 줄이 나왔다(웹은 걸렀다 — ADR-037)."""
    rc, out, lines = _f49_run(sandbox, "queue", "--assets", asset_path(FW48), "--advisory", A1, "--data", "empty",
                              "--as-of", "2026-01-01")
    assert rc == 0 and FW48 not in out and "ICSA-26-036-02" not in out, out[-400:]
    assert len(lines) == 1 and "ICSA-26-036-02" in lines[0] and "2026-01-01" in lines[0] and "1건" in lines[0], lines


def _f49_outputs(sandbox: Path, advisories) -> dict:
    """기준 시점 2026-02-20 으로 판정하는 명령 넷의 출력(바이트). 권고문 목록만 바꿔 가며 견준다."""
    tag = "x".join(Path(a).stem[-6:] for a in advisories)
    got = {}
    rc, out, _ = _f49_run(sandbox, "queue", "--assets", "fixtures/assets", "--advisory", *advisories, "--data", "empty",
                          "--as-of", F49_BETWEEN, "--json")
    got["queue --json"] = (rc, out)
    rc, _, _ = _f49_run(sandbox, "report", "--assets", "fixtures/assets", "--advisory", *advisories, "--data", "empty",
                        "--as-of", F49_BETWEEN, "--out", "out/f49-%s.csv" % tag)
    got["report csv"] = (rc, (sandbox / ("out/f49-%s.csv" % tag)).read_bytes() if rc == 0 else b"")
    rc, out, _ = _f49_run(sandbox, "controls", "--asset", asset_path(F49_S7), "--advisory", *advisories, "--data", "empty",
                          "--as-of", F49_BETWEEN)
    got["controls"] = (rc, out)
    (sandbox / "f49-candidate.json").write_text(json.dumps({"hard_rule_floors": {"H01": "P0"}}), encoding="utf-8")
    rc, out, _ = _f49_run(sandbox, "policy", "preview", "--candidate", "f49-candidate.json", "--assets", "fixtures/assets",
                          "--advisory", *advisories, "--as-of", F49_BETWEEN)
    got["policy preview"] = (rc, out)
    if any(rc != 0 for rc, _ in got.values()):
        pytest.fail("전제 깨짐: 명령 실패 %s" % {k: v[0] for k, v in got.items()})
    return got


def test_f49_a_past_as_of_gives_the_same_result_when_a_later_advisory_is_added(sandbox):
    """**재현**: 기준 시점 2026-02-20 의 결과는 그 뒤(2026-03-10)에 나온 권고문을 더해도 같다 — `queue --json` · `report` 의
    CSV · `controls` · `policy preview` 의 출력이 바이트까지 같다. 고치기 전: 나중에 나온 문서가 과거 시점의 목록에 줄을
    더했고, `controls` 는 그 문서를 '권고문 1건 대조' 로 세어 점검 항목의 근거로 썼다."""
    then, later = _f49_outputs(sandbox, [A1]), _f49_outputs(sandbox, [A1, A2])
    assert [name for name in then if then[name] != later[name]] == []


def test_f49_control_an_advisory_counts_from_the_day_it_came_out(sandbox):
    """대조군: 그 권고문이 나온 날(2026-03-10)부터는 판정에 들어간다 — 같은 명령의 출력에 그 문서의 줄이 생기고,
    표준 오류에 뺐다는 말이 없다. 위 테스트의 '같다' 가 그 문서를 언제나 빼서 나온 것이 아니다."""
    argv = ["queue", "--assets", "fixtures/assets", "--advisory", A1, A2, "--data", "empty", "--json", "--as-of"]
    rc, out, lines = _f49_run(sandbox, *argv, "2026-03-10")
    assert rc == 0 and lines == [] and "ICSA-26-071-04" in {i["advisory_id"] for i in json.loads(out)}
    rc, out, _ = _f49_run(sandbox, "decide", "--asset", asset_path(F49_S7), "--advisory", A2, "--data", "empty",
                          "--as-of", "2026-03-10", "--json")
    assert rc == 0 and json.loads(out)["evidence"]["advisory_id"] == "ICSA-26-071-04"


def test_f49_decide_stops_on_an_advisory_that_was_not_out_yet(sandbox):
    """`decide` 는 한 쌍을 판정한다 — 그 문서가 기준 시점에 없었으면 카드를 내지 않고 한 줄로 멈춘다(종료 코드 1 · 표준 출력
    빈칸 · 어느 문서가 언제 나왔는지). 빈 출력 · 종료 코드 0 으로 '해당 없음' 처럼 보이게 하지 않는다. 판정 기록도 남기지 않는다."""
    rc, out, lines = _f49_run(sandbox, "decide", "--asset", asset_path(F49_S7), "--advisory", A2, "--data", "empty",
                              "--as-of", F49_BETWEEN, "--store", "f49-store.db")
    assert rc == 1 and out == "" and len(lines) == 1, (rc, out[:200], lines[-2:])
    assert all(w in lines[0] for w in ("ICSA-26-071-04", F49_BETWEEN, "2026-03-10", "아직 나오지 않은")), lines[0]
    assert not (sandbox / "f49-store.db").exists()


def test_f49_the_device_server_does_not_judge_with_an_advisory_that_was_not_out_yet(sandbox, monkeypatch):
    """장치 입력 서버(`ask`)도 띄울 때의 기준 시점에 아직 나오지 않은 권고문을 판정 목록에 넣지 않고, 시작 안내에 뺀 건수를 적는다."""
    from otai import server
    from otai.model import load_asset

    class NoSocket:
        def __init__(self, *a, **k): pass
        def serve_forever(self): pass
        def server_close(self): pass

    monkeypatch.setattr(server, "HTTPServer", NoSocket)
    r = run_cli("ask", "--advisory", A1, A2, "--as-of", F49_BETWEEN, "--no-open")
    if r.rc != 0:
        pytest.fail("전제 깨짐: ask 실행 실패 %s %s" % (r.rc, r.err))
    judged = [j["advisory"] for j in server.judge(load_asset(sandbox / asset_path(F49_S7)))["judgments"]]
    assert judged == ["ICSA-26-036-02"] and "권고문 1건" in r.out and "아직 나오지 않은 권고문 1건" in r.out, (judged, r.out)


def test_f49_control_an_advisory_without_a_first_date_is_kept(sandbox):
    """대조군: 처음 나온 날이 적혀 있지 않은 권고문은 남는다 — 모르는 것을 '그때 없었다' 로 읽지 않는다(배제는 '아니오' 일 때만)."""
    doc = support.load_body(A1)
    doc["document"]["tracking"].pop("initial_release_date")
    (sandbox / "f49-undated.json").write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    rc, out, lines = _f49_run(sandbox, "queue", "--assets", asset_path(FW48), "--advisory", "f49-undated.json",
                              "--data", "empty", "--as-of", "2026-01-01")
    assert rc == 0 and FW48 in out and lines == [], (out[-300:], lines)


def test_f49_the_web_lists_do_not_answer_another_as_of_in_silence(client):
    """`/api/actions` 와 `POST /api/decisions/preview` 는 서버를 띄울 때의 기준 시점으로만 답한다 — 다른 시점을 주면 400 이고
    그 까닭과 다른 시점을 볼 수 있는 요청을 말한다. 고치기 전: `as_of` 를 받고는 쓰지 않았다 — 2월을 물었는데 9월의 목록이
    200 으로 나갔다."""
    base = client.get("/api/actions").json()
    got = {"actions": client.get("/api/actions?as_of=2026-02-01"),
           "preview": client.post("/api/decisions/preview", json={"as_of": "2026-02-01"})}
    wrong = {name: (r.status_code, r.json().get("detail") or (r.json() == base))
             for name, r in got.items()
             if r.status_code != 400 or not all(w in str(r.json().get("detail")) for w in (AS_OF, "2026-02-01", "/api/timeline/diff"))}
    assert wrong == {}


def test_f49_control_the_web_lists_answer_their_own_as_of(client):
    """대조군: 같은 두 요청이 서버의 기준 시점을 주거나 비워 두면 전처럼 200 이고 같은 목록이다."""
    base = client.get("/api/actions")
    same = client.get("/api/actions?as_of=%s" % AS_OF)
    assert base.status_code == same.status_code == 200 and base.json()["items"] == same.json()["items"] != []
    assert [client.post("/api/decisions/preview", json=body).status_code for body in ({}, {"as_of": AS_OF}, {"as_of": ""})] == \
        [200, 200, 200]


@pytest.mark.parametrize("script", ["build_ui.py", "inventory.py"])
def test_f49_scripts_judge_only_with_advisories_known_at_their_as_of(script):
    """scripts/ 의 두 스크립트도 판정에 넣는 권고문을 기준 시점으로 거른다(`timeline.known_at` · `advisories_at`).
    스크립트는 테스트에서 돌리지 않는다 — 소스 구조로 지킨다(F2 와 같다)."""
    tree = ast.parse((REPO / "scripts" / script).read_text(encoding="utf-8"))
    imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module == "otai.timeline" for a in n.names}
    called = {getattr(n.func, "id", getattr(n.func, "attr", "")) for n in ast.walk(tree) if isinstance(n, ast.Call)}
    names = {a.asname or a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module == "otai.timeline"
             for a in n.names if a.name in ("known_at", "advisories_at", "visible_at")}
    assert imported & {"known_at", "advisories_at", "visible_at"} and names & called, (sorted(imported), sorted(names))


# ── F44 · 저장소를 읽다가 난 오류가 '0행' 으로 읽혔다 — 전수 계산이 자산 없이 '완료' 였다 (ADR-052 · false safe)
F44_UNREADABLE = ASSET_IDS[1]        # 이 행의 본문 칸을 UTF-8 이 아닌 바이트로 바꾼다 — SQLite 가 그 행을 돌려주다가 실패한다


def _f44_row_sqlite_cannot_return(r) -> None:
    """다른 도구가 표에 직접 쓴 행 — 본문 칸이 UTF-8 이 아니다. `SELECT … FROM asset_row` 가 그 행을 돌려주다가
    `OperationalError: Could not decode to UTF-8 column 'body_json'` 로 실패한다(실측). 흉내가 아니라 SQLite 자신의 오류다."""
    r.conn.execute("UPDATE asset_row SET body_json = CAST(? AS TEXT) WHERE asset_id = ?",
                   (b'{"asset_id": "\xff\xfe"}', F44_UNREADABLE))
    r.conn.commit()


class _F44Reads:
    """sqlite3 연결을 감싸 **needle 이 든 SELECT 의 결과를 받는 순간**(fetchall)만 실패하게 한다 — `on` 이 참인 동안.
    다른 프로세스가 DB 를 잠갔거나 디스크가 읽히지 않는 때와 같은 자리다. 나머지는 진짜 연결 그대로다."""

    def __init__(self, real, needle: str):
        self.real, self.needle, self.on = real, needle, True

    def cursor(self):
        return _F44Cursor(self, self.real.cursor())

    def __getattr__(self, name):
        return getattr(self.real, name)


class _F44Cursor:
    def __init__(self, owner, cur):
        self.owner, self.cur, self.sql = owner, cur, ""

    def execute(self, sql, args=()):
        self.sql = sql
        return self.cur.execute(sql, args)

    def fetchall(self):
        import sqlite3
        if self.owner.on and self.owner.needle in self.sql:
            raise sqlite3.OperationalError("database is locked")
        return self.cur.fetchall()

    def __getattr__(self, name):
        return getattr(self.cur, name)


def _f44_fail_reads(needle: str) -> _F44Reads:
    """웹이 쓰는 저장소 연결의 읽기를 실패하게 한다. 연결을 바꿔 끼우는 동안 계산 스레드가 끼어들지 않게 잠금을 쥔다."""
    from otai import api
    conn = api.CTX["repo"].conn
    with conn._lock:
        conn._c = proxy = _F44Reads(conn._c, needle)
    return proxy


def _f44_store_says(resp) -> bool:
    """503 이고, 저장소를 읽지 못했다고 말하고, '그 자산을 고쳐 넣으라' 는 틀린 안내를 하지 않는다."""
    return resp.status_code == 503 and "저장소" in resp.text and "읽지 못" in resp.text and "고쳐 넣" not in resp.text


@pytest.mark.parametrize("reader", READERS)
def test_f44_a_store_read_that_fails_is_not_answered_as_an_empty_store(web, reader):
    """저장소가 자산 행을 돌려주다가 실패하면 전수 계산은 '완료' 가 아니라 '실패' 다 — 읽는 곳 넷 모두 이유를 말하는 503.
    고치기 전: `Conn.query` 가 그 오류를 삼키고 0행을 돌려줘, 자산 12대가 든 저장소의 행동 큐 · 노출 목록이 빈 채로 200 이었다."""
    c = web(prepare=_f44_row_sqlite_cannot_return)
    resp = _read(c, reader)
    assert _f44_store_says(resp) and "body_json" in resp.text, (resp.status_code, resp.text[:240])
    assert "전수 계산이 저장소를 읽지 못해 멈췄습니다" in resp.text      # '실패' 로 끝난 계산만 이 문장을 낸다


F44_ROUTES = {
    # 저장소의 자산 행을 읽는 나머지 길 — 고치기 전의 답 (전부 실측)
    "asset-list": lambda c: c.get("/api/assets"),                                           # 200 · 0건 (12대가 사라졌다)
    "first-screen": lambda c: c.get("/api/context"),                                        # 200 · 예시 자산 0건
    "time-comparison": lambda c: c.get("/api/timeline/diff?before=2026-02-01"),             # 200 · 판정 0행
    "asset-body": lambda c: c.get(f"/api/assets/{F44_UNREADABLE}"),                         # 404 '자산을 찾지 못했습니다'
    "asset-findings": lambda c: c.get(f"/api/assets/{F44_UNREADABLE}/findings"),            # 404
    "asset-mindmap": lambda c: c.get(f"/api/assets/{F44_UNREADABLE}/mindmap"),              # 404
    "csv-preview": lambda c: c.post("/api/assets/import", json={"csv": F44_CSV}),           # 200 · 있는 자산을 '생성' 으로
    "csv-apply": lambda c: c.post("/api/assets/import", json={"csv": F44_CSV, "apply": True}),   # 200 · 있는 자산을 덮어썼다
}
F44_CSV = f"asset_id,model\n{FW48},OVERWRITTEN\n"


@pytest.mark.parametrize("route", sorted(F44_ROUTES))
def test_f44_no_route_reads_a_failed_store_read_as_no_assets(web, tmp_path, route):
    """자산 행을 읽는 다른 길도 같다 — 읽지 못한 것을 '없다' 로 답하지 않는다. 자산대장 가져오기는 '이미 있는 자산' 을 그 읽기로
    가리므로, 읽지 못한 채 적용하면 있는 자산을 새 자산으로 보고 **덮어쓴다**(실측). 고친 뒤: 전부 저장소를 말하는 503 이고 아무것도 쓰지 않는다."""
    from otai.repo import Repo
    c = web(prepare=_f44_row_sqlite_cannot_return)
    resp = F44_ROUTES[route](c)
    assert _f44_store_says(resp), (resp.status_code, resp.text[:240])
    c.delete(f"/api/assets/{F44_UNREADABLE}")        # 그 행을 지우면 다시 읽힌다 — 덮어쓰지 않았는지 본다
    kept = c.get(f"/api/assets/{FW48}")
    assert kept.status_code == 200 and kept.json()["body"] == support.load_body(asset_path(FW48))


def test_f44_deleting_the_row_the_store_cannot_return_brings_the_readers_back(web):
    """복구 길: 읽히지 않는 행을 지우면(지우기는 그 행을 읽지 않는다) 나머지 11대로 다시 계산해 답한다."""
    c = web(prepare=_f44_row_sqlite_cannot_return)
    assert _f44_store_says(c.get("/api/actions"))
    if c.delete(f"/api/assets/{F44_UNREADABLE}").status_code != 200:
        pytest.fail("전제 깨짐: 지우기 실패")
    resp = c.get("/api/actions")
    assert resp.status_code == 200 and resp.json()["scanned"]["assets"] == 11, (resp.status_code, resp.text[:200])
    assert c.get("/api/assets").json()["total"] == 11


@pytest.mark.parametrize("reader", READERS)
def test_f44_a_read_failure_that_passes_is_read_again_on_the_next_request(web, tmp_path, reader):
    """잠깐의 읽기 실패(다른 프로세스가 DB 를 잠갔다) 뒤에는 **다음 요청이 다시 읽고 다시 계산한다** — 쓰기가 없어도.
    고치기 전: 실패한 읽기가 0행이어서 그 요청이 빈 목록 200 이었다. 실패한 계산을 그대로 들고 있으면 누가 쓸 때까지 503 이다."""
    c = web()
    before = _lines(_read(c, reader), reader)
    if not before:
        pytest.fail("전제 깨짐: 처음 읽기가 비었습니다")
    proxy = _f44_fail_reads("SELECT * FROM asset_row")      # 목록 읽기만 — 변경 횟수는 읽힌다
    _f15b_other_connection(tmp_path, "put")                 # 다른 연결의 쓰기 → 다음 요청이 다시 계산을 시작한다
    failed = _read(c, reader)
    assert _f44_store_says(failed) and "database is locked" in failed.text, (failed.status_code, failed.text[:240])
    proxy.on = False
    again = _read(c, reader)
    assert again.status_code == 200 and set(before) <= set(_lines(again, reader)), (again.status_code, again.text[:200])


def test_f44_a_database_error_while_reading_one_asset_is_not_blamed_on_the_asset(web, monkeypatch):
    """자산 하나를 읽다가 난 **DB 오류**는 그 자산의 본문 탓이 아니다 — '그 자산을 고쳐 넣거나 지워 주세요' 라고 하지 않는다.
    고치기 전: `_stored_asset` 이 모든 예외를 본문 탓으로 돌렸다(문장을 보내는 단계의 오류는 삼켜지지 않고 여기까지 왔다)."""
    import sqlite3
    from otai import api
    c = web()
    _f15b_fail_on(monkeypatch, api.CTX["repo"], "SELECT body_json FROM asset_row WHERE", sqlite3.OperationalError("disk I/O error"))
    seen = {u: c.get(f"/api/assets/{FW48}/{u}") for u in ("findings", "mindmap")}
    assert {u: (_f44_store_says(r), "disk I/O error" in r.text) for u, r in seen.items()} == dict.fromkeys(seen, (True, True)), \
        {u: r.text[:200] for u, r in seen.items()}


def test_f44_control_a_stored_body_the_engine_cannot_read_is_still_blamed_on_the_asset(web):
    """대조군(F23): 본문 탓인 것은 여전히 그 자산과 고치는 길을 말한다 — DB 오류만 갈랐다."""
    r = web([FW48, FW49], prepare=_stored_unreadable_row).get(f"/api/assets/{FW49}/findings")
    assert r.status_code == 503 and FW49 in r.text and "고쳐 넣거나 지워 주세요" in r.text


def test_f44_control_a_statement_without_rows_still_reads_as_no_rows(tmp_path):
    """대조군: 행을 돌려주지 않는 문장(DDL · 쓰기)을 `query` 로 보내면 예전처럼 빈 목록이다 — 삼키던 예외 가운데 이것만 오류가
    아니다(PostgreSQL 의 psycopg 는 그런 문장의 fetchall 에 예외를 낸다 — tests/test_postgres.py 가 본다)."""
    from otai.db import Conn
    conn = Conn(str(tmp_path / "c.db"))
    try:
        assert conn.query("CREATE TABLE t (a INTEGER)") == [] and conn.one("INSERT INTO t (a) VALUES (1)") is None
        conn.commit()
        assert [r["a"] for r in conn.query("SELECT a FROM t")] == [1]
    finally:
        conn.close()


def _f44_reader_holds_the_file(db: str):
    """다른 연결이 그 SQLite 파일을 **읽는 트랜잭션 안에** 있다 — 그동안 쓰는 연결의 COMMIT 은 `database is locked` 다
    (읽는 쪽의 잠금이 풀려야 파일에 쓴다). 흉내가 아니라 SQLite 자신의 실패다."""
    import sqlite3
    other = sqlite3.connect(db, isolation_level=None)
    other.execute("BEGIN")
    if other.execute("SELECT COUNT(*) FROM asset_row").fetchone()[0] < 1:
        pytest.fail("전제 깨짐: 읽을 행이 없습니다")
    return other


def test_f44_a_commit_that_fails_leaves_nothing_pending_on_the_connection(tmp_path):
    """COMMIT 이 실패한 묶음은 **되돌린다.** 고치기 전: 실패한 묶음의 문장이 연결에 열린 채 남아, 호출자는 예외를 받았는데
    같은 연결의 다음 쓰기가 commit 할 때 함께 올라갔다 — 그 사이 같은 연결의 읽기(전수 계산)는 저장되지 않은 자산을 봤다."""
    import sqlite3
    from otai.repo import Repo
    db = str(tmp_path / "r.db")
    r = Repo(db)
    try:
        r.put(_real_copy("t-seed"), AS_OF)
        r.conn.execute("PRAGMA busy_timeout = 50")           # 잠긴 파일을 5초 기다리지 않는다
        other = _f44_reader_holds_the_file(db)
        try:
            with pytest.raises(sqlite3.OperationalError, match="locked"):      # 전제: COMMIT 이 잠김으로 실패한다
                r.put(_real_copy("t-failed"), AS_OF)
        finally:
            other.close()
        seen_by_the_same_connection = sorted(x["asset_id"] for x in r.list())
        r.put(_real_copy("t-next"), AS_OF)
        fresh = Repo(db)
        try:
            durable, count = sorted(x["asset_id"] for x in fresh.list()), fresh.changes
        finally:
            fresh.close()
        assert (seen_by_the_same_connection, durable, count) == (["t-seed"], ["t-next", "t-seed"], 2)
    finally:
        r.close()


def test_f44_control_a_commit_that_succeeds_keeps_the_bundle(tmp_path):
    """대조군: 읽는 연결이 없으면 같은 쓰기가 그대로 들어간다."""
    from otai.repo import Repo
    db = str(tmp_path / "r.db")
    r = Repo(db)
    try:
        r.put(_real_copy("t-seed"), AS_OF)
        r.conn.execute("PRAGMA busy_timeout = 50")
        r.put(_real_copy("t-kept"), AS_OF)
        assert (sorted(x["asset_id"] for x in r.list()), r.changes) == (["t-kept", "t-seed"], 2)
    finally:
        r.close()


def _f44_drop_the_count_row(r) -> None:
    """다른 도구가 변경 횟수 행을 지웠다(표를 비우고 자산만 되살렸다 등)."""
    r.conn.execute("DELETE FROM repo_change")
    r.conn.commit()


@pytest.mark.parametrize("write", ["put", "delete"])
def test_f44_a_write_restores_a_missing_change_count_row(tmp_path, write):
    """변경 횟수 행이 없어도 쓰기는 수를 **올린다** — 고치기 전: `UPDATE … WHERE name=…` 가 0행을 고치고 말없이 지나가,
    그 뒤의 쓰기를 웹이 끝내 몰랐다(읽는 쪽은 없는 행을 0 으로 읽었다 — 늘 0 이다)."""
    from otai.repo import Repo
    r = Repo(str(tmp_path / "r.db"))
    try:
        r.put(_real_copy("t-a"), AS_OF)
        _f44_drop_the_count_row(r)
        r.put(_real_copy("t-b"), AS_OF) if write == "put" else r.delete("t-a")
        first = r.conn.one("SELECT n FROM repo_change WHERE name = 'asset_row'")
        r.put(_real_copy("t-c"), AS_OF)
        assert (first and first["n"], r.changes) == (1, 2)
    finally:
        r.close()


def test_f44_a_missing_change_count_row_is_not_read_as_zero(web):
    """행이 없으면 '0번 바뀌었다' 가 아니라 **모른다** — 웹은 이유를 말하는 503 이고, 다음 쓰기가 행을 되살리면 다시 답한다.
    고치기 전: 0 으로 읽어 200 이었다."""
    from otai import api
    c = web()
    if c.get("/api/actions").status_code != 200:
        pytest.fail("전제 깨짐: 행동 큐가 답하지 않습니다")
    _f44_drop_the_count_row(api.CTX["repo"])
    resp = c.get("/api/actions")
    assert resp.status_code == 503 and "변경 횟수" in resp.text, (resp.status_code, resp.text[:200])
    posted = c.post("/api/assets", json=_real_copy("t-new"))      # 쓰는 요청도 앞에서 수를 읽는다 — 저장소에 직접 쓴다
    assert posted.status_code == 503
    api.CTX["repo"].put(_real_copy("t-new"), AS_OF)
    again = c.get("/api/actions")
    assert again.status_code == 200 and "t-new" in _lines(again, "actions"), (again.status_code, again.text[:200])


def test_f44_control_with_the_row_in_place_a_write_counts_once(tmp_path):
    """대조군: 행이 있으면 쓰기 한 번에 정확히 1 이 오른다 — 되살리는 문장이 한 번 더 올리지 않는다."""
    from otai.repo import Repo
    r = Repo(str(tmp_path / "r.db"))
    try:
        seen = [r.changes]
        r.put(_real_copy("t-a"), AS_OF)
        seen.append(r.changes)
        r.delete("t-a")
        seen.append(r.changes)
        assert seen == [0, 1, 2]
    finally:
        r.close()


def _f44_join(threads, seconds: float = 20.0) -> None:
    """스레드가 끝나기를 기다리되 **끝없이 기다리지 않는다.** 남아 있으면 그 이름을 말하며 실패한다(스레드는 daemon 이라
    테스트 프로세스를 붙잡지 않는다)."""
    for t in threads:
        t.join(seconds)
    stuck = [t.name for t in threads if t.is_alive()]
    assert stuck == [], f"끝나지 않은 스레드: {stuck}"


def test_f44_control_a_writer_that_fails_inside_its_bundle_undoes_only_its_own_work(tmp_path):
    """Task 29 · 30 검토의 시나리오: 연결 하나를 두 스레드가 쓴다. A 는 자산 행을 넣고 변경 횟수를 올리기 직전에 서 있고,
    그때 B 의 쓰기가 **묶음 안에서** 실패한다. 잠금이 없던 때는 B 의 rollback 이 A 의 넣은 행을 지웠다(A 는 성공을 돌려줬는데
    자산은 남지 않았고 수만 올랐다 — 실측 `durable ['seed'] · 1 -> 2`). 지금: B 는 A 가 끝날 때까지 연결을 만지지 못하고,
    A 의 자산과 수는 남고 B 의 것은 하나도 남지 않는다."""
    import sqlite3
    import threading
    from otai.repo import Repo
    db = str(tmp_path / "r.db")
    r = Repo(db)
    r.put(_real_copy("t-seed"), AS_OF)
    at_hold, release, log, out = threading.Event(), threading.Event(), [], {}
    real = r.conn.execute

    def execute(sql, args=()):
        me = threading.current_thread().name
        log.append((me, " ".join(sql.split()[:3])))
        if "repo_change SET" in sql:
            if me == "f44-A" and not at_hold.is_set():
                at_hold.set()                    # A: 자산 행은 보냈고 수와 commit 은 아직이다
                release.wait(20)
            if me == "f44-B":
                raise sqlite3.OperationalError("심은 실패")     # B: 자산 행을 보낸 뒤 묶음 안에서 실패한다
        return real(sql, args)

    r.conn.execute = execute

    def write(name, asset_id):
        try:
            out[name] = "returned %s" % r.put(_real_copy(asset_id), AS_OF)
        except Exception as exc:
            out[name] = "raised %s: %s" % (type(exc).__name__, exc)

    a = threading.Thread(target=write, args=("A", "t-A"), name="f44-A", daemon=True)
    b = threading.Thread(target=write, args=("B", "t-B"), name="f44-B", daemon=True)
    try:
        a.start()
        if not at_hold.wait(10):
            pytest.fail("전제 깨짐: A 가 묶음 한가운데에 오지 않았습니다")
        b.start()
        b.join(0.5)
        b_waited, b_touched = b.is_alive(), [what for who, what in log if who == "f44-B"]
        release.set()
        _f44_join([a, b])
    finally:
        release.set()
        del r.conn.execute
        r.close()
    fresh = Repo(db)
    try:
        durable, count = sorted(x["asset_id"] for x in fresh.list()), fresh.changes
    finally:
        fresh.close()
    assert (b_waited, b_touched) == (True, []), "B 가 A 의 묶음 한가운데에서 연결을 만졌습니다"
    assert out == {"A": "returned t-A", "B": "raised OperationalError: 심은 실패"}
    assert (durable, count) == (["t-A", "t-seed"], 2)
    assert [what for who, what in log if who == "f44-B"][:2] == ["SELECT created_as_of FROM", "INSERT INTO asset_row"]


def test_f44_control_a_policy_read_before_an_approval_cannot_put_the_old_policy_back(web, sandbox, monkeypatch):
    """Task 29 검토의 경쟁: T1 이 승인 **전의** 정책 파일을 읽고 견주기 직전에 서 있다. 그 사이 새 정책이 승인되고 T2 가 요청한다.
    읽고 견주는 일이 한 번에 한 요청이 아니던 때는 T2 가 새 정책으로 계산을 시작한 뒤 T1 이 옛 정책을 되돌려 놓아, T2 가 옛 정책으로
    만든 200 을 받았다(실측). 지금: T2 는 T1 이 견줄 때까지 기다리고, 새 정책의 답(FW49 = P3 · stale)을 받는다."""
    import threading
    from otai import api
    c = web()
    first = c.get("/api/actions")
    if first.status_code != 200:
        pytest.fail("전제 깨짐: 행동 큐가 답하지 않습니다")
    before, old = _lines(first, "actions").get(FW49), api.CTX["policy"].version
    real_policy, real_find = api.active_policy, api.find_exposure
    state = {"hold_policy": False, "hold_sweep": False}
    t1_read, t1_go, sweep_held, sweep_go = (threading.Event() for _ in range(4))

    def slow_policy(path):
        p = real_policy(path)
        if state["hold_policy"]:
            state["hold_policy"] = False
            t1_read.set()
            t1_go.wait(30)
        return p

    def held_find(asset, **kw):
        if state["hold_sweep"]:
            state["hold_sweep"] = False
            sweep_held.set()
            sweep_go.wait(30)
        return real_find(asset, **kw)

    monkeypatch.setattr(api, "active_policy", slow_policy)
    monkeypatch.setattr(api, "find_exposure", held_find)
    web.gates.extend([t1_go, sweep_go])
    out = {}
    t1 = threading.Thread(target=lambda: out.__setitem__("t1", c.get("/api/actions")), name="f44-t1", daemon=True)
    t2 = threading.Thread(target=lambda: out.__setitem__("t2", c.get("/api/actions")), name="f44-t2", daemon=True)
    try:
        state["hold_policy"] = True
        t1.start()
        if not t1_read.wait(10):
            pytest.fail("전제 깨짐: T1 이 정책 읽기에 오지 않았습니다")
        _approve(sandbox, "data", freshness_days=SHORT)
        new = real_policy(sandbox / "data").version
        if new == old:
            pytest.fail("전제 깨짐: 승인이 정책 버전을 바꾸지 않았습니다")
        state["hold_sweep"] = True
        t2.start()
        t2_swept_while_t1_held = sweep_held.wait(1.0)
        t1_go.set()
        sweep_go.set()
        _f44_join([t1, t2], 60)
    finally:
        t1_go.set()
        sweep_go.set()
    got_t2 = _lines(out["t2"], "actions").get(FW49)
    assert before == [("P4", "not_affected_confirmed")] and not t2_swept_while_t1_held
    assert (out["t2"].status_code, got_t2, api.CTX["policy"].version) == (200, [("P3", "stale")], new)
    assert _lines(c.get("/api/actions"), "actions").get(FW49) == [("P3", "stale")]


# ── F45 · 저장소의 문이 읽는 코드가 읽지 못하는 잎 값을 받았다 · 그런 행을 판정하다 죽으면 이유 없는 500 이었다 (ADR-052)
def _f45_rich(asset_id: str = "g") -> dict:
    """읽는 코드가 보는 칸을 전부 채운 본문 — 예시 자산(EOL)에 주소 · 담당 · 조치 근거 · 주문번호를 더했다. A1(MELSEC)에 걸린다."""
    body = _real_copy(asset_id)
    body["label"] = "프레스 3호기"
    body["identity"]["order_number"] = "R08PCPU"
    body["components"][0].update(version={"raw": "48", "state": "known"})
    body["network"].update(declared=True, addresses=[
        {"ip": "10.0.0.5", "mac": "00:11:22:33:44:55", "hostname": "plc5", "vlan": 10, "method": "import",
         "observed_at": "2026-08-20", "evidence_id": "ev-2"}])
    body["operations"]["next_maintenance_window"] = "2026-10-01"
    body["ownership"] = {"contact": "kim", "department": "생산1팀"}
    body["remediation_evidence"] = [{"advisory_id": "ICSA-26-036-02", "observed_at": "2026-08-21", "evidence_id": "ev-3"}]
    body["source"] = {"kind": "project_file"}
    return body


def _f45_siemens(asset_id: str = "g") -> dict:
    """A2(Siemens · 주문번호와 `vers:` 범위로 맞춘다)에 걸리는 본문 — 식별 · 부품 칸만 바꿔 본다."""
    body = support.load_body(asset_path("s7-1518-mfp-v316"))
    body["asset_id"], body["synthetic"] = asset_id, False
    return body


#: 칸마다 넣어 보는 값 — 비움 · 참/거짓 · 숫자 · 글자 · 목록 · 객체
F45_VALUES = [None, True, False, 0, 1, 1.5, "s", "", [], [1], ["s"], [{}], [None], {}, {"a": 1}]


def _f45_paths(node, prefix=()):
    """본문의 모든 칸의 자리 — 객체의 키와 목록의 자리를 따라 내려간다."""
    if isinstance(node, dict):
        for key, value in node.items():
            yield prefix + (key,)
            yield from _f45_paths(value, prefix + (key,))
    elif isinstance(node, list):
        for i, value in enumerate(node):
            yield prefix + (i,)
            yield from _f45_paths(value, prefix + (i,))


def _f45_set(body: dict, path: tuple, value) -> dict:
    out = json.loads(json.dumps(body))
    cur = out
    for key in path[:-1]:
        cur = cur[key]
    cur[path[-1]] = value
    return out


def _f45_mutants() -> dict:
    """{asset_id: (칸의 자리, 넣은 값, 본문)} — 채운 본문의 칸 하나만 바꾼 본문 전부. 두 번째 본문은 식별 · 부품 칸만."""
    out, n = {}, 0
    for base, keep in ((_f45_rich(), lambda p: True), (_f45_siemens(), lambda p: p[0] in ("identity", "components"))):
        for path in _f45_paths(base):
            if path == ("asset_id",) or not keep(path):
                continue
            for value in F45_VALUES:
                n += 1
                out["g%04d" % n] = (".".join(map(str, path)), value, _f45_set(base, path, value) | {"asset_id": "g%04d" % n})
    return out


def _f45_door(r, mutants: dict) -> tuple:
    """본문을 저장소의 문에 넣어 본다. (받은 것 {id: (자리, 값)}, 거절한 것 {id: 이유}). 입력 오류가 아닌 예외는 그대로 올라간다."""
    accepted, refused = {}, {}
    for aid, (path, value, body) in mutants.items():
        try:
            r.put(body, AS_OF)
            accepted[aid] = (path, value)
        except ValueError as exc:
            refused[aid] = str(exc)
    return accepted, refused


F45_PAGES = {
    # 자산 하나를 읽는 길 — 저장된 본문을 그대로 읽거나(본문 · 마인드맵) 엔진으로 판정한다
    "body": "/api/assets/{id}",
    "findings": "/api/assets/{id}/findings",
    "findings-at-an-earlier-date": "/api/assets/{id}/findings?as_of=2026-01-01",
    "mindmap": "/api/assets/{id}/mindmap",
    "vulnerability": "/api/vulnerabilities/ICSA-26-036-02?asset_id={id}",
    "vulnerability-siemens": "/api/vulnerabilities/ICSA-26-071-04?asset_id={id}",
    "attack-paths": "/api/graphs/attack-paths?asset_id={id}",
}
F45_WHOLE = ["/api/assets", "/api/context", "/api/actions", "/api/actions?lens=security&topology=false", "/api/actions.csv",
             "/api/exposures", "/api/timeline/diff?before=2026-02-01", "/api/ops"]


def _f45_inventory(sandbox: Path, db: Path) -> tuple:
    """저장소를 읽는 또 하나의 길 — `scripts/inventory.py` 를 그 DB 로 돌린다. (rc, 표준 출력, 표준 오류)."""
    import os
    import subprocess
    import sys
    env = {**os.environ, "PYTHONPATH": str(REPO), "PYTHONUTF8": "1"}
    p = subprocess.run([sys.executable, "-X", "utf8", str(REPO / "scripts" / "inventory.py"),
                        "--db", str(db), "--advisory", "data/csaf/cisa/2026"],
                       cwd=sandbox, env=env, capture_output=True, timeout=300)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


def test_f45_no_body_the_door_accepts_stops_a_reader(web, sandbox, tmp_path):
    """**문이 받은 본문은 어느 읽는 곳도 세우지 않는다** — 채운 본문의 칸 하나하나에 틀린 모양의 값(비움 · 참/거짓 · 숫자 · 글자 ·
    목록 · 객체)을 넣어 본다. 문이 이유와 함께 거절하거나, 받았으면 그 자산을 읽는 길 전부 · 저장소 전체를 읽는 길 전부 ·
    `scripts/inventory.py` 가 답한다. 관측을 더할 때 다시 쓰는 본문도 문을 지난다. 고치기 전: 받은 본문 가운데 70개가 발견 ·
    마인드맵 · 취약점 화면을 500 으로, 전수 계산을 503 으로 만들었고(`remediation_evidence: [1]` · 숫자 `lifecycle_status` ·
    숫자 주문번호 …), 제조사가 목록인 본문은 inventory.py 를 추적 출력으로 세웠다(실측)."""
    from otai import api
    from otai.ask import apply_answer
    from otai.model import asset_from_dict
    from otai.repo import check_body
    mutants, state = _f45_mutants(), {}

    def prepare(r):
        with r.conn.atomic():                       # 받은 본문을 한 번에 올린다 — 문(put)은 본문마다 그대로 지난다. 빠르기만 다르다
            state["accepted"], state["refused"] = _f45_door(r, mutants)

    c = web([FW48], prepare=prepare)
    accepted, refused = state["accepted"], state["refused"]
    if not (len(accepted) > 300 and len(refused) > 100):
        pytest.fail(f"전제 깨짐: 받은 것 {len(accepted)} · 거절한 것 {len(refused)} — 표가 한쪽으로 쏠렸습니다")
    whole = {url: c.get(url) for url in F45_WHOLE}
    broken = [f"{url} → {r.status_code} {r.text[:200]}" for url, r in whole.items() if r.status_code != 200]
    assert broken == [], broken[:5]
    assert whole["/api/assets"].json()["total"] == len(accepted) + 1 == whole["/api/actions"].json()["scanned"]["assets"]
    with c:                                         # 요청 약 4,900번 — 요청마다 스레드 다리를 새로 놓지 않는다(빠르기만 다르다)
        pages = {(aid, page): c.get(url.format(id=aid)) for aid in accepted for page, url in F45_PAGES.items()}
    for aid, (path, value) in accepted.items():
        for page in F45_PAGES:
            r = pages[aid, page]
            if r.status_code != 200:
                broken.append(f"{path} = {value!r}: {page} → {r.status_code} {r.text[:120]}")
        try:
            body = mutants[aid][2]
            check_body(api._asset_to_body(apply_answer(asset_from_dict(body), "firmware", "49", AS_OF), body))
        except Exception as exc:                    # noqa: BLE001
            broken.append(f"{path} = {value!r}: 관측을 더한 본문 → {type(exc).__name__}: {exc}")
    assert broken == [], (len(broken), broken[:8])
    rc, out, err = _f45_inventory(sandbox, tmp_path / "otai.db")
    assert rc == 0 and "Traceback" not in err and f"등록된 자산 {len(accepted) + 1}개" in out, (rc, err[-300:])
    unnamed = [(mutants[aid][0], why) for aid, why in refused.items() if aid not in why]
    assert unnamed == [], unnamed[:5]               # 거절의 이유는 어느 자산인지 말한다


F45_LEAVES = {
    # 문이 이제 거절하는 잎 값 — 이름 → (칸의 자리, 값, 이유에 있어야 하는 말). 고치기 전: 전부 200 으로 받았다.
    "remediation-evidence-holds-a-number": (("remediation_evidence",), [1], "remediation_evidence[0]"),      # 검토의 본문
    "remediation-evidence-is-an-object": (("remediation_evidence",), {"a": 1}, "remediation_evidence"),
    "lifecycle-status-is-a-number": (("lifecycle_status",), 5, "lifecycle_status"),
    "order-number-is-a-number": (("identity", "order_number"), 1518, "identity.order_number"),
    "evidence-id-is-a-number": (("components", 0, "evidence_id"), 7, "components[0].evidence_id"),
    "service-protocol-is-a-number": (("network", "services", 0, "protocol"), 502, "network.services[0].protocol"),
    "remote-access-is-text": (("network", "remote_access"), "vpn", "network.remote_access"),
    "safety-criticality-is-a-list": (("operations", "safety_criticality"), ["high"], "operations.safety_criticality"),
}


F45_LISTED = {
    # 목록 화면의 한 칸이 되는 값 — 제조사가 목록이면 그 값으로 묶어 세는 inventory.py 가 죽었다(웹은 섰다 · 실측). 같은 줄의 나머지
    # 셋(제품군 · 모델 · 버전)은 죽지는 않았다 — 한 칸에 목록 · 객체가 실리지 않게 같이 막는다. 숫자는 전처럼 받는다.
    "vendor-is-a-list": (("identity", "vendor_raw"), ["Siemens"], "identity.vendor_raw"),
    "model-is-an-object": (("identity", "model_raw"), {"a": 1}, "identity.model_raw"),
    "family-is-a-list": (("identity", "family_raw"), ["s"], "identity.family_raw"),
    "version-is-a-list": (("components", 0, "version", "raw"), [48], "components[0].version.raw"),
}


@pytest.mark.parametrize("leaf", sorted({**F45_LEAVES, **F45_LISTED}))
def test_f45_the_store_door_refuses_a_leaf_value_the_readers_cannot_read(web, leaf):
    """문이 그 칸과 받은 값을 말하며 400 으로 돌려보내고 웹은 그대로 선다. 고치기 전: 200 으로 받은 뒤 그 자산의 발견 화면이
    500 이거나 행동 큐가 503 이었다(목록 화면의 칸 넷은 받아서 목록에 그대로 실었다 — 제조사는 inventory.py 를 세웠다)."""
    path, value, word = {**F45_LEAVES, **F45_LISTED}[leaf]
    c = web()
    r = c.post("/api/assets", json=_f45_set(_f45_rich("x-leaf"), path, value))
    assert r.status_code == 400 and "x-leaf" in r.text and word in r.json()["detail"], (r.status_code, r.text[:200])
    assert _f23_state(c) == {"assets": 200, "context": 200, "actions": 200, "exposures": 200, "stored": 12}


F45_BLANKS = [(("lifecycle_status",), None), (("identity", "order_number"), None), (("components", 0, "evidence_id"), None),
              (("network", "remote_access"), None),
              (("operations", "safety_criticality"), None), (("remediation_evidence",), None), (("remediation_evidence",), [])]


def test_f45_control_a_blank_in_the_same_places_is_still_unknown_not_an_error(web):
    """대조군: **오타는 오류, 빈칸은 미확인** — 같은 칸을 비우면(null · 빈 목록) 받는다. 숫자인 종류 · 공장 · 구역도 전처럼 받는다(F23)."""
    c = web()
    bodies = [_f45_set(_f45_rich(f"x-blank-{i}"), path, value) for i, (path, value) in enumerate(F45_BLANKS)]
    bodies.append({**_f45_rich("x-numbers"), "asset_type": 7, "location": {"factory": 3, "zone": 4.5},
                   "identity": {"vendor_raw": 1, "family_raw": 2, "model_raw": 1518}})
    got = [c.post("/api/assets", json=b).status_code for b in bodies]
    assert got == [200] * len(bodies), got
    assert _f23_state(c) == {"assets": 200, "context": 200, "actions": 200, "exposures": 200, "stored": 12 + len(bodies)}
    assert [c.get(f"/api/assets/{b['asset_id']}/findings").status_code for b in bodies] == [200] * len(bodies)


def test_f45_a_blank_service_protocol_is_unknown_not_a_500(web):
    """서비스의 `protocol` 을 비우면(null) 키를 뺀 것과 같다 — 모르는 프로토콜이다. 고치기 전: 문이 받고 그 자산의 발견 화면이 500 이었다."""
    c = web()
    blank, absent = (_f45_set(_f45_rich(aid), ("network", "services", 0, "protocol"), None) for aid in ("x-blank", "x-absent"))
    del absent["network"]["services"][0]["protocol"]
    if [c.post("/api/assets", json=b).status_code for b in (blank, absent)] != [200, 200]:
        pytest.fail("전제 깨짐: 문이 본문을 받지 않습니다")
    seen = {aid: c.get(f"/api/assets/{aid}/findings") for aid in ("x-blank", "x-absent")}
    assert [r.status_code for r in seen.values()] == [200, 200], {a: r.text[:120] for a, r in seen.items()}
    rows = [[(f["advisory_id"], f["status"], f["bucket"]) for f in r.json()["findings"]] for r in seen.values()]
    assert rows[0] == rows[1] and _f23_state(c)["actions"] == 200


def test_f45_control_what_this_tool_writes_itself_passes_the_door(sandbox):
    """대조군: 이 도구가 만드는 본문은 문을 지난다 — 예시 자산 12대 · 자산대장 가져오기가 만든 본문 · 질문에 답해 다시 쓴 본문."""
    from otai import api
    from otai.ask import apply_answer
    from otai.csvimport import build_report
    from otai.model import asset_from_dict
    from otai.repo import check_body
    bodies = [support.load_body(asset_path(a)) for a in ASSET_IDS]
    bodies += [r.asset for r in build_report(sandbox / support.CSV_SAMPLE).results if r.action == "create"]
    for body in list(bodies):
        for field, value in (("firmware", "49"), ("lifecycle_status", "EOL"), ("operations.safety_criticality", "high"),
                             ("identity.order_number", "R08PCPU"), ("network", {"modbus_plain": True, "remote": True})):
            bodies.append(api._asset_to_body(apply_answer(asset_from_dict(body), field, value, AS_OF), body))
    for body in bodies:
        check_body(body)
    assert len(bodies) > 60


def _f45_stored(path: tuple, value, asset_id: str = "x-stored"):
    """검사를 거치지 않고 들어온 행 — 읽을 수 있는 본문을 넣은 뒤 본문 칸에서 잎 값 하나만 바꾼다."""
    def prepare(r):
        r.put(_f45_rich(asset_id), AS_OF)
        r.conn.execute("UPDATE asset_row SET body_json = ? WHERE asset_id = ?",
                       (json.dumps(_f45_set(_f45_rich(asset_id), path, value), ensure_ascii=False), asset_id))
        r.conn.commit()
    return prepare


F45_STORED_PAGES = {
    "findings": "/api/assets/x-stored/findings",
    "mindmap": "/api/assets/x-stored/mindmap",
    "vulnerability": "/api/vulnerabilities/ICSA-26-036-02?asset_id=x-stored",
    "timeline-diff": "/api/timeline/diff?before=2026-02-01",
}


# 원격접속이 글자인 행은 고치기 전에도 전수 계산이 자산별 단계에서 걸러 자산을 말했다(판정 화면은 그 칸을 읽지 않는다) — 대조군이다
@pytest.mark.parametrize("leaf", sorted(F45_LEAVES))
def test_f45_a_stored_row_the_engine_cannot_judge_is_named_instead_of_a_500(web, leaf):
    """이미 저장된 그런 행(문이 생기기 전 · 다른 도구가 쓴 행)을 엔진으로 판정하는 곳은 이유 없는 500 도, 자산을 말하지 않는 503 도
    아니다 — **그 자산과 고치는 길을 말하는** 503 이다(읽는 단계의 실패 F23 과 같다). 판정 화면 넷과 전수 계산을 읽는 곳 넷을 본다.
    고치기 전: 본문은 읽히고 판정하다 죽어 500 이었고, 전수 계산이 뒤 단계에서 실패하면 자산을 말하지 못했다(F37 은 그 한 모양)."""
    path, value, _word = F45_LEAVES[leaf]
    c = web([FW48], prepare=_f45_stored(path, value))
    seen = {**{page: c.get(url) for page, url in F45_STORED_PAGES.items()}, **{reader: _read(c, reader) for reader in READERS}}
    if 503 not in [r.status_code for r in seen.values()] and 500 not in [r.status_code for r in seen.values()]:
        pytest.fail("전제 깨짐: 그 행이 아무것도 세우지 않습니다 — 이 테스트가 공허합니다")
    odd = {name: (r.status_code, r.text[:160]) for name, r in seen.items()
           if not (r.status_code == 200 or (r.status_code == 503 and "x-stored" in r.text and "고쳐 넣거나 지" in r.text))}
    assert odd == {}, odd


def test_f45_an_observation_refused_because_of_the_stored_row_says_so(web):
    """관측을 더하다가 문이 거절했는데 까닭이 **이미 저장된 행**이면(문이 생기기 전에 든 숫자 id) 400 이 그렇게 말한다 —
    보낸 관측을 고쳐서는 풀리지 않는다. 고치기 전: 문의 문장만 있어 보낸 값이 틀린 것처럼 읽혔다."""
    def prepare(r):
        r.put({"asset_id": "x-num", "asset_type": "plc"}, AS_OF)
        r.conn.execute("UPDATE asset_row SET asset_id = ?, body_json = ? WHERE asset_id = ?",
                       ("5", json.dumps({"asset_id": 5, "asset_type": "plc"}), "x-num"))
        r.conn.commit()
    r = web([FW48], prepare=prepare).post("/api/assets/5/observations", json={"field": "firmware", "value": "1.0"})
    assert r.status_code == 400 and "asset_id" in r.json()["detail"] and "이미 저장된" in r.json()["detail"], (r.status_code, r.text[:240])


def test_f45_control_an_observation_on_a_readable_row_is_stored(web):
    """대조군: 읽을 수 있는 행에 더한 관측은 그대로 들어간다."""
    r = web([FW48]).post(f"/api/assets/{FW48}/observations", json={"field": "firmware", "value": "49"})
    assert r.status_code == 200 and r.json()["body"]["components"][0]["version"] == {"raw": "49"}


# ── F36 · 저장소의 문이 엔진이 읽지 못하는 잎 값(숫자인 lifecycle_status)을 받는다 — 받은 뒤 행동 큐가 503 이 된다
def test_f36_the_store_door_refuses_a_leaf_value_the_engine_cannot_read(web):
    """F23 의 문은 그릇(객체 · 목록)의 모양만 본다. `lifecycle_status` 가 숫자인 본문은 받지만 엔진은 그 값을 읽지 못한다 —
    문이 이유와 함께 400 으로 돌려보내야 웹이 선다. 고치기 전: 200 으로 받고 행동 큐 · 노출 목록이 503 이 됐다(지우면 풀렸다). F45 가 닫았다."""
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


def test_f37_a_sweep_that_fails_after_the_per_asset_step_names_the_asset(web):
    """전수 계산이 실패하면 503 이 '어느 자산인지와 고치는 길' 을 말한다(F15 · F23). 고치기 전: 자산을 하나씩 읽는 단계 **뒤**(강제규칙
    짝짓기)에서 실패하면 파이썬 오류 문장만 있었다 — `'int' object has no attribute 'lower'`."""
    r = web([FW48], prepare=_f37_stored_leaf).get("/api/actions")
    if r.status_code != 503:
        pytest.fail(f"전제 깨짐: 행동 큐가 503 이 아닙니다 ({r.status_code})")
    assert "x-life" in r.text, r.text[:300]


def test_f37_control_a_failure_in_the_per_asset_step_already_names_the_asset(web):
    """대조군(F15): 자산을 하나씩 읽는 단계의 실패(`network` 가 숫자)는 이미 그 자산을 말한다."""
    r = web([FW49, FW48], prepare=_stored_unreadable_row).get("/api/actions")
    assert r.status_code == 503 and FW49 in r.text


def test_f37_a_failure_planted_in_the_pairing_step_names_the_asset_of_a_readable_row(web, monkeypatch):
    """F37 을 F36 과 따로 본다: **문을 지나는 멀쩡한 본문**(예시 fw49)인데 뒤 단계(강제규칙 짝짓기 — 전수 계산에서 우선순위를
    매기는 곳은 거기뿐이다)에서 그 자산을 매기다 실패하게 심는다. 503 은 그 자산을 말하고 다른 자산을 탓하지 않는다.
    문이 숫자 `lifecycle_status` 를 거절하게만 고쳐서는 이 테스트가 통과하지 않는다. 고치기 전: 심은 문장만 있고 자산이 없었다."""
    from otai import api
    real = api.evaluate_priority

    def planted(d, asset, **kw):
        if asset.asset_id == FW49:
            raise RuntimeError("심은 짝짓기 실패")
        return real(d, asset, **kw)

    monkeypatch.setattr(api, "evaluate_priority", planted)
    r = web([FW48, FW49]).get("/api/actions")
    if r.status_code != 503 or "심은 짝짓기 실패" not in r.text:
        pytest.fail(f"전제 깨짐: 심은 실패가 503 으로 나오지 않았습니다 ({r.status_code} {r.text[:160]})")
    assert FW49 in r.text and FW48 not in r.text, r.text[:300]


# ── F46 · 웹의 자산대장 · 프로젝트 파일 적용이 중간에 실패하면 반만 들어가고 감사 기록이 없었다 · --seed 의 저장 단계 실패가 전부 '입력 오류' 였다 (ADR-052)
F46_CSV = "asset_id,note\nrv-ok,\nrv-bad,s\nrv-ok2,\n"
F46_MAPPING = {"asset_id": "asset_id", "note": "identity"}     # note 칸이 그릇(identity)을 글자로 덮는다 — 검토의 요청 그대로


def _f46_stored(c, prefix: str) -> list:
    return sorted(x["asset_id"] for x in c.get("/api/assets").json()["items"] if x["asset_id"].startswith(prefix))


def _f46_audit(action: str) -> list:
    """웹이 쓰는 감사 저장소에 남은 그 행위의 기록 — [detail]."""
    from otai import api
    return [json.loads(e["detail_json"]) for e in api.CTX["store"].events(action)]


def test_f46_csv_preview_shows_a_row_the_store_door_will_refuse_as_an_error(web):
    """미리보기가 '만들 자산' 이라고 보인 행은 적용하면 들어가야 한다 — 저장소의 문이 거절할 행은 미리보기에서 이유와 함께 **오류**다.
    고치기 전: 미리보기는 '생성' 이라 하고 적용은 그 행에서 500 이었다."""
    r = web().post("/api/assets/import", json={"csv": F46_CSV, "mapping": F46_MAPPING})
    if r.status_code != 200:
        pytest.fail(f"전제 깨짐: 미리보기 {r.status_code} {r.text[:160]}")
    rows = {p["asset_id"]: (p["action"], p["message"]) for p in r.json()["preview"]}
    assert [rows[a][0] for a in ("rv-ok", "rv-bad", "rv-ok2")] == ["create", "error", "create"], rows
    assert "rv-bad" in rows["rv-bad"][1] and (r.json()["created"], r.json()["errors"]) == (2, 1), (rows["rv-bad"], r.json()["errors"])


def test_f46_csv_apply_stores_what_the_preview_showed_and_records_it(web):
    """적용은 미리보기가 '생성' 이라고 보인 행을 넣고 감사 기록 하나를 남긴다 — 문이 거절한 행은 오류로 돌려준다.
    고치기 전: 500 이었고, 앞의 행(rv-ok)만 들어갔고, 감사 기록(`import_applied`)이 없었다 — 기록 없는 쓰기."""
    c = web()
    r = c.post("/api/assets/import", json={"csv": F46_CSV, "mapping": F46_MAPPING, "apply": True})
    assert r.status_code == 200 and (r.json()["applied"], r.json()["created"]) == (True, 2), (r.status_code, r.text[:200])
    assert _f46_stored(c, "rv-") == ["rv-ok", "rv-ok2"]
    assert [(d["created"], d["csv_sha256"] == r.json()["csv_sha256"]) for d in _f46_audit("import_applied")] == [(2, True)]
    assert _f23_state(c) == {"assets": 200, "context": 200, "actions": 200, "exposures": 200, "stored": 14}


def _f46_fail_the_second_put(monkeypatch, exc: Exception) -> list:
    """웹이 쓰는 저장소의 문이 두 번째 자산에서 실패하게 한다(디스크 · 잠금 · 버그 — 입력 탓이 아닌 실패). 부른 id 를 돌려준다."""
    from otai import api
    repo, calls = api.CTX["repo"], []
    real = repo.put

    def put(body, as_of):
        calls.append(body["asset_id"])
        if len(calls) == 2:
            raise exc
        return real(body, as_of)

    monkeypatch.setattr(repo, "put", put)
    return calls


def _f46_fail_the_audit(monkeypatch, action: str) -> None:
    """감사 기록 쓰기가 그 행위에서 실패하게 한다."""
    from otai import api
    store = api.CTX["store"]
    real = store.log

    def log(name, **kw):
        if name == action:
            raise RuntimeError("심은 감사 기록 실패")
        return real(name, **kw)

    monkeypatch.setattr(store, "log", log)


F46_PLAIN_CSV = "asset_id,model\nrv-a,R08PCPU\nrv-b,R08PCPU\nrv-c,R08PCPU\n"


@pytest.mark.parametrize("failure", ["the-store", "the-audit-record"])
def test_f46_csv_apply_is_all_or_nothing(web, monkeypatch, failure):
    """적용이 중간에 실패하면 **하나도 들어가지 않는다** — 저장이 실패하든 감사 기록이 실패하든. 고치기 전: 저장이 두 번째 행에서
    실패하면 첫 행이 남았고(감사 기록 없이), 감사 기록이 실패하면 세 행이 전부 기록 없이 남았다."""
    c = web()
    if c.get("/api/actions").status_code != 200:
        pytest.fail("전제 깨짐: 행동 큐가 답하지 않습니다")
    with monkeypatch.context() as m:
        if failure == "the-store":
            _f46_fail_the_second_put(m, RuntimeError("심은 저장 실패"))
        else:
            _f46_fail_the_audit(m, "import_applied")
        r = c.post("/api/assets/import", json={"csv": F46_PLAIN_CSV, "apply": True})
    if r.status_code < 500:
        pytest.fail(f"전제 깨짐: 심은 실패가 나지 않았습니다 ({r.status_code})")
    assert (_f46_stored(c, "rv-"), _f46_audit("import_applied")) == ([], [])
    assert _f23_state(c) == {"assets": 200, "context": 200, "actions": 200, "exposures": 200, "stored": 12}


def test_f46_control_a_clean_csv_apply_stores_every_row_and_records_it(web):
    """대조군: 실패가 없으면 세 행이 들어가고 감사 기록 하나가 남는다(전부터)."""
    c = web()
    r = c.post("/api/assets/import", json={"csv": F46_PLAIN_CSV, "apply": True})
    assert r.status_code == 200 and r.json()["created"] == 3 and _f46_stored(c, "rv-") == ["rv-a", "rv-b", "rv-c"]
    assert [d["created"] for d in _f46_audit("import_applied")] == [3]


F46_PROJECT = """<?xml version="1.0" encoding="utf-8"?>
<Project Name="line1">
  <Device Name="PLC_A" OrderNumber="6ES7518-4AX00-1AB0" FirmwareVersion="V3.1.6"/>
  <Device Name="PLC_B" OrderNumber="6ES7516-3AN02-0AB0" FirmwareVersion="V2.9.4"/>
  <Device Name="PLC_C" OrderNumber="6ES7515-2AM02-0AB0" FirmwareVersion="V2.9.4"/>
</Project>"""
F46_DEVICES = ["6es7515-2am02-0ab0-plc-c", "6es7516-3an02-0ab0-plc-b", "6es7518-4ax00-1ab0-plc-a"]


def _f46_project(c, **extra):
    """테스트가 만든 프로젝트 파일(XML 한 장 — 커밋된 권고문 A2 의 주문번호 셋)을 올린다. 저장소에 견본 프로젝트 파일은 없다."""
    import base64
    return c.post("/api/assets/project-file", json={
        "filename": "line1.xml", "content_base64": base64.b64encode(F46_PROJECT.encode("utf-8")).decode("ascii"),
        "last_modified_ms": 1785542400000, **extra})


def test_f46_control_a_clean_project_file_apply_stores_every_device_and_records_it(web):
    """대조군: 프로젝트 파일 적용이 실제로 돈다 — 미리보기는 쓰지 않고, 적용은 알아본 장비 셋을 넣고 감사 기록 하나를 남긴다.
    넣은 자산은 설정값(`project_file`)이라 확정 판정에 닿지 않는다(ADR-038). 읽는 곳이 새 자산으로 다시 답한다(F15)."""
    c = web()
    dry = _f46_project(c)
    assert dry.status_code == 200 and sorted(d["asset_id"] for d in dry.json()["devices"]) == F46_DEVICES, dry.text[:200]
    assert (dry.json()["applied"], _f46_stored(c, "6es7"), len(_f46_audit("project_file_scanned"))) == (False, [], 1)
    r = _f46_project(c, apply=True)
    assert r.status_code == 200 and (r.json()["applied"], r.json()["created"]) == (True, 3), r.text[:200]
    assert _f46_stored(c, "6es7") == F46_DEVICES
    assert [(d["created"], d["sha256"] == r.json()["sha256"]) for d in _f46_audit("project_file_applied")] == [(3, True)]
    body = c.get(f"/api/assets/{F46_DEVICES[2]}").json()["body"]
    assert body["components"][0]["method"] == "project_file" and body["components"][0]["version"]["raw"] == "V3.1.6"
    assert set(F46_DEVICES) <= set(_lines(c.get("/api/actions"), "actions"))


@pytest.mark.parametrize("failure", ["the-store", "the-audit-record"])
def test_f46_project_file_apply_is_all_or_nothing(web, monkeypatch, failure):
    """프로젝트 파일 적용도 같다 — 중간에 실패하면 하나도 들어가지 않는다. 고치기 전: 첫 장비가 기록 없이 남았다."""
    c = web()
    with monkeypatch.context() as m:
        if failure == "the-store":
            _f46_fail_the_second_put(m, RuntimeError("심은 저장 실패"))
        else:
            _f46_fail_the_audit(m, "project_file_applied")
        r = _f46_project(c, apply=True)
    if r.status_code < 500:
        pytest.fail(f"전제 깨짐: 심은 실패가 나지 않았습니다 ({r.status_code})")
    assert (_f46_stored(c, "6es7"), _f46_audit("project_file_applied")) == ([], [])
    assert _f23_state(c) == {"assets": 200, "context": 200, "actions": 200, "exposures": 200, "stored": 12}


def _f46_seed(tmp_path: Path, **files) -> Path:
    return _f17b_folder(tmp_path, "seed", **files)


def _f46_import(r, *folders):
    """`import_dirs` 를 부르고 (예외 또는 None, 저장된 수)를 돌려준다."""
    try:
        r.import_dirs(list(folders), AS_OF)
        return None, r.count()
    except Exception as exc:                        # noqa: BLE001
        return exc, r.count()


def test_f46_a_seed_folder_that_cannot_be_listed_stops_the_seed(tmp_path, monkeypatch):
    """있지만 **목록을 읽을 수 없는** 폴더(권한 등)는 '자산 0건' 이 아니다 — 폴더와 이유를 말하고 멈춘다. 고치기 전: 파일 찾기가
    그 오류를 삼켜 '0건' 으로 지나갔고 빈 저장소로 서버가 떴다(없는 폴더 F17b 와 같은 모양)."""
    import os
    from otai.repo import Repo
    good, locked = _f17b_folder(tmp_path, "good", a=("t-a", "plc")), _f17b_folder(tmp_path, "locked", b=("t-b", "plc"))
    real = os.scandir

    def scandir(path="."):
        if Path(path).resolve() == locked.resolve():
            raise PermissionError(13, "Permission denied", str(path))
        return real(path)

    monkeypatch.setattr(os, "scandir", scandir)
    r = Repo(str(tmp_path / "r.db"))
    try:
        exc, stored = _f46_import(r, good, locked)
        assert isinstance(exc, ValueError) and "locked" in str(exc) and "Permission denied" in str(exc), repr(exc)
        assert stored == 0 and "아무것도 넣지 않았습니다" in str(exc) and chr(10) not in str(exc)
    finally:
        r.close()


def test_f46_a_duplicate_id_is_reported_even_when_one_of_the_files_has_another_problem(tmp_path):
    """문제는 **한 번에 전부** 말한다(F17 · F17b) — 같은 id 의 두 파일 가운데 하나가 다른 까닭으로도 읽히지 않으면, 그 까닭과 겹침을
    함께 말한다. 고치기 전: 겹침은 검사를 지난 파일끼리만 봐서, 그 파일을 고치고 다시 돌려야 겹침이 나왔다."""
    from otai.repo import Repo
    d = _f46_seed(tmp_path, a=("t-dup", "plc"), c=("t-ok", "plc"))
    (d / "b.json").write_text(json.dumps({"asset_id": "t-dup", "components": "oops"}), encoding="utf-8")
    r = Repo(str(tmp_path / "r.db"))
    try:
        exc, stored = _f46_import(r, d)
        msg = str(exc)
        assert isinstance(exc, ValueError) and stored == 0, repr(exc)
        assert "읽지 못하는 파일이 1개" in msg and "같은 asset_id" in msg and "t-dup" in msg and "a.json" in msg and "b.json" in msg, msg
    finally:
        r.close()


def _f46_plant(monkeypatch, r, where: str):
    """저장 단계의 **입력 탓이 아닌** 실패를 심는다 — 두 번째 자산을 넣다가 · 묶음을 열다가 · 묶음을 올리다가(commit)."""
    planted = RuntimeError("심은 저장 실패")
    if where == "the-second-file":
        real, calls = r.put, []

        def put(body, as_of):
            calls.append(body["asset_id"])
            if len(calls) == 2:
                raise planted
            return real(body, as_of)
        monkeypatch.setattr(r, "put", put)
    elif where == "opening-the-bundle":
        @contextlib.contextmanager
        def atomic():
            raise planted
            yield                                   # pragma: no cover
        monkeypatch.setattr(r.conn, "atomic", atomic)
    else:
        real_atomic, level = r.conn.atomic, [0]

        @contextlib.contextmanager
        def atomic():
            level[0] += 1
            try:
                with real_atomic():
                    yield
                    if level[0] == 1:               # 바깥 묶음이 끝나는 자리 — 올리기(commit) 직전에 실패한다(되돌려진다)
                        raise planted
            finally:
                level[0] -= 1
        monkeypatch.setattr(r.conn, "atomic", atomic)
    return planted


F46_BLAMED = {"the-second-file": "b.json", "opening-the-bundle": None, "committing-the-bundle": None}


@pytest.mark.parametrize("where", sorted(F46_BLAMED))
def test_f46_a_store_failure_while_seeding_is_not_called_an_input_error(tmp_path, monkeypatch, where):
    """저장 단계의 실패가 입력 탓이 아니면(디스크 · 잠금 · 프로그램의 버그) **입력 오류가 아니다** — 명령줄이 한 줄로 줄이지 않고,
    원래 예외가 사슬로 남는다. 어느 파일을 넣다가 났는지는 그때만 말한다(묶음을 열거나 올리다가 난 실패는 파일 탓이 아니다).
    고치기 전: 어떤 예외든 `SeedError`(입력 오류)로 싸서 심은 버그가 '입력 오류 한 줄' 이 됐고, 묶음을 열다가 나면
    'None 을(를) 넣지 못했습니다', 올리다가 나면 마지막 파일을 탓했다. 반만 든 저장소가 남지 않는 것은 그대로다(F17b)."""
    from otai.repo import Repo
    d = _f46_seed(tmp_path, a=("t-a", "plc"), b=("t-b", "hmi"), c=("t-c", "plc"))
    r = Repo(str(tmp_path / "r.db"))
    try:
        planted = _f46_plant(monkeypatch, r, where)
        exc, stored = _f46_import(r, d)
        monkeypatch.undo()
        msg = str(exc)
        assert exc is not None and not isinstance(exc, ValueError) and exc.__cause__ is planted, repr(exc)
        assert "심은 저장 실패" in msg and "아무것도 넣지 않았습니다" in msg and chr(10) not in msg, msg
        blamed = [name for name in ("a.json", "b.json", "c.json", "None") if name in msg]
        assert blamed == ([F46_BLAMED[where]] if F46_BLAMED[where] else []), msg
        assert (stored, r.changes) == (0, 0)
    finally:
        r.close()


def test_f46_a_planted_bug_in_the_store_step_reaches_the_command_line_as_itself(sandbox, tmp_path, monkeypatch):
    """명령줄: `web --seed` 의 저장 단계에 심은 버그는 한 줄 입력 오류(종료 문장)가 아니라 **그 예외 그대로** 나온다 —
    추적 출력은 프로그램의 버그에만 쓴다(O9)는 약속의 반대쪽이다. 고치기 전: `SystemExit("… 저장소에 넣지 못했습니다 …")` 한 줄."""
    from otai import repo as repo_mod
    d = _f46_seed(tmp_path, a=("t-a", "plc"), b=("t-b", "hmi"))
    planted, real, calls = RuntimeError("심은 저장 실패"), repo_mod.Repo.put, []

    def put(self, body, as_of):
        calls.append(body["asset_id"])
        if len(calls) == 2:
            raise planted
        return real(self, body, as_of)

    monkeypatch.setattr(repo_mod.Repo, "put", put)
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: pytest.fail("서버를 띄우려 했습니다"))
    try:
        result = run_cli("web", "--db", tmp_path / "seed.db", "--advisory", A1, "--topology", TOPOLOGY, "--kev", KEV,
                         "--seed", d, "--as-of", AS_OF, "--no-open")
        outcome = ("exit", result.rc)
    except Exception as exc:                        # noqa: BLE001
        outcome = ("raised", exc.__cause__ is planted or exc is planted)
    assert outcome == ("raised", True), outcome


def test_f46_control_an_input_error_at_the_store_step_is_still_one_line(tmp_path, monkeypatch):
    """대조군: 저장 단계의 실패가 **입력 오류**면(문이 그 본문을 거절한다) 전처럼 파일을 말하는 한 줄 입력 오류다."""
    from otai.repo import BadAssetBody, Repo
    d = _f46_seed(tmp_path, a=("t-a", "plc"), b=("t-b", "hmi"))
    r = Repo(str(tmp_path / "r.db"))
    real, calls = r.put, []

    def put(body, as_of):
        calls.append(body["asset_id"])
        if len(calls) == 2:
            raise BadAssetBody("심은 입력 오류")
        return real(body, as_of)

    monkeypatch.setattr(r, "put", put)
    try:
        msg = _rejection(r.import_dir, d, AS_OF)
        assert "b.json" in msg and "심은 입력 오류" in msg and "아무것도 넣지 않았습니다" in msg and chr(10) not in msg, msg
        assert (r.count(), r.changes) == (0, 0)
    finally:
        r.close()


def test_f46_control_the_same_folder_spelled_two_ways_is_read_once(tmp_path, monkeypatch):
    """대조군(F17b): 같은 폴더를 **다른 철자로** 두 번 줘도(상대 경로 · `..` 를 거친 경로) 한 번만 읽는다 — 겹치는 id 가 아니다."""
    from otai.repo import Repo
    d = _f46_seed(tmp_path, a=("t-a", "plc"), b=("t-b", "hmi"))
    monkeypatch.chdir(tmp_path)
    r = Repo(str(tmp_path / "r.db"))
    try:
        assert r.import_dirs([d, Path("seed"), tmp_path / "other" / ".." / "seed"], AS_OF) == 2
        assert sorted(x["asset_id"] for x in r.list()) == ["t-a", "t-b"]
    finally:
        r.close()


def test_f46_control_more_than_ten_duplicate_ids_are_counted_not_listed(tmp_path):
    """대조군(F17b): 겹치는 id 가 열 개를 넘으면 열 개까지 이름을 대고 나머지는 수로 말한다(' / 외 N개')."""
    from otai.repo import Repo
    d1 = _f17b_folder(tmp_path, "one", **{f"f{i:02d}": (f"t-{i:02d}", "plc") for i in range(12)})
    d2 = _f17b_folder(tmp_path, "two", **{f"g{i:02d}": (f"t-{i:02d}", "hmi") for i in range(12)})
    r = Repo(str(tmp_path / "r.db"))
    try:
        msg = _rejection(r.import_dirs, [d1, d2], AS_OF)
        assert "t-00:" in msg and "t-09:" in msg and "t-10:" not in msg and " / 외 2개" in msg and r.count() == 0, msg
    finally:
        r.close()


def test_f46_control_more_than_five_unreadable_rows_are_counted_not_listed(web):
    """대조군(F23): 읽지 못하는 저장된 행이 다섯을 넘으면 다섯까지 이름을 대고 나머지는 수로 말한다('외 N건') — 수는 앞에 있다."""
    def prepare(r):
        for i in range(7):
            _f23_legacy("components-is-a-string", f"x-legacy-{i}")(r)
    r = web([FW48], prepare=prepare).get("/api/actions")
    assert r.status_code == 503 and "7건" in r.text and "x-legacy-4" in r.text and "x-legacy-5" not in r.text and "외 2건" in r.text, r.text[:300]


def test_f46_control_an_unreadable_row_is_listed_as_l0_not_synthetic_with_its_columns(web):
    """대조군(F23): 목록이 읽지 못한 행은 표의 열(종류 · 공장 · 구역 · 갱신 시점)을 그대로 싣고, 단계는 L0, 예시가 아니라고 싣는다
    ('예시 지우기' 가 지우지 않는다) — 이유는 `error` 칸에 고치는 길과 함께 있다."""
    c = web([FW48], prepare=_f23_legacy("components-is-a-string"))
    row = {x["asset_id"]: x for x in c.get("/api/assets").json()["items"]}["x-legacy"]
    assert (row["level"], row["synthetic"], row["factory"], row["zone"], row["asset_type"], row["updated_as_of"]) == \
        ("L0", False, "F", "Z", "plc", AS_OF), row
    assert "고쳐 넣거나 지워 주세요" in row["error"] and row["vendor"] is None
    assert c.post("/api/assets/purge-demo").json()["deleted"] == 1 and c.get("/api/assets/x-legacy").status_code == 200


def test_f46_control_a_body_nested_too_deep_is_refused_before_the_store_door(web):
    """대조군(O9b 의 표): 웹은 너무 깊이 겹친 본문(70겹)을 저장소의 문에 닿기 전에 400 으로 돌려보내고 요청 경로를 말한다."""
    c = web()
    deep = '{"asset_id": "x-deep", "note": ' + "[" * 70 + "]" * 70 + "}"
    r = c.post("/api/assets", content=deep.encode("ascii"), headers={"content-type": "application/json"})
    assert (r.status_code, r.json()) == (400, {"detail": "JSON 중첩 깊이 > 상한 64 (/api/assets)"})
    assert c.get("/api/assets/x-deep").status_code == 404


def test_f46_control_put_many_counts_every_put(tmp_path):
    """대조군: `Repo.put_many` 는 `put` 을 한 묶음으로 부를 뿐이다 — 자산마다 변경 횟수가 오르고(F15b), 문이 거절하는 본문이
    하나라도 있으면 아무것도 들어가지 않는다. (새 메서드라 고치기 전에는 없다 — 없으면 건너뛰지 않고 put 으로 같은 것을 본다.)"""
    from otai.repo import Repo
    r = Repo(str(tmp_path / "r.db"))
    try:
        put_many = getattr(r, "put_many", None) or (lambda bodies, as_of: [r.put(b, as_of) for b in bodies])
        put_many([_real_copy("t-a"), _real_copy("t-b"), _real_copy("t-c")], AS_OF)
        assert (sorted(x["asset_id"] for x in r.list()), r.changes) == (["t-a", "t-b", "t-c"], 3)
        if hasattr(r, "put_many"):
            with pytest.raises(ValueError):
                r.put_many([_real_copy("t-d"), {"asset_id": "t-e", "components": "oops"}], AS_OF)
            assert (r.count(), r.changes) == (3, 3)
    finally:
        r.close()


@pytest.mark.parametrize("second", ["another-put", "delete", "request-reads-the-change-count", "sweep-reads-the-list"])
def test_f46_nothing_gets_into_the_middle_of_a_put_many(tmp_path, second):
    """`Repo.put_many` 는 `put` 과 **같은 잠금을 묶음 전체에** 쥔다 — 첫 자산을 보낸 뒤부터 commit 까지 다른 스레드의 문장 ·
    commit 이 끼어들지 않고(F15c 의 시험 그대로), 자산마다 변경 횟수가 오른다(F15b). 웹이 `api.py` 에서 부를 수 있는 쓰기에
    이 이름을 더한 조건이다. (새 메서드라 고치기 전에는 없다.)"""
    from otai.repo import Repo
    r = Repo(str(tmp_path / "r.db"))
    real = r.conn._c
    try:
        r.put(support.load_body(asset_path(FW48)), AS_OF)
        put_many = getattr(r, "put_many", None)
        assert put_many is not None, "Repo.put_many 가 없습니다"
        watch = _WatchedSqlite(real, "INSERT INTO asset_row")
        r.conn._c = watch
        errors = _f15c_race(lambda: put_many([_real_copy("t-1"), _real_copy("t-2"), _real_copy("t-3")], AS_OF),
                            lambda: F15C_SECOND[second](r), watch)
        r.conn._c = real
        assert (watch.overlaps, errors) == ([], [])
        want = {"t-1", "t-2", "t-3"} | ({"t-second"} if second == "another-put" else set()) | (set() if second == "delete" else {FW48})
        assert {x["asset_id"] for x in r.list()} == want
        assert r.changes == 4 + (second in ("another-put", "delete"))
    finally:
        r.conn._c = real
        r.close()


# ── F30 · '같은 연결을 두 번 지나야 닿는 길' 의 이유가 'max_hops 를 올려도 확인되지 않는다' 고 단정한다
# 표적 T 까지: 같은 연결(U→V)을 두 번 지나야 하는 6홉 길(V→U 가 자격증명을 주고 V→T 가 그것을 요구) + 따로 단순한 8홉 길.
F30_REUSE6 = [("E", "A"), ("A", "U"), ("U", "V"), ("V", "U", {"grants": ["credentials"]}),
              ("V", "T", {"requires": ["credentials"]})]
F30_SIMPLE8 = [("E", "Q1"), ("Q1", "Q2"), ("Q2", "Q3"), ("Q3", "Q4"), ("Q4", "Q5"), ("Q5", "Q6"), ("Q6", "Q7"),
               ("Q7", "T")]


def test_f30_a_reuse_route_does_not_rule_out_a_longer_simple_route(tmp_path):
    """5홉 안에 경로가 없고 가장 짧은 길(6홉)은 같은 연결을 두 번 지나야 한다. 그런데 따로 단순한 8홉 길이 있어 8홉으로 보면 '예' 다
    — 그러니 이유가 'max_hops 를 올려도 확인되지 않는다' 고 단정하면 거짓이다. 전에는 그렇게 말했다(판정은 '모름' 이라 거짓 안전은
    아니지만 다음 할 일을 막았다). F47 이 두 번 지나지 않는 더 긴 길을 찾아보고 본 만큼만 말하게 했다."""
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
    그 단언은 F47 뒤에도 그대로다: 두 번 지나지 않는 길이 없다는 것을 끝까지 본 뒤에만 '올려도' 를 말한다.)"""
    topo = _f18_load(tmp_path, F30_REUSE6)
    assert [_f18_reach(topo, max_hops=h).verdict for h in (5, 8, 12)] == [Tri.UNKNOWN] * 3


# ── F47 · 경로 판정의 이유가 확인하지 않은 것을 말한다 · 진입점에 놓인 표적의 0홉 경로가 목록에서 빠진다
F47_NET = {"grants": ["network"]}
F47_SHAPES = {
    # 이름 → (엣지, 진입점). 검토 탐침 t35(S0 · S1 · S2) · t36(A · B · C)과 F18 · F30 · O13 의 모양이다.
    "S0-another-entry": ([("E", "T")], ("E", "T")),
    "S1-loop": ([("T", "A"), ("A", "T")], ("T",)),                 # 진입점 T 에서 나갔다가 되돌아온다
    "S2-another-entry-beyond-hops": (F18_CHAIN6, ("E", "T")),
    "A-through-the-device": ([("E", "T", F47_NET), ("T", "X"), ("X", "T")], ("E",)),
    "B-through-the-device-six-hops": ([("E", "A"), ("A", "B"), ("B", "C"), ("C", "T", F47_NET), ("T", "X"), ("X", "T")],
                                      ("E",)),
    "C-capable-chain-six-hops": ([("E", "T", F47_NET), ("E", "A")] + O13_CHAIN6, ("E",)),
    "reuse-only": (F18_REUSE, ("E",)),
    "reuse-and-no-capability": ([("E", "T", F47_NET)] + F18_REUSE, ("E",)),
    "reuse-six-and-simple-eight": (F30_REUSE6 + F30_SIMPLE8, ("E",)),
    "chain-six": (F18_CHAIN6, ("E",)),
    "inferred-and-observed-six": ([("E", "T", {"status": "inferred"}), ("NET", "A")] + O13_CHAIN6, ("E", "NET")),
}
# 같은 연결을 두 번 지나야 하는 5홉 길 + 따로 단순한 17홉 길 (찾아보는 상한 16홉 밖이다)
F47_SIMPLE17 = [("E", "Q01")] + [("Q%02d" % i, "Q%02d" % (i + 1)) for i in range(1, 16)] + [("Q16", "T")]


def _f47_shape(folder: Path, name: str):
    edges, entries = F47_SHAPES[name]
    return _f18_load(folder, edges, entries=entries, name="f47-%s.json" % name)


def _f47_dense(folder: Path, entries=("A", "T")):
    """A → B00..B22 → C00..C22 → T: 3홉 경로 529개(> 500) — 이름이 앞선 진입점 A 가 목록 상한을 다 쓴다 (검토 탐침 S3)."""
    edges = [("A", "B%02d" % i) for i in range(23)]
    edges += [("B%02d" % i, "C%02d" % j) for i in range(23) for j in range(23)]
    edges += [("C%02d" % j, "T") for j in range(23)]
    return _f18_load(folder, edges, entries=entries, name="f47-dense.json")


def _f47_min_hops(topo, target: str, cap=None, observed=False):
    """홉 수 · 엣지 재사용 제한 없이, 조건(능력 · 관측 엣지만)에 맞게 표적에 닿는 가장 짧은 길의 홉 수. 없으면 None."""
    frontier = {(n.node_id, frozenset({"network"})) for n in topo.entry_points}
    seen, depth = set(frontier), 0
    while frontier:
        depth += 1
        grown = set()
        for node, caps in sorted(frontier, key=lambda s: (s[0], sorted(s[1]))):
            for e in topo.out_edges(node):
                if (observed and e.status != "observed") or not set(e.requires) <= caps:
                    continue
                state = (e.dst, caps | set(e.grants))
                if e.dst == target and (cap is None or cap in state[1]):
                    return depth
                if state not in seen:
                    seen.add(state)
                    grown.add(state)
        frontier = grown
    return None


def _f47_walks(topo, target: str, max_hops: int, cap=None, observed=False):
    """엣지를 두 번 지나지 않는 길 전부 — **표적을 지나가도 된다**. [(엣지들, 그 전에 표적을 지나갔는가)] · 가지치기 없음."""
    out = []
    for entry in sorted(n.node_id for n in topo.entry_points):
        stack = [(entry, frozenset({"network"}), (), False)]
        while stack:
            node, caps, hops, passed = stack.pop()
            if len(hops) >= max_hops:
                continue
            for e in topo.out_edges(node):
                if (observed and e.status != "observed") or not set(e.requires) <= caps or any(h.key == e.key for h in hops):
                    continue
                new_caps, new_hops = caps | set(e.grants), hops + (e,)
                if e.dst == target and (cap is None or cap in new_caps):
                    out.append((new_hops, passed))
                stack.append((e.dst, new_caps, new_hops, passed or e.dst == target))
    return out


def _f47_claims(topo, target: str, max_hops: int, cap, label: str):
    """판정의 이유가 말하는 것을 하나씩 전수 열거로 확인한다. 돌려주는 것: (어긋난 곳, 확인한 주장의 종류)."""
    from otai.paths import evaluate_reachability
    r = evaluate_reachability(topo, topo.nodes[target].asset_id, as_of=AS_OF, max_hops=max_hops, require_capability=cap)
    bad, kinds = [], set()
    cause, reason = getattr(r, "cause", ""), r.reason

    def simple(hops, observed=False, with_cap=None):          # 목록에 실리는 길: 표적에 처음 닿는 데서 끝난다
        return [p for p in _f18_brute(topo, target, hops)
                if (with_cap is None or with_cap in p[3]) and (not observed or _f18_confirmed(p[2]))]

    def number(pattern):
        m = re.search(pattern, reason)
        return int(m.group(1)) if m else None

    def claim(kind, ok, what):
        kinds.add(kind)
        if not ok:
            bad.append(f"{label}: [{kind}] {what} — {reason}")

    if cause == "entry_point":
        confirmed = [p for p in simple(max_hops) if _f18_confirmed(p[2])]
        more, loops = number(r"그 밖에 관측 엣지만으로 이루어진 경로 (\d+)개"), number(r"그 가운데 (\d+)개는")
        claim("entry-point", (more or 0) == len(confirmed) - 1, "'그 밖에 N개' 가 전수와 다르다")
        claim("entry-point", (loops or 0) == sum(1 for p in confirmed if p[0] == target and p[1]),
              "'되돌아오는 경로 N개' 가 전수와 다르다")
    elif cause == "beyond_max_hops":
        shortest, some = number(r"가장 짧은 것 (\d+)홉"), number(r"찾은 것 (\d+)홉")
        claim("beyond", not simple(max_hops), "홉 수 안에 경로가 있다")
        if shortest is not None:
            claim("beyond-shortest", shortest > max_hops and bool(simple(shortest)) and not simple(shortest - 1),
                  "그 홉 수로 열거되는 가장 짧은 경로가 아니다")
        else:
            reuse = number(r"더 짧은 길\((\d+)홉\)도 있으나 같은 연결을 두 번")
            claim("beyond-found", some is not None and some > max_hops and any(len(p[1]) == some for p in simple(some)),
                  "'찾은 것 N홉' 인 경로가 없다")
            claim("beyond-found", reuse is not None and reuse == _f47_min_hops(topo, target) and not simple(reuse),
                  "'더 짧은 길은 같은 연결을 두 번 지나야 한다' 가 전수와 다르다")
    elif cause == "unlisted_path":
        reuse = number(r"같은 연결을 두 번 지나야 닿는 길이 있습니다 \((\d+)홉\)")
        claim("unlisted", reuse is not None and reuse == _f47_min_hops(topo, target) and not simple(max(reuse, max_hops)),
              "'가장 짧은 길(N홉)은 같은 연결을 두 번 지나야 한다' 가 전수와 다르다")
        upto = number(r"(\d+)홉까지 찾아도 없습니다")
        if "올려도" in reason:
            claim("unlisted-none-at-all", not simple(len(topo.edges)), "'올려도 확인되지 않는다' 는데 두 번 지나지 않는 길이 있다")
        elif upto is not None:
            claim("unlisted-none-up-to", not simple(upto) and "찾지 않았습니다" in reason, "'N홉까지 없다' 가 전수와 다르다")
        else:
            claim("unlisted-unsaid", False, "두 번 지나지 않는 길을 어디까지 봤는지 말하지 않는다")
    elif cause in ("no_capability_evidence", "unconfirmed_path") and not r.truncated:
        observed = cause == "unconfirmed_path"
        best = _f47_min_hops(topo, target, cap, observed)
        longer, why = getattr(r, "longer_hops", None), getattr(r, "longer_why", None)
        claim("tail", longer == best, f"확정할 수 있는 길의 최소 홉 수 {longer} ≠ 전수 {best}")
        if longer is not None and getattr(r, "longer_listable", False):
            claim("tail-listable", longer > max_hops and bool(simple(longer, observed, cap))
                  and "max_hops 를 %d 이상으로" % longer in reason, "'올리면 그 길까지 본다' 는데 그 홉 수로 열거되지 않는다")
        elif longer is not None:
            walks = _f47_walks(topo, target, longer, cap, observed)
            claim("tail-unlisted", not simple(max(longer, max_hops), observed, cap), "목록에 실리는 길인데 실리지 않는다고 한다")
            if why == "through_target":
                claim("tail-through-the-device", bool(walks) and all(passed for _, passed in walks)
                      and "되돌아오는" in reason and "같은 연결을 두 번" not in reason,
                      "'이 장비를 지나갔다가 되돌아오는 길' 이 전수와 다르다")
            else:
                claim("tail-reuse", why == "reuses_connection" and not walks and "같은 연결을 두 번 지나야" in reason,
                      "'같은 연결을 두 번 지나야 한다' 는데 두 번 지나지 않는 길이 있다(또는 까닭을 싣지 않았다)")
    return bad, kinds


def test_f47_the_zero_hop_route_is_listed_when_another_entry_fills_the_list(tmp_path):
    """이름이 앞선 진입점 A 의 경로 529개가 목록 상한(500)을 다 써도, 진입점에 놓인 표적 T 의 0홉 경로는 목록에 있다 —
    판정의 까닭이 '진입점' 이고 나머지를 '499개 이상' 이라고 말한다 (검토 탐침 S3 · 한도를 줄이지 않았다)."""
    from otai.paths import MAX_PATHS, find_paths
    topo = _f47_dense(tmp_path)
    found = find_paths(topo, "T", as_of=AS_OF, max_hops=5)
    r = _f18_reach(topo)
    if (len(found), found.truncated, r.verdict) != (MAX_PATHS, True, Tri.TRUE):
        pytest.fail(f"전제 깨짐: {len(found)}개 · 잘림 {found.truncated} · {r.verdict}")
    assert [len(p.hops) for p in found if p.entry == "T"] == [0]
    assert getattr(r, "cause", None) == "entry_point" and "499개 이상" in r.reason, r.reason


def test_f47_the_zero_hop_route_survives_a_search_cut_in_another_entry(tmp_path, monkeypatch):
    """이름이 앞선 진입점 A 의 열거가 작업량 한도에 걸려도, 진입점에 놓인 표적은 '예'(진입점)다 — '모름' 이 아니다 (탐침 S5)."""
    from otai import paths
    topo = _f18_load(tmp_path, [("A", "B"), ("B", "C"), ("C", "T")], entries=("A", "T"))
    monkeypatch.setattr(paths, "MAX_STEPS", 2)
    found = paths.find_paths(topo, "T", as_of=AS_OF, max_hops=5)
    if not found.truncated:
        pytest.fail("전제 깨짐: 열거가 한도에 걸리지 않았습니다")
    r = _f18_reach(topo)
    assert (r.verdict, getattr(r, "cause", None)) == (Tri.TRUE, "entry_point"), r.reason
    assert [(p.entry, len(p.hops)) for p in found] == [("T", 0)] and r.truncated is True


def test_f47_control_the_zero_hop_route_was_already_listed_when_its_entry_comes_first(tmp_path, monkeypatch):
    """대조군: 표적의 이름이 다른 진입점(Z)보다 앞서면 한도에 걸려도 0홉 경로는 전부터 있었다 (탐침 S4)."""
    from otai import paths
    topo = _f18_load(tmp_path, [("Z", "B"), ("B", "C"), ("C", "T")], entries=("T", "Z"))
    monkeypatch.setattr(paths, "MAX_STEPS", 2)
    r = _f18_reach(topo)
    assert (r.verdict, r.cause, r.truncated) == (Tri.TRUE, "entry_point", True), r.reason


def test_f47_control_a_route_that_leaves_the_entry_point_and_returns_is_listed(tmp_path):
    """대조군(정한 것): 진입점에 놓인 표적에서 나갔다가 되돌아오는 경로(T→A→T)는 목록에 **싣는다** — 전수 열거와 같다."""
    from otai.paths import find_paths
    topo = _f47_shape(tmp_path, "S1-loop")
    found = find_paths(topo, "T", as_of=AS_OF, max_hops=5)
    want = [("T", ()), ("T", ("T->A:can_reach", "A->T:can_reach"))]
    assert sorted((p.entry, p.edge_keys) for p in found) == sorted((e, k) for e, k, _, _ in _f18_brute(topo, "T", 5)) == want


def test_f47_control_the_returning_route_is_what_proves_control_write(tmp_path):
    """대조군(싣는 까닭): 0홉 경로의 능력은 네트워크뿐이다. 제어 쓰기를 요구하는 판정은 되돌아오는 경로로 '예' 가 된다 —
    이 경로를 목록에서 빼면 같은 입력의 판정이 '예' 에서 내려간다(H02 가 발화하지 않는다)."""
    topo = _f47_shape(tmp_path, "S1-loop")
    r = _f18_reach(topo, cap="control_write")
    assert (r.verdict, r.cause, [p.edge_keys for p in r.confirmed_paths]) == (
        Tri.TRUE, "confirmed_path", [("T->A:can_reach", "A->T:can_reach")])
    assert "H02" in _f18_rules(_f18_item(topo))[0]


def test_f47_the_reason_says_which_routes_return_to_the_entry_point(tmp_path):
    """되돌아오는 경로는 '다른 진입점에서 오는 경로' 가 아니다 — 판정 이유와 경로가 그렇다고 말한다."""
    from otai.paths import find_paths
    topo = _f47_shape(tmp_path, "S1-loop")
    found = sorted(find_paths(topo, "T", as_of=AS_OF, max_hops=5), key=lambda p: len(p.hops))
    r = _f18_reach(topo)
    if r.verdict is not Tri.TRUE or "그 밖에 관측 엣지만으로 이루어진 경로 1개" not in r.reason:
        pytest.fail(f"전제 깨짐: {r.verdict} {r.reason}")
    assert [getattr(p, "loops_back", None) for p in found] == [False, True]
    assert "그 가운데 1개는 이 노드에서 나갔다가 되돌아오는 경로입니다" in r.reason, r.reason


def test_f47_control_a_route_from_another_entry_is_not_called_returning(tmp_path):
    """대조군: 다른 진입점에서 오는 경로(E→T)의 이유는 한 글자도 바뀌지 않는다."""
    r = _f18_reach(_f47_shape(tmp_path, "S0-another-entry"))
    assert r.reason == ("이 자산의 노드가 진입점으로 선언돼 있습니다 — 공격자가 지나야 할 연결이 없습니다 (0홉) · "
                        "그 밖에 관측 엣지만으로 이루어진 경로 1개")


@pytest.mark.parametrize("shape", ["S0-another-entry", "S1-loop", "S2-another-entry-beyond-hops"])
def test_f47_control_blocking_candidates_of_an_entry_point_match_brute_force_and_never_reach_zero(tmp_path, shape):
    """대조군(정한 것과 맞는가): 진입점에 놓인 표적의 차단 후보는 목록의 경로(되돌아오는 경로 포함)에 나오는 엣지이고,
    두 수는 전수 열거와 같다. 0홉 경로는 어떤 엣지도 지나지 않으므로 '남는 경로' 가 0 이 되지 않는다."""
    from otai.paths import blocking_candidates
    topo = _f47_shape(tmp_path, shape)
    for hops in (5, 8):
        blocks = blocking_candidates(topo, ["T"], as_of=AS_OF, top=99, max_hops=hops)
        assert _f18_compare(topo, "T", hops, f"{shape} · {hops}홉") == []
        assert all(b.paths_remaining >= 1 and not b.longer_remains and not b.at_least for b in blocks), blocks
    assert {b.edge.key for b in blocking_candidates(topo, ["T"], as_of=AS_OF, top=99, max_hops=5)} == {
        "S0-another-entry": {"E->T:can_reach"}, "S1-loop": {"T->A:can_reach", "A->T:can_reach"},
        "S2-another-entry-beyond-hops": set()}[shape]


# 뒤따르는 탐색이 한도에 걸렸을 때 — '같은 연결을 두 번 지나야 한다' 는 확인한 것이 아니다
def test_f47_a_follow_up_search_cut_by_its_work_limit_is_a_cut_search(tmp_path, monkeypatch):
    """6홉 사슬 · 5홉: 열거(1걸음)는 끝났고, '6홉으로 올리면 실리는가' 를 보는 탐색이 작업량 한도(3걸음)에 걸린다.
    까닭은 '끊긴 탐색' 이다 — '같은 연결을 두 번 지나야 닿는 길 · 올려도 확인되지 않는다' 가 아니다(6홉으로 보면 '예' 다)."""
    from otai import exposure, paths
    from otai.model import load_asset
    topo = _f18_load(tmp_path, F18_CHAIN6)
    if _f18_reach(topo, max_hops=6).verdict is not Tri.TRUE:
        pytest.fail("전제 깨짐: 6홉으로 보면 '예' 가 아닙니다")
    monkeypatch.setattr(paths, "MAX_STEPS", 3)
    found = paths.find_paths(topo, "T", as_of=AS_OF, max_hops=5)
    r = _f18_reach(topo)
    if len(found) or found.truncated or r.verdict is not Tri.UNKNOWN:
        pytest.fail(f"전제 깨짐: 5홉 열거가 끊겼거나 판정이 '모름' 이 아닙니다 — {len(found)} {found.truncated} {r.verdict}")
    assert getattr(r, "cause", None) == "search_cut", (r.cause, r.reason)
    assert "같은 연결을 두 번" not in r.reason and "올려도" not in r.reason, r.reason
    assert "가장 짧은 것 6홉" in r.reason and "탐색 한도에 걸려" in r.reason, r.reason
    words = exposure._reachable(load_asset(REPO / asset_path(FW48)), topo, AS_OF, 5).evidence
    assert words == "경로 탐색을 끝까지 하지 못했습니다 — 닿지 않는다고 단정하지 않습니다", words


def test_f47_controls_calls_a_cut_follow_up_search_a_cut_search(sandbox, monkeypatch):
    """`controls` 의 도달성 근거 줄도 같은 까닭을 말한다 — '경로 탐색을 끝까지 하지 못했습니다'."""
    from otai import paths
    monkeypatch.setattr(paths, "MAX_STEPS", 3)
    out = _o11_controls(sandbox, edges=F18_CHAIN6)
    assert "경로 탐색을 끝까지 하지 못했습니다 — 닿지 않는다고 단정하지 않습니다. 그래서" in out, out
    assert "같은 연결을 두 번" not in out and "경로 일부가 추론이라" not in out


def test_f47_a_capable_longer_route_whose_follow_up_search_was_cut_is_not_called_a_reused_connection(tmp_path, monkeypatch):
    """제어 쓰기를 주는 단순한 6홉 사슬 · 5홉 · 작업량 한도 4걸음: 이유의 끝과 노출 찾기의 문장이 '탐색 한도에 걸려 확인하지
    못했다' 고 말한다 — '가장 짧은 것(6홉)은 같은 연결을 두 번 지나야 합니다' 가 아니다 (검토 탐침 t36 C)."""
    from otai import paths
    topo = _f47_shape(tmp_path, "C-capable-chain-six-hops")
    if _f18_reach(topo, max_hops=6, cap="control_write").verdict is not Tri.TRUE:
        pytest.fail("전제 깨짐: 6홉으로 보면 '예' 가 아닙니다")
    monkeypatch.setattr(paths, "MAX_STEPS", 4)
    r = _f18_reach(topo, cap="control_write")
    if r.verdict is not Tri.UNKNOWN or O13_NO_CAP not in r.reason or r.truncated:
        pytest.fail(f"전제 깨짐: {r.verdict} · 잘림 {r.truncated} · {r.reason}")
    words = paths.why_unknown(r)
    assert "같은 연결을 두 번" not in r.reason and "같은 연결을 두 번" not in words, (r.reason, words)
    assert "가장 짧은 것 6홉" in r.reason and "탐색 한도에 걸려 확인하지 못했습니다" in r.reason, r.reason
    assert (r.longer_hops, r.longer_listable, getattr(r, "longer_why", None)) == (6, False, "unchecked")
    assert "탐색 한도에 걸려 확인하지 못했습니다" in words and "올리면" not in words, words


# 표적을 지나갔다가 되돌아오는 길 — 어떤 연결도 두 번 지나지 않는다
@pytest.mark.parametrize("shape,hops", [("A-through-the-device", 3), ("B-through-the-device-six-hops", 6)])
def test_f47_a_route_through_the_device_and_back_is_not_called_a_reused_connection(tmp_path, shape, hops):
    """E→T 는 네트워크만 주고 T→X→T 가 제어 쓰기를 준다. 능력을 주는 가장 짧은 길은 **이 장비를 지나갔다가 되돌아오는**
    길이고 어떤 연결도 두 번 지나지 않는다 — 목록에 없는 까닭을 '같은 연결을 두 번 지나야 합니다' 라고 하지 않는다 (탐침 t36 A · B)."""
    from otai.paths import why_unknown
    topo = _f47_shape(tmp_path, shape)
    r = _f18_reach(topo, cap="control_write")
    walks = _f47_walks(topo, "T", hops, "control_write")
    if r.verdict is not Tri.UNKNOWN or O13_NO_CAP not in r.reason or r.longer_hops != hops:
        pytest.fail(f"전제 깨짐: {r.verdict} {r.longer_hops} {r.reason}")
    if not walks or not all(passed for _, passed in walks):
        pytest.fail(f"전제 깨짐: 엣지를 두 번 지나지 않는 {hops}홉 길이 표적을 지나가는 길뿐이 아닙니다 — {len(walks)}")
    words = why_unknown(r)
    assert "같은 연결을 두 번 지나야" not in r.reason and "같은 연결을 두 번 지나야" not in words, (r.reason, words)
    assert "가장 짧은 것(%d홉)은 이 장비를 지나갔다가 되돌아오는 길입니다" % hops in r.reason, r.reason
    assert "이 장비를 지나갔다가 되돌아오는 길입니다" in words and "올리면" not in words, words
    assert (r.longer_listable, getattr(r, "longer_why", None)) == (False, "through_target")
    assert "올리면" not in r.reason and "올려도" not in r.reason, r.reason


def test_f47_control_a_route_through_the_device_stays_unknown_at_any_hop_limit(tmp_path):
    """대조군(남은 한계): 표적을 지나갔다가 되돌아오는 길은 홉 수를 늘려도 목록에 실리지 않는다 — 판정은 '모름' 에 머문다."""
    topo = _f47_shape(tmp_path, "A-through-the-device")
    assert [_f18_reach(topo, max_hops=h, cap="control_write").verdict for h in (3, 5, 12)] == [Tri.UNKNOWN] * 3
    assert _f18_hops(topo, max_hops=12) == [1]


def test_f47_exposure_keeps_the_caveat_that_a_longer_simple_route_was_not_searched(tmp_path):
    """노출 찾기 · controls 의 문장(`why_unknown`)도 판정 이유와 같은 단서를 단다: 두 번 지나지 않는 더 긴 길은 찾지 않았다.
    단서가 없으면 '올려도 소용없다' 로 읽힌다 — 재사용 5홉 길 옆에 단순한 7홉 길이 있으면 7홉에서 '예' 다."""
    from otai.paths import why_unknown
    simple7 = [("E", "P1"), ("P1", "P2"), ("P2", "P3"), ("P3", "P4"), ("P4", "P5"), ("P5", "P6"), ("P6", "T")]
    topo = _f18_load(tmp_path, [("E", "T", F47_NET)] + F18_REUSE + simple7)
    r = _f18_reach(topo, cap="control_write")
    if r.verdict is not Tri.UNKNOWN or _f18_reach(topo, max_hops=7, cap="control_write").verdict is not Tri.TRUE:
        pytest.fail(f"전제 깨짐: {r.verdict} {r.reason}")
    words = why_unknown(r)
    assert "같은 연결을 두 번 지나야 합니다" in words, words
    assert "같은 연결을 두 번 지나지 않는 더 긴 길이 있는지는 찾지 않았습니다" in words and "올리면" not in words, words


# 끝까지 따라가지 못한 탐색(MAX_STATES) — 조건을 건 탐색의 두 문장
def test_f47_control_a_conditioned_search_cut_before_it_finds_anything_says_so(tmp_path, monkeypatch):
    """대조군(문장 확인): 추론 경로 1개 · 관측 엣지만으로 닿는 길을 찾는 탐색이 상태 수 한도에 걸려 아무것도 찾지 못했다 —
    '더 긴 길이 있는지는 탐색 한도에 걸려 끝까지 보지 못했습니다' 라고 말하고 길이 있다고도 없다고도 하지 않는다."""
    from otai import paths
    topo = _f18_load(tmp_path, [("E", "T", {"status": "inferred"}), ("E", "A"), ("A", "B")])
    monkeypatch.setattr(paths, "MAX_STATES", 1)
    r = _f18_reach(topo)
    assert (r.verdict, r.cause, r.longer_hops) == (Tri.UNKNOWN, "unconfirmed_path", None), r.reason
    assert r.reason.endswith(" · 5홉 밖에 관측 엣지만으로 닿는 더 긴 길이 있는지는 탐색 한도에 걸려 끝까지 보지 못했습니다"), r.reason


def test_f47_a_conditioned_search_cut_after_it_found_a_route_does_not_call_it_the_shortest(tmp_path, monkeypatch):
    """제어 쓰기를 주는 6홉 길을 찾았지만 상태 수 한도에 걸려 끝까지 따라가지 못했다 — 그 길이 '가장 짧은 것' 인지,
    목록에 실리는 길인지는 확인한 것이 아니다. '찾은 것 6홉 · 탐색 한도' 라고 말한다."""
    from otai import paths
    side = [("T", "Z1")] + [("Z%d" % i, "Z%d" % (i + 1)) for i in range(1, 8)]
    topo = _f18_load(tmp_path, [("E", "T", F47_NET), ("E", "A")] + O13_CHAIN6 + side)
    monkeypatch.setattr(paths, "MAX_STATES", 15)
    closure = paths._closure(topo, "T", ["E"], False, "control_write")
    if closure[1] != (("E", 6),) or closure[2]:
        pytest.fail(f"전제 깨짐: 한도에서 6홉 길을 찾고 '다 못 봤다' 여야 합니다 — {closure[1]} {closure[2]}")
    r = _f18_reach(topo, cap="control_write")
    if r.verdict is not Tri.UNKNOWN or O13_NO_CAP not in r.reason:
        pytest.fail(f"전제 깨짐: {r.verdict} {r.reason}")
    assert "가장 짧은 것" not in r.reason and "올리면" not in r.reason, r.reason
    assert "찾은 것 6홉" in r.reason and "탐색 한도에 걸려 끝까지 보지 못했습니다" in r.reason, r.reason
    assert (r.longer_hops, r.longer_listable, getattr(r, "longer_why", None)) == (6, False, "unchecked")


def test_f47_control_an_observed_and_capable_longer_route_is_named_with_both_conditions(tmp_path):
    """대조군(문장 확인): 제어 쓰기를 주는 1홉 길이 추론이고 6홉 길이 전부 관측이면, 이유가 두 조건을 다 말한다 —
    '관측 엣지만으로 control_write 능력을 얻고 닿는 더 긴 길 … 올리면 그 길이 확인된 경로로 잡힙니다'."""
    topo = _f47_shape(tmp_path, "inferred-and-observed-six")
    r = _f18_reach(topo, cap="control_write")
    assert (r.verdict, r.cause, r.longer_hops, r.longer_listable) == (Tri.UNKNOWN, "unconfirmed_path", 6, True), r.reason
    assert "관측 엣지만으로 control_write 능력을 얻고 닿는 **더 긴 길이 있습니다** (가장 짧은 것 6홉)" in r.reason, r.reason
    assert r.reason.endswith("정책의 max_hops 를 6 이상으로 올리면 그 길이 확인된 경로로 잡힙니다"), r.reason
    assert _f18_reach(topo, max_hops=6, cap="control_write").verdict is Tri.TRUE


# F30 의 나머지 — 두 번 지나지 않는 더 긴 길을 찾아보고, 본 만큼만 말한다
def test_f47_a_longer_simple_route_beside_a_reuse_route_is_named_with_its_hop_count(tmp_path):
    """재사용 6홉 길 + 단순한 8홉 길 · 5홉: 까닭은 '홉 수 밖' 이고 이유가 찾은 길의 홉 수(8)와 max_hops 를 말한다."""
    topo = _f47_shape(tmp_path, "reuse-six-and-simple-eight")
    r = _f18_reach(topo)
    if r.verdict is not Tri.UNKNOWN or _f18_reach(topo, max_hops=8).verdict is not Tri.TRUE:
        pytest.fail(f"전제 깨짐: {r.verdict} {r.reason}")
    assert getattr(r, "cause", None) == "beyond_max_hops", (r.cause, r.reason)
    assert "찾은 것 8홉" in r.reason and "max_hops 를 8 이상으로 올리면" in r.reason, r.reason
    assert "더 짧은 길(6홉)도 있으나 같은 연결을 두 번 지나야" in r.reason, r.reason


def test_f47_no_simple_route_within_the_search_limit_is_not_called_none_at_all(tmp_path):
    """재사용 5홉 길 + 단순한 17홉 길(찾아보는 상한 16홉 밖) · 4 · 5홉: '16홉까지 찾아도 없다 — 그보다 긴 길은 찾지 않았다' 고
    말한다. '올려도 확인되지 않는다' 고 하면 거짓이다 — 17홉으로 보면 '예' 다."""
    from otai import paths
    topo = _f18_load(tmp_path, F18_REUSE + F47_SIMPLE17)
    if _f18_reach(topo, max_hops=17).verdict is not Tri.TRUE or getattr(paths, "SIMPLE_ROUTE_HOPS", 16) != 16:
        pytest.fail("전제 깨짐: 17홉으로 보면 '예' 여야 하고, 찾아보는 상한은 16홉이어야 합니다")
    for hops in (4, 5):
        r = _f18_reach(topo, max_hops=hops)
        if r.verdict is not Tri.UNKNOWN or r.cause != "unlisted_path":
            pytest.fail(f"전제 깨짐: {hops}홉 — {r.verdict} {r.cause}")
        assert "올려도" not in r.reason and "올리면" not in r.reason, r.reason
        assert "같은 연결을 두 번 지나지 않는 길은 16홉까지 찾아도 없습니다" in r.reason, r.reason
        assert "그보다 긴 길이 있는지는 찾지 않았습니다" in r.reason, r.reason


@pytest.mark.parametrize("max_hops", [5, 12])
def test_f47_a_reuse_route_alone_is_said_to_be_the_only_kind_at_every_hop_limit(tmp_path, max_hops):
    """재사용 길(5홉)뿐인 그래프(엣지 4개): 두 번 지나지 않는 길은 엣지 수보다 길 수 없다 — 끝까지 본 것이므로
    5 · 12홉에서도 '두 번 지나지 않는 길은 없습니다 — 올려도 확인되지 않습니다' 라고 말한다(전에는 4홉에서만 말했다)."""
    r = _f18_reach(_f18_load(tmp_path, F18_REUSE), max_hops=max_hops)
    if r.verdict is not Tri.UNKNOWN or getattr(r, "cause", None) != "unlisted_path":
        pytest.fail(f"전제 깨짐: {r.verdict} {r.cause}")
    assert "같은 연결을 두 번 지나지 않는 길은 없습니다 — 정책의 max_hops 를 올려도 이 길은 확인되지 않습니다" in r.reason, r.reason


def test_f47_a_search_for_a_longer_simple_route_cut_by_its_work_limit_says_so(tmp_path, monkeypatch):
    """재사용 6홉 길 + 단순한 8홉 길 · 5홉 · 작업량 한도 7걸음: 6홉 열거는 끝났고(가장 짧은 길은 두 번 지나야 한다) 더 긴
    길을 찾다가 한도에 걸렸다 — '끝까지 보지 못했다' 고 말하고 '올려도 확인되지 않는다' 고 단정하지 않는다."""
    from otai import paths
    topo = _f47_shape(tmp_path, "reuse-six-and-simple-eight")
    monkeypatch.setattr(paths, "MAX_STEPS", 7)
    found = paths.find_paths(topo, "T", as_of=AS_OF, max_hops=5)
    follows = paths._search(topo, "T", None, 6, ["E"], 1, stop_on_first=True)
    if len(found) or found.truncated or len(follows) or follows.truncated:
        pytest.fail(f"전제 깨짐: 5홉 · 6홉 열거가 끝나지 않았습니다 — {found.truncated} {follows.truncated}")
    r = _f18_reach(topo)
    assert "올려도" not in r.reason and "올리면" not in r.reason, r.reason
    assert (r.verdict, getattr(r, "cause", None)) == (Tri.UNKNOWN, "unlisted_path"), (r.cause, r.reason)
    assert "같은 연결을 두 번 지나지 않는 더 긴 길이 있는지는 탐색 한도에 걸려 끝까지 보지 못했습니다" in r.reason, r.reason


# 이유가 말하는 것 전부를 전수 열거로 — 손으로 만든 모양 · 커밋된 토폴로지 · 무작위 그래프, 5 · 8홉
F47_CLAIM_KINDS = {"entry-point", "beyond", "beyond-shortest", "beyond-found", "unlisted", "unlisted-none-at-all",
                   "tail", "tail-listable", "tail-unlisted", "tail-through-the-device", "tail-reuse"}


def test_f47_every_claim_in_a_reason_holds_against_brute_force(tmp_path):
    """판정 이유가 말하는 것 — '가장 짧은 것 N홉' · '찾은 것 N홉' · '같은 연결을 두 번 지나야 한다' · '이 장비를 지나갔다가
    되돌아온다' · '올려도 확인되지 않는다' · 'N 이상으로 올리면' · '되돌아오는 경로 N개' — 을 하나씩 전수 열거로 확인한다.
    손으로 만든 모양 11개 · 커밋된 토폴로지의 자산 전부 · 무작위 그래프 400개 × 5 · 8홉 × 능력 유무."""
    from otai.topology import load_topology
    bad, kinds = [], set()
    cases = [(name, _f47_shape(tmp_path, name), "T") for name in sorted(F47_SHAPES)]
    for path in sorted((REPO / "fixtures" / "topology").glob("*.json")):
        topo = load_topology(path)
        cases += [(f"{path.name} · {n}", topo, n) for n in sorted(topo.nodes) if topo.nodes[n].asset_id]
    cases += [(f"seed {seed}", *_f18_random_topology(seed)) for seed in F18_SEEDS]
    for label, topo, target in cases:
        for hops in (5, 8):
            for cap in (None, "control_write"):
                b, k = _f47_claims(topo, target, hops, cap, f"{label} · {hops}홉 · 능력 {cap}")
                bad += b
                kinds |= k
    assert bad == [], "%d곳이 다르다 — 처음 5곳: %s" % (len(bad), bad[:5])
    assert kinds >= F47_CLAIM_KINDS, sorted(F47_CLAIM_KINDS - kinds)


# 홉 수를 올려도 경로 · 판정을 잃지 않는다 (1~8홉)
def test_f47_control_raising_the_hop_limit_never_loses_a_path_or_a_verdict():
    """대조군: 무작위 그래프 400개 · 1~8홉 — 홉 수를 올리면 목록은 늘기만 하고, '예' 는 '예' 로 남고, '아니오' 는 어느 홉
    수에서나 '아니오' 다(홉 수는 '어디까지 열거하나' 이지 '어디부터 없다고 하나' 가 아니다)."""
    from otai.paths import evaluate_reachability, find_paths
    bad = []
    for seed in F18_SEEDS:
        topo, target = _f18_random_topology(seed)
        listed = [{(p.entry, p.edge_keys) for p in find_paths(topo, target, as_of=AS_OF, max_hops=h)} for h in range(1, 9)]
        if any(not a <= b for a, b in zip(listed, listed[1:])):
            bad.append(f"seed {seed}: 홉 수를 올리자 목록에서 경로가 사라졌다")
        for cap in (None, "control_write"):
            verdicts = [evaluate_reachability(topo, "tgt", as_of=AS_OF, max_hops=h, require_capability=cap).verdict
                        for h in range(1, 9)]
            if any(a is Tri.TRUE and b is not Tri.TRUE for a, b in zip(verdicts, verdicts[1:])):
                bad.append(f"seed {seed} · 능력 {cap}: '예' 가 홉 수를 올리자 내려갔다 {verdicts}")
            if Tri.FALSE in verdicts and set(verdicts) != {Tri.FALSE}:
                bad.append(f"seed {seed} · 능력 {cap}: '아니오' 가 홉 수에 따라 바뀐다 {verdicts}")
    assert bad == [], "%d곳 — 처음 5곳: %s" % (len(bad), bad[:5])


def test_f47_control_the_short_route_is_found_when_it_is_explored_first(tmp_path):
    """대조군: F18_ORDERS 의 두 모양은 먼 갈래를 먼저 들어간다(열거는 이름이 뒤인 엣지부터 꺼낸다). 짧은 갈래를 먼저
    들어가는 모양에서도 5홉에 4홉 경로 하나 · 8홉에 둘이다."""
    edges = [("E", "B"), ("B", "X"), ("X", "Y"), ("Y", "C"), ("E", "Z"), ("Z", "C"), ("C", "D"), ("D", "T")]
    topo = _f18_load(tmp_path, edges)
    assert (_f18_reach(topo).verdict, _f18_hops(topo), _f18_hops(topo, max_hops=8)) == (Tri.TRUE, [4], [4, 6])


# 잘린 목록에서 센 차단 후보 — '0개 남음' 은 그 엣지 없이 다시 본 뒤에만
F47_TWINS = [("E", "A"), ("A", "T"), ("A", "T", {"edge_type": "administers"})]      # 경로 둘이 E→A 를 함께 지난다
F47_SIX_MORE = [("E", "B"), ("B", "C"), ("C", "D"), ("D", "F"), ("F", "G"), ("G", "T")]


@pytest.mark.parametrize("extra,remaining", [([], "0"), (F47_SIX_MORE, "0 (더 긴 길이 남습니다)")],
                         ids=["nothing-else", "a-six-hop-route-remains"])
def test_f47_control_blocking_candidates_on_a_truncated_listing(tmp_path, monkeypatch, extra, remaining):
    """대조군: 목록이 잘렸으면(상한 1 · 경로 2) 두 수는 '이상' 이다. '남는 경로 0' 은 그 엣지 없이 다시 찾아 본 뒤의 0 이고,
    홉 수 밖의 길이 남으면 그렇다고 말한다. 다른 엣지를 끊으면 남는 경로가 있다 — '1개 이상'."""
    from otai import paths
    topo = _f18_load(tmp_path, F47_TWINS + extra)
    monkeypatch.setattr(paths, "MAX_PATHS", 1)
    found = paths.find_paths(topo, "T", as_of=AS_OF, max_hops=5)
    if (len(found), found.truncated, len(_f18_brute(topo, "T", 5))) != (1, True, 2):
        pytest.fail("전제 깨짐: 경로 2개 가운데 1개만 실린 잘린 목록이어야 합니다")
    blocks = {b.edge.key: b for b in paths.blocking_candidates(topo, ["T"], as_of=AS_OF, top=9, max_hops=5)}
    assert set(blocks) == set(found[0].edge_keys) and all(b.at_least for b in blocks.values())
    shared, other = blocks["E->A:can_reach"], blocks[found[0].edge_keys[1]]
    assert len(_f18_brute(topo.without("E->A:can_reach"), "T", 5)) == 0
    assert (shared.paths_remaining, shared.remaining_text) == (0, remaining) and "1개 이상 차단" in shared.describe()
    assert len(_f18_brute(topo.without(other.edge.key), "T", 5)) == 1
    assert (other.paths_remaining, other.remaining_text, other.longer_remains) == (1, "1개 이상", False)


# ── F48 · 진입점에 놓인 장비의 `controls` 근거와 경로 목록의 말이 확인하지 않은 것을 말한다
F48_NOTHING_TO_CUT = "끊을 연결이 없습니다"
F48_STAYS = "이 장비는 진입점으로 남습니다"


def _f48_block(sandbox: Path, shape: str) -> str:
    """F47_SHAPES 의 모양으로 `controls --json` 을 돌려 차단 후보 근거 줄 하나를 돌려준다(표준 둘이 같은 줄을 낸다)."""
    edges, entries = F47_SHAPES[shape]
    _, block, _ = _o12_basis(sandbox, edges, entries)
    if len(block) != 1:
        pytest.fail(f"전제 깨짐: 차단 후보 근거 줄이 {len(block)}개입니다 — {block}")
    return block[0]


def test_f48_controls_does_not_call_a_returning_route_a_route_from_another_entry(sandbox):
    """진입점 T 뿐이고 T→A→T 로 되돌아오는 경로가 있다(탐침 S1): `controls` 가 그 경로를 '다른 진입점에서 이 장비로 오는
    경로' 라고 세지 않는다 — 다른 진입점은 없다. 무엇인지 말하고, 끊어도 진입점으로 남는다고 말한다."""
    line = _f48_block(sandbox, "S1-loop")
    assert "다른 진입점에서 이 장비로 오는 경로" not in line, line
    assert "이 장비에서 나갔다가 되돌아오는 경로 1개가 목록에 있습니다" in line and F48_STAYS in line, line
    assert F48_NOTHING_TO_CUT not in line, line


def test_f48_controls_names_another_entry_that_reaches_beyond_the_hop_limit(sandbox):
    """다른 진입점 E 가 6홉으로 닿는다(5홉 목록에는 없다 · 탐침 S2): '끊을 연결이 없습니다' 가 아니다 — 그 진입점과 홉 수를
    말하고, 목록 밖이라 차단 후보를 세지 못했다고 말한다. 노출 찾기는 같은 장비에 '6홉 더 긴 길' 을 말한다."""
    line = _f48_block(sandbox, "S2-another-entry-beyond-hops")
    assert F48_NOTHING_TO_CUT not in line, line
    assert "진입점 E 에서도 이 장비에 닿는 길이 있습니다(가장 짧은 것 6홉)" in line, line
    assert "5홉까지의 경로 목록에는 없어 그 길의 차단 후보는 세지 못했습니다" in line and F48_STAYS in line, line


@pytest.mark.parametrize("entries,edges", [(("T", "Z"), [("Z", "B"), ("B", "C"), ("C", "T")]),
                                           (("A", "T"), [("A", "B"), ("B", "C"), ("C", "T")])], ids=["S4", "S5"])
def test_f48_controls_does_not_say_nothing_to_cut_when_the_search_was_cut(sandbox, monkeypatch, entries, edges):
    """다른 진입점의 열거가 작업량 한도에 걸렸다(탐침 S4 · S5): 목록에 0홉 경로뿐이어도 '끊을 연결이 없습니다' 라고 하지
    않는다 — 끝까지 보지 못했다고 말하고, 닿는다는 것을 아는 진입점(3홉)을 말한다."""
    from otai import paths
    monkeypatch.setattr(paths, "MAX_STEPS", 2)
    reach, block, _ = _o12_basis(sandbox, edges, entries)
    if len(block) != 1 or not reach or not all("진입점으로 선언" in ln for ln in reach):
        pytest.fail(f"전제 깨짐: 진입점 장비의 근거 줄이 아닙니다 — {reach} {block}")
    other = [e for e in entries if e != "T"][0]
    assert F48_NOTHING_TO_CUT + "** — 차단 후보가 없습니다" not in block[0], block[0]
    assert "경로 탐색이 한도에 걸려 끝까지 보지 못했습니다" in block[0], block[0]
    assert "끊을 연결이 없다고 단정하지 않습니다" in block[0] and F48_STAYS in block[0], block[0]
    assert "진입점 %s 에서도 이 장비에 닿는 길이 있습니다(가장 짧은 것 3홉)" % other in block[0], block[0]


def test_f48_controls_says_a_capped_listing_is_at_least_and_not_everything(sandbox):
    """다른 진입점의 경로 529개가 목록 상한을 넘는다(탐침 S3): `controls` 는 진입점 문장을 쓰고(F47 이 0홉 경로를 목록에 넣었다)
    '499개 이상' 이라고 세며, 목록이 전부가 아니라고 말한다 — '이상' 만으로는 탐색이 한도에서 멈췄다는 것이 보이지 않는다."""
    _f47_dense(sandbox)
    r = run_cli("controls", "--asset", asset_path(FW48), "--advisory", A1, "--topology", "f47-dense.json", "--kev", KEV,
                "--standards", "data/controls", "--as-of", AS_OF, "--data", "empty")
    if r.rc != 0:
        pytest.fail(f"전제 깨짐: controls 실행 실패 {r.rc} {r.err}")
    assert "진입점으로 선언돼 있습니다" in r.out and O12_OLD_REACH not in r.out and O12_OLD_BLOCK not in r.out, r.out
    assert "다른 진입점에서 이 장비로 오는 경로 499개 이상의 차단 후보를 셉니다." in r.out, r.out
    assert "경로 탐색이 한도에 걸려 끝까지 보지 못했습니다 — 다른 진입점에서 오는 경로가 더 있을 수 있습니다." in r.out, r.out
    assert F48_NOTHING_TO_CUT not in r.out and "끊을 연결이 없다고" not in r.out, r.out


def test_f48_control_an_unconfirmed_route_from_another_entry_is_counted_too(sandbox):
    """대조군: 다른 진입점에서 오는 경로가 추론 경로여도(확인되지 않은 쪽) 그 경로의 차단 후보를 센다고 말한다 — 문장은 전과 같다."""
    _, block, _ = _o12_basis(sandbox, [("E", "T", {"status": "inferred"})], ("E", "T"))
    assert block == ["다른 진입점에서 이 장비로 오는 경로 1개의 차단 후보를 셉니다. 다만 그 연결을 끊어도 이 장비는 "
                     "진입점으로 남습니다."], block


@pytest.mark.parametrize("shape", ["alone", "only-outgoing"])
def test_f48_control_nothing_to_cut_is_still_said_after_a_complete_search(sandbox, shape):
    """대조군: 탐색이 끊기지 않았고 어떤 길이로도 다른 진입점이 닿지 않으면 문장은 한 글자도 바뀌지 않는다."""
    _, block, _ = _o12_shape(sandbox, shape)
    assert block == ["이 장비가 진입점이라 **끊을 연결이 없습니다** — 차단 후보가 없습니다."], block


def test_f48_controls_does_not_read_a_missing_field_as_nothing_to_cut():
    """판정의 칸이 없는 객체를 넘기면 '끊을 연결이 없습니다' 로 접지 않고 실패한다(`_require` 와 같은 원칙) —
    전에는 `getattr(…, ())` 의 빈 값이 '없음' 의 근거가 됐다."""
    import types
    from otai import controls
    control = controls.Control(code="X-1", severity="", category="", our_scope="direct", gist=None,
                               evidence_kind=("blocking_candidates",), note=None)
    fake = types.SimpleNamespace(verdict=Tri.TRUE, cause="entry_point")
    try:
        got = controls.evidence_for(control, None, reachability=fake)
    except TypeError as exc:
        assert "reachability" in str(exc)
        return
    raise AssertionError(f"거부되지 않았습니다 — {got.basis}")


# 경로 목록의 말 — `paths` · `render`
def _f48_paths(sandbox: Path, shape: str, *extra) -> str:
    edges, entries = F47_SHAPES[shape]
    _f18_topology(sandbox, edges, entries=entries, name="f48.json")
    r = run_cli("paths", "--topology", "f48.json", "--target", "T", "--as-of", AS_OF, "--data", "empty", "--top", "9", *extra)
    if r.rc != 0:
        pytest.fail(f"전제 깨짐: paths 실행 실패 {r.rc} {r.err}")
    return r.out


def test_f48_paths_says_which_listed_route_returns_to_the_entry_point(sandbox):
    """`paths`: 진입점에서 나갔다가 되돌아오는 경로 아래에 그렇다고 적고, 차단 후보 아래에 0홉 경로는 남는다고 적는다."""
    out = _f48_paths(sandbox, "S1-loop")
    if "경로 2개" not in out or "T -> A -> T" not in out or "차단 후보" not in out:
        pytest.fail(f"전제 깨짐: {out}")
    assert out.count("이 노드(진입점)에서 나갔다가 되돌아오는 경로입니다 — 다른 진입점에서 오는 경로가 아닙니다") == 1, out
    assert out.count("이 노드는 진입점입니다 — 어느 연결을 끊어도 0홉 경로는 남습니다") == 1, out
    lines = out.splitlines()
    at = [i for i, ln in enumerate(lines) if "이 노드(진입점)에서 나갔다가 되돌아오는 경로입니다" in ln][0]
    assert "--> T" in lines[at - 1], lines[at - 2:at + 1]         # 그 경로의 마지막 홉 바로 아래에 적는다


def test_f48_render_says_the_zero_hop_route_survives_every_cut(sandbox):
    """`render` 의 HTML 도 차단 후보 표 아래에 같은 말을 싣는다."""
    edges, entries = F47_SHAPES["S0-another-entry"]
    _f18_topology(sandbox, edges, entries=entries, name="f48.json")
    r = run_cli("render", "--topology", "f48.json", "--target", "T", "--as-of", AS_OF, "--out", "out/f48.html",
                "--no-attack", "--data", "empty")
    html = (sandbox / "out/f48.html").read_text(encoding="utf-8") if r.rc == 0 else ""
    if r.rc != 0 or "<h2>차단 후보</h2>" not in html:
        pytest.fail(f"전제 깨짐: {r.rc} {r.err}")
    assert html.count("이 노드는 진입점입니다 — 어느 연결을 끊어도 0홉 경로는 남습니다") == 1


def test_f48_control_an_ordinary_target_gets_neither_sentence(sandbox):
    """대조군: 진입점이 아닌 표적(E→T)의 `paths` · `render` 에는 두 문장이 없다."""
    _f18_topology(sandbox, [("E", "T")], name="f48.json")
    p = run_cli("paths", "--topology", "f48.json", "--target", "T", "--as-of", AS_OF, "--data", "empty")
    r = run_cli("render", "--topology", "f48.json", "--target", "T", "--as-of", AS_OF, "--out", "out/f48c.html",
                "--no-attack", "--data", "empty")
    if p.rc != 0 or r.rc != 0 or "차단 후보" not in p.out:
        pytest.fail(f"전제 깨짐: {p.rc} {r.rc} {p.out}")
    html = (sandbox / "out/f48c.html").read_text(encoding="utf-8")
    assert all("되돌아오는 경로" not in text and "0홉 경로는 남습니다" not in text for text in (p.out, html))


def test_f48_the_hop_limit_note_does_not_say_where_the_limit_came_from(tmp_path):
    """범위 문장과 주의 문장은 목록이 몇 홉까지 본 것인지만 말한다 — '정책의' 라고 하지 않는다. `scripts/demo.py` 는 승인된
    정책이 아니라 엔진의 기본 홉 수로 찾은 목록을 `render` 에 넘긴다."""
    from otai import paths
    found = paths.find_paths(_f18_load(tmp_path, F18_CHAIN6), "T", as_of=AS_OF, max_hops=5)
    scope, note = paths.hop_limit_note(found), paths.search_note(found)
    if "5홉까지" not in scope or "더 긴 길이 있습니다" not in note:
        pytest.fail(f"전제 깨짐: {scope} / {note}")
    assert "정책" not in scope and "정책" not in note, (scope, note)
    assert "max_hops" in scope and "max_hops(5홉)까지만 봅니다" in note, (scope, note)


def test_f48_paths_prints_no_scope_line_when_there_is_no_scope_to_state(sandbox, monkeypatch):
    """`paths` 는 범위 문장이 없으면(목록이 `PathList` 가 아니면) 줄을 적지 않는다 — '[범위] None' 을 찍지 않는다(`render` 는 전부터 그랬다)."""
    from otai import cli
    real = cli.find_paths
    monkeypatch.setattr(cli, "find_paths", lambda *a, **k: tuple(real(*a, **k)))
    out = _f48_paths(sandbox, "S0-another-entry")
    if "경로 2개" not in out:
        pytest.fail(f"전제 깨짐: {out}")
    assert "None" not in out and "[범위]" not in out, out


# '모름' 의 문장이 요구한 능력을 말한다
def test_f48_the_unknown_sentence_names_the_capability_that_was_required(tmp_path):
    """코드 실행을 요구한 판정의 '모름' 문장은 '코드 실행' 이라고 말한다 — 무엇을 요구했든 '제어 쓰기' 라고 하지 않는다."""
    from otai.paths import why_unknown
    topo = _f18_load(tmp_path, [("E", "T", F47_NET), ("E", "A")] + O13_CHAIN6[:-1] + [("F", "T", {"grants": ["code_exec"]})])
    r = _f18_reach(topo, cap="code_exec")
    if (r.verdict, r.cause, r.longer_hops) != (Tri.UNKNOWN, "no_capability_evidence", 6):
        pytest.fail(f"전제 깨짐: {r.verdict} {r.cause} {r.longer_hops}")
    words = why_unknown(r)
    assert "제어 쓰기" not in words, words
    assert "그 길로 '코드 실행' 능력을 얻는다는 근거가 없습니다" in words, words
    assert "'코드 실행' 능력을 얻는 더 긴 길이 있습니다 (가장 짧은 것 6홉" in words, words
    assert getattr(r, "capability", None) == "code_exec"


def test_f48_control_the_control_write_sentence_does_not_change(tmp_path):
    """대조군: 제어 쓰기를 요구한 판정(노출 찾기 · H02)의 문장은 한 글자도 바뀌지 않는다."""
    from otai.paths import why_unknown
    r = _f18_reach(_f47_shape(tmp_path, "C-capable-chain-six-hops"), cap="control_write")
    assert why_unknown(r) == ("닿는 길은 있으나 그 길로 제어 쓰기를 할 수 있다는 근거가 없습니다 — 다만 5홉 안에서만 본 것이고, "
                              "제어 쓰기를 할 수 있는 더 긴 길이 있습니다 (가장 짧은 것 6홉 · 정책의 max_hops 를 6 이상으로 "
                              "올리면 그 길까지 봅니다)")


def test_f48_control_controls_says_the_device_is_not_in_the_topology(sandbox):
    """대조군(문장 확인): 장비가 망 구성도에 없으면 `controls` 가 그렇다고 말한다 — '추론' 도 '닿지 않는다' 도 아니다."""
    _f18_topology(sandbox, [("E", "T")], name="f48.json")          # 노드 T 의 자산은 fw48 이다 — fw49 는 없다
    r = run_cli("controls", "--asset", asset_path(FW49), "--advisory", A1, "--topology", "f48.json", "--kev", KEV,
                "--standards", "data/controls", "--as-of", AS_OF, "--data", "empty")
    if r.rc != 0:
        pytest.fail(f"전제 깨짐: controls 실행 실패 {r.rc} {r.err}")
    assert "이 장비가 망 구성도에 없습니다 — 닿지 않는다고 단정하지 않습니다. 그래서" in r.out, r.out
    assert "경로 일부가 추론이라" not in r.out and "닿는 길을 찾지 못했습니다. " not in r.out


# H03 의 '모름' 이유 — 닿는 길을 본 진입점과 보지 못한 진입점
def _f48_h03(topo, max_hops=5):
    import dataclasses
    from otai import priority
    from otai.model import load_asset
    from otai.policy import DEFAULT_POLICY
    ctx = priority.Context(decision=support.decide(FW48), asset=load_asset(REPO / asset_path(FW48)), topology=topo,
                           policy=dataclasses.replace(DEFAULT_POLICY, max_hops=max_hops))
    found = priority._external_zone(ctx)
    return found.value, found.evidence


def test_f48_h03_does_not_say_a_route_exists_when_the_search_was_cut_before_finding_one(tmp_path, monkeypatch):
    """내부 진입점 ENG 는 확인 경로 1홉, 외부 진입점 NET 은 어떤 길로도 닿지 않는다. 상태 수 한도에 걸려 끝까지 따라가지
    못하면 H03 은 보류다 — 그 이유가 'NET 에서 닿는 길이 있으나' 라고 하지 않는다(길은 없다). '보지 못했다' 고 말한다."""
    from otai import paths
    topo = _f18_load(tmp_path, [("ENG", "T", F47_NET), ("NET", "A"), ("A", "B"), ("B", "C")], entries=("ENG", "NET"),
                     levels={"ENG": 3.0, "NET": 5.0})
    if _f48_h03(topo)[0] is not Tri.FALSE:
        pytest.fail("전제 깨짐: 한도에 걸리지 않으면 H03 은 '아니오' 여야 합니다(NET 은 닿지 않는다)")
    monkeypatch.setattr(paths, "MAX_STATES", 3)
    r = _f18_reach(topo)
    if r.verdict is not Tri.TRUE or r.closure_complete or "NET" in {e for e, _ in r.reach}:
        pytest.fail(f"전제 깨짐: {r.verdict} · 끝까지 봄 {r.closure_complete} · {r.reach}")
    value, why = _f48_h03(topo)
    assert value is Tri.UNKNOWN, why
    assert "닿는 길이 있으나" not in why, why
    assert "진입점 NET 에서 이 자산에 닿는 길이 있는지는 경로 탐색이 한도에 걸려 끝까지 보지 못했습니다" in why, why
    assert why.endswith("진입점이 모두 내부라고 단정하지 않습니다"), why


def test_f48_control_h03_still_says_a_route_exists_for_an_entry_it_saw_reaching(tmp_path):
    """대조군: 닿는 길을 본 외부 진입점(홉 수 밖 6홉)의 이유는 한 글자도 바뀌지 않는다."""
    value, why = _f48_h03(_f18_load(tmp_path, **F18_TWO_ENTRIES))
    assert (value, why) == (Tri.UNKNOWN, "외부(또는 레벨 미상) 진입점 NET 에서 이 자산에 닿는 길이 있으나 확인된 경로가 아닙니다 "
                                         "(추론·미상 구간을 지나거나, 5홉 안에서 찾지 못했습니다) — 진입점이 모두 내부라고 "
                                         "단정하지 않습니다")


def test_f48_control_h03_is_pending_when_the_list_is_cut_and_the_outside_entry_reaches_only_by_inference(tmp_path, monkeypatch):
    """대조군: 내부 진입점의 확인 경로가 목록 상한(4)을 다 채우고, 외부 진입점 NET 은 추론 엣지로만 닿는다 — 잘린 목록 때문에
    다시 찾아도 확인 경로가 없으므로 H03 은 '아니오' 도 '예' 도 아닌 보류다."""
    from otai import paths
    monkeypatch.setattr(paths, "MAX_PATHS", 4)
    topo = _f18_grid(tmp_path, width=2, status="observed", extra=[("NET", "T", {"status": "inferred"})],
                     entries=("E", "NET"), levels={"E": 3.0, "NET": 5.0})
    r = _f18_reach(topo)
    if (r.verdict, r.truncated) != (Tri.TRUE, True):
        pytest.fail(f"전제 깨짐: {r.verdict} · 잘림 {r.truncated}")
    value, why = _f48_h03(topo)
    assert value is Tri.UNKNOWN and "진입점 NET 에서 이 자산에 닿는 길이 있으나 확인된 경로가 아닙니다" in why, why


# ── F50 · `report` 가 승인된 정책을 보기 전에 '보고서를 만듭니다' 를 찍는다 — 어기는 정책에서 멈추는데 표준 출력이 비지 않는다
def _f50_commands(sandbox: Path) -> dict:
    """판정에 정책을 쓰는 명령 전부(`ask` 는 서버라 뺀다) — 이름 → (명령, 그 명령이 쓰는 파일 또는 None). 정책은 `pol/`(어기는 정책)."""
    judged = ["--advisory", A1, "--kev", KEV, "--topology", TOPOLOGY, "--as-of", AS_OF, "--data", "pol"]
    reports = {f"report-{fmt}": (["report", "--assets", "fixtures/assets", *judged, "--out", f"out/f50.{fmt}"], f"out/f50.{fmt}")
               for fmt in ("csv", "html", "xlsx")}
    return {
        **reports,
        "decide": (["decide", "--asset", asset_path(FW48), "--advisory", A1, "--as-of", AS_OF, "--data", "pol"], None),
        "queue": (["queue", "--assets", "fixtures/assets", *judged], None),
        "controls": (["controls", "--asset", asset_path(FW48), *judged], None),
        "paths": (["paths", "--topology", TOPOLOGY, "--target", "cell-press", "--as-of", AS_OF, "--data", "pol"], None),
        "render": (["render", "--topology", TOPOLOGY, "--target", "cell-press", "--as-of", AS_OF, "--data", "pol",
                    "--out", "out/f50.html"], "out/f50.html"),
    }


F50_COMMANDS = ["controls", "decide", "paths", "queue", "render", "report-csv", "report-html", "report-xlsx"]


@pytest.mark.parametrize("command", F50_COMMANDS)
def test_f50_a_policy_below_the_safety_floor_stops_the_command_before_it_prints(sandbox, command):
    """안전 하한을 어기는 승인된 정책을 만나면 판정 명령은 이유 한 줄로 멈춘다(F3) — **표준 출력에는 아무것도 없고** 파일도 쓰지 않는다.
    고치기 전: `report` 만 정책을 읽기 전에 '보고서를 만듭니다 — 자산 12대 …' 를 찍었다(멈추기는 했고 보고서 파일도 없었다)."""
    _stuck_policy_dir(sandbox)
    argv, written = _f50_commands(sandbox)[command]
    r = run_cli(*argv)
    if not (isinstance(r.rc, str) and "승인된 정책" in r.rc and "vendor_critical_cvss" in r.rc):
        pytest.fail(f"전제 깨짐: 어기는 정책에서 멈추지 않았습니다 rc={r.rc!r} {r.err[-200:]}")
    assert (r.out, written is not None and (sandbox / written).exists()) == ("", False), r.out[:200]


def test_f50_report_under_a_policy_below_the_safety_floor_is_one_line_in_a_real_process(sandbox):
    """실제 프로세스로: 표준 출력은 비고 · 표준 오류는 그 이유 한 줄 · 종료 코드 1 · 보고서 파일은 없다."""
    _stuck_policy_dir(sandbox)
    rc, out, lines = _o9_one_line(sandbox, lambda sb: _f50_commands(sb)["report-csv"][0])
    assert (rc, out, len(lines)) == (1, "", 1) and "승인된 정책" in lines[0], (rc, out[:200], lines[-2:])
    assert not (sandbox / "out" / "f50.csv").exists()


def test_f50_control_report_with_a_usable_policy_still_announces_and_writes(sandbox):
    """대조군: 쓸 수 있는 정책이면 `report` 는 전처럼 진행 줄을 찍고 보고서를 쓴다 — 위 검사가 '아무것도 못 한다' 로 통과한 것이 아니다."""
    root = _stuck_policy_dir(sandbox)
    (root / "current").write_text(GOOD_ID, encoding="utf-8")
    argv, written = _f50_commands(sandbox)["report-csv"]
    r = run_cli(*argv)
    assert r.rc == 0 and r.out.startswith("보고서를 만듭니다 — 자산 12대") and (sandbox / written).is_file(), (r.rc, r.out[:200], r.err)


# ── F51 · zip 을 읽다 난 오류가 목록(ZIP_ERRORS)에 없으면 샜다 · safe_extract 가 옮길 자리를 보지 않고 옮겼다
F51_TEXT = b"hello world, this is member content. " * 8


def _f51_central_offset(raw: bytes, name: str) -> int:
    """중앙 디렉터리에서 그 멤버의 항목이 시작하는 자리."""
    i = raw.find(b"PK\x01\x02")
    while i != -1:
        n = struct.unpack_from("<H", raw, i + 28)[0]
        if raw[i + 46:i + 46 + n] == name.encode():
            return i
        i = raw.find(b"PK\x01\x02", i + 4)
    pytest.fail(f"전제 깨짐: 중앙 디렉터리에 {name} 이 없습니다")


def _f51_break(path: Path, members, target: str, shape: str) -> Path:
    """`members` 로 zip 을 만들고 `target` 멤버를 그 모양으로 망가뜨린다 — 넷 다 표준 라이브러리가 ZIP_ERRORS 밖의 예외를 던진다.

    utf8-name-central  중앙 디렉터리의 이름에 'UTF-8 이름' 플래그를 켜고 첫 바이트를 0xFF 로 → 열 때 UnicodeDecodeError
    utf8-name-local    로컬 헤더에만 같은 일을 → 사전 검사는 지나고 멤버를 열 때 UnicodeDecodeError
    bzip2-stream       bzip2 로 압축한 멤버의 스트림 머리를 깨뜨림 → 읽을 때 OSError(Invalid data stream)
    lzma-properties    LZMA 로 압축한 멤버의 속성 바이트를 깨뜨림 → 읽을 때 LZMAError
    """
    method = {"bzip2-stream": zipfile.ZIP_BZIP2, "lzma-properties": zipfile.ZIP_LZMA}.get(shape, zipfile.ZIP_DEFLATED)
    make_zip(path, members, compression=method)
    with zipfile.ZipFile(path) as zf:
        local = zf.getinfo(target).header_offset
    data = bytearray(path.read_bytes())
    if shape == "utf8-name-central":
        c = _f51_central_offset(bytes(data), target)
        struct.pack_into("<H", data, c + 8, struct.unpack_from("<H", data, c + 8)[0] | 0x0800)
        data[c + 46] = 0xFF
    elif shape == "utf8-name-local":
        struct.pack_into("<H", data, local + 6, struct.unpack_from("<H", data, local + 6)[0] | 0x0800)
        data[local + 30] = 0xFF
    else:
        n, m = struct.unpack_from("<HH", data, local + 26)
        data[local + 30 + n + m + (0 if shape == "bzip2-stream" else 4)] = 0xFF
    path.write_bytes(bytes(data))
    return path


def _f51_stdlib_error(path: Path) -> BaseException:
    """전제: 표준 라이브러리로 그냥 읽으면 예외가 난다 — 그 예외를 돌려준다(안 나면 이 모양은 더 이상 깨진 zip 이 아니다)."""
    try:
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                zf.read(info)
    except Exception as exc:                                    # noqa: BLE001
        return exc
    pytest.fail(f"전제 깨짐: 이 파이썬의 zipfile 은 {path.name} 을 그냥 읽습니다")


F51_SHAPES = ["utf8-name-central", "utf8-name-local", "bzip2-stream", "lzma-properties"]
F51_PLAIN = [("ok.txt", b"ok"), ("a.txt", F51_TEXT)]
F51_BUNDLE = [("manifest.json", b'{"sig_alg": "ed25519", "files": []}' + b" " * 200), ("manifest.sig", b"x" * 64)]
F51_XLSX = [("[Content_Types].xml", b"<?xml version='1.0'?><Types/>"), ("xl/workbook.xml", b"<workbook/>" + b" " * 300)]


def test_f51_control_these_archives_break_outside_the_listed_zip_errors(tmp_path):
    """대조군: 네 모양 다 표준 라이브러리가 예외를 던지고, 이 PC 의 파이썬에서는 그것이 `ZIP_ERRORS` 목록 밖이다(F5 가 잡지 못한 까닭).
    파이썬의 판이 바뀌어 목록 안의 예외로 드러나게 되어도 아래 검사들은 그대로 옳다 — 그래서 여기서는 '던진다' 만 요구한다."""
    kinds = {s: type(_f51_stdlib_error(_f51_break(tmp_path / f"{s}.zip", F51_PLAIN, "a.txt", s))).__name__ for s in F51_SHAPES}
    assert set(kinds) == set(F51_SHAPES) and all(kinds.values()), kinds


@pytest.mark.parametrize("shape", F51_SHAPES)
def test_f51_a_zip_that_breaks_in_an_unlisted_way_is_unsafe_input_and_leaves_nothing(tmp_path, shape):
    """깨진 zip 은 어떻게 깨졌든 `UnsafeInput` 이다 — 풀다 만 것이 남지 않고 대상에 있던 파일은 그대로다.
    고치기 전: `UnicodeDecodeError` · `OSError` · `LZMAError` 가 그대로 샜다(남은 것은 없었다)."""
    from otai.safeio import inspect_zip, safe_extract
    z = _f51_break(tmp_path / "b.zip", F51_PLAIN, "a.txt", shape)
    _f51_stdlib_error(z)
    out = tmp_path / "out"
    out.mkdir()
    (out / "keep.txt").write_bytes(b"keep")
    if shape == "utf8-name-central":
        _expect_unsafe(inspect_zip, z)                          # 중앙 디렉터리가 깨진 것은 사전 검사에서 드러난다
    _expect_unsafe(safe_extract, z, out)
    assert [(p.name, p.read_bytes()) for p in files_under(out)] == [("keep.txt", b"keep")]
    assert sorted(p.name for p in tmp_path.iterdir()) == ["b.zip", "out"], "풀다 만 폴더가 남았습니다"


@pytest.mark.parametrize("shape", F51_SHAPES)
def test_f51_a_bundle_that_breaks_in_an_unlisted_way_is_reported_not_raised(sandbox, tmp_path, shape):
    """번들 검증은 그런 zip 도 결과(`ok=False`)로 말한다 — 매니페스트는 서명을 보기 **전에** 읽으므로 누구나 만들 수 있는 입력이다.
    명령줄의 `bundle-verify` · `bundle-apply` 는 거부를 감사 기록에 남긴다. 고치기 전: 예외가 새서 기록도 남지 않았다."""
    from otai.bundle import apply_bundle, read_current, verify_bundle
    from otai.store import Store
    _, pub = support.fixed_keys(sandbox)
    z = _f51_break(tmp_path / "b.zip", F51_BUNDLE, "manifest.json", shape)
    _f51_stdlib_error(z)
    try:
        v = verify_bundle(z, pub)
        a = apply_bundle(z, pub, tmp_path / "data")
        cli = [run_cli("bundle-verify", "--bundle", z, "--pub", pub, "--store", "audit.db", "--as-of", AS_OF),
               run_cli("bundle-apply", "--bundle", z, "--pub", pub, "--data", tmp_path / "data2", "--store", "audit.db",
                       "--as-of", AS_OF)]
    except Exception as exc:                                    # noqa: BLE001
        raise AssertionError(f"{type(exc).__name__} 가 샜습니다 — 결과(ok=False)로 말해야 합니다: {exc}") from exc
    assert (v.ok, a.ok) == (False, False) and "안전하지 않은 아카이브" in v.reason, v.reason
    assert read_current(tmp_path / "data") is None and files_under(tmp_path / "data") == []
    assert [(r.rc, "거부" in r.out) for r in cli] == [(1, True), (1, True)], [(r.rc, r.out, r.err) for r in cli]
    s = Store(str(sandbox / "audit.db"))
    try:
        rejected = s.events("bundle_rejected")
    finally:
        s.close()
    assert len(rejected) == 2 and all("안전하지 않은 아카이브" in e["detail_json"] for e in rejected)
    assert files_under(tmp_path / "data2") == []


@pytest.mark.parametrize("shape", F51_SHAPES)
def test_f51_an_xlsx_that_breaks_in_an_unlisted_way_is_unsafe_input(sandbox, tmp_path, shape):
    """엑셀 자산대장도 zip 이다 — 읽기(`scan` · `rows_of`)는 `UnsafeInput` 이고, `import --xlsx` 는 '거부' 한 줄 · 종료 코드 1 ·
    감사 기록(거부 사유)이다. 고치기 전: 예외가 새서 추적 출력으로 끝났다."""
    from otai import xlsxread
    from otai.store import Store
    p = _f51_break(tmp_path / "a.xlsx", F51_XLSX, "xl/workbook.xml", shape)
    _f51_stdlib_error(p)
    _expect_unsafe(lambda: xlsxread.scan(p))
    _expect_unsafe(lambda: xlsxread.rows_of(p, "Sheet", 1))
    try:
        r = run_cli("import", "--xlsx", p, "--out", "out/assets", "--as-of", AS_OF, "--store", "audit.db")
    except Exception as exc:                                    # noqa: BLE001
        raise AssertionError(f"{type(exc).__name__} 가 명령 밖으로 샜습니다: {exc}") from exc
    assert r.rc == 1 and r.out.startswith("거부: ") and r.out.count("\n") == 1, (r.rc, r.out, r.err)
    s = Store(str(sandbox / "audit.db"))
    try:
        rows = s.events("import_dry_run")
    finally:
        s.close()
    assert len(rows) == 1 and "rejected" in rows[0]["detail_json"], [dict(e) for e in rows]


F51_RAISED = {"key-error": KeyError("시험용"), "os-error": OSError("시험용"), "memory-error": MemoryError("시험용"),
              "unicode-error": UnicodeDecodeError("utf-8", b"\xff", 0, 1, "시험용")}


@pytest.mark.parametrize("where", ["open", "read"])
@pytest.mark.parametrize("raised", sorted(F51_RAISED))
def test_f51_whatever_the_zip_reader_raises_becomes_unsafe_input(tmp_path, monkeypatch, where, raised):
    """예외의 종류를 세지 않는다 — 멀쩡한 zip 을 두고 표준 라이브러리의 '멤버 열기' · '멤버 읽기' 가 아무 예외나 던지게 해도
    풀기 · 번들 검증 · 엑셀 읽기가 전부 `UnsafeInput`(`ok=False`)이다. 파이썬의 판이 바뀌어 다른 예외가 생겨도 새지 않는다는 뜻이다.
    고치기 전: 목록(`ZIP_ERRORS`)에 없는 것은 그대로 샜다."""
    from otai import xlsxread
    from otai.bundle import verify_bundle
    from otai.safeio import safe_extract
    plain = make_zip(tmp_path / "p.zip", F51_PLAIN)
    bundle = make_zip(tmp_path / "b.zip", F51_BUNDLE)
    xlsx = make_zip(tmp_path / "a.xlsx", F51_XLSX)
    (tmp_path / "missing.pub").write_bytes(b"\0" * 32)

    def boom(*a, **k):
        raise F51_RAISED[raised]

    monkeypatch.setattr(zipfile.ZipFile if where == "open" else zipfile.ZipExtFile, where, boom)
    _expect_unsafe(safe_extract, plain, tmp_path / "out")
    _expect_unsafe(lambda: xlsxread.scan(xlsx))
    try:
        v = verify_bundle(bundle, tmp_path / "missing.pub")
    except Exception as exc:                                    # noqa: BLE001
        raise AssertionError(f"{type(exc).__name__} 가 샜습니다 — 결과(ok=False)로 말해야 합니다") from exc
    assert v.ok is False and "안전하지 않은 아카이브" in v.reason, v.reason
    assert sorted(p.name for p in tmp_path.iterdir()) == ["a.xlsx", "b.zip", "missing.pub", "p.zip"], "풀다 만 폴더가 남았습니다"


def test_f51_control_a_path_that_is_not_there_is_still_a_path_error(tmp_path):
    """대조군: 없는 파일은 깨진 zip 이 아니다 — 전처럼 `FileNotFoundError` 다(F5 의 결정: 입력이 나쁜 것이 아니라 경로가 틀렸다)."""
    from otai import xlsxread
    from otai.bundle import verify_bundle
    from otai.safeio import inspect_zip, safe_extract
    missing = tmp_path / "nope.zip"
    got = []
    for fn in (lambda: inspect_zip(missing), lambda: safe_extract(missing, tmp_path / "out"),
               lambda: verify_bundle(missing, tmp_path / "k.pub"), lambda: xlsxread.scan(missing)):
        try:
            fn()
            got.append("returned")
        except Exception as exc:                                # noqa: BLE001
            got.append(type(exc).__name__)
    assert got == ["FileNotFoundError"] * 4 and sorted(p.name for p in tmp_path.iterdir()) == []


def test_f51_control_a_failure_while_writing_is_not_called_a_broken_zip(tmp_path, monkeypatch):
    """대조군: 풀어 쓰는 쪽의 오류(디스크가 찼다)는 zip 탓이 아니다 — `UnsafeInput` 으로 바꾸지 않고 그대로 낸다. 남는 것은 없다."""
    from otai import safeio
    z = make_zip(tmp_path / "g.zip", F51_PLAIN)
    real_open = open

    class Full:
        def __init__(self, fh):
            self.fh = fh

        def __enter__(self):
            return self

        def __exit__(self, *a):
            self.fh.close()

        def write(self, data):
            raise OSError(28, "No space left on device")

    def fake_open(path, mode="r", *a, **k):
        fh = real_open(path, mode, *a, **k)
        return Full(fh) if mode == "wb" else fh

    monkeypatch.setattr(safeio, "open", fake_open, raising=False)
    try:
        safeio.safe_extract(z, tmp_path / "out")
        got = "returned"
    except safeio.UnsafeInput as exc:
        got = f"UnsafeInput: {exc}"
    except OSError as exc:
        got = f"OSError: {exc.strerror}"
    assert got == "OSError: No space left on device"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["g.zip"]


F51_NAMES = {
    # 이름 → 멤버 목록. 중앙 디렉터리의 검사는 지나고, 임시 폴더에 자리를 만들 때 파일 시스템이 거절한다
    "file-and-folder-of-one-name": [("ok.txt", b"ok"), ("d", b"file"), ("d/b.txt", b"b")],
    "name-too-long-for-the-file-system": [("ok.txt", b"ok"), ("n" * 300 + ".txt", b"x")],
}


@pytest.mark.parametrize("names", sorted(F51_NAMES))
def test_f51_a_member_name_the_file_system_refuses_is_unsafe_input_and_leaves_nothing(tmp_path, names):
    """파일이면서 폴더인 이름 · 파일 시스템이 받지 않는 이름도 아카이브가 나쁜 것이다 — `UnsafeInput` 이고 그 멤버를 말한다.
    사유에 임시 폴더의 경로는 싣지 않는다(감사 기록에 남는 글이다). 고치기 전: `OSError`(FileExistsError 등)가 샜다."""
    from otai.safeio import UnsafeInput, inspect_zip, safe_extract
    z = make_zip(tmp_path / "n.zip", F51_NAMES[names], compression=zipfile.ZIP_STORED)
    if len(inspect_zip(z)) != len(F51_NAMES[names]):
        pytest.fail("전제 깨짐: 사전 검사가 이 zip 을 지나지 않습니다")
    out = tmp_path / "out"
    out.mkdir()
    (out / "keep.txt").write_bytes(b"keep")
    try:
        safe_extract(z, out)
        raise AssertionError("거부되지 않았습니다")
    except UnsafeInput as exc:
        culprit = F51_NAMES[names][-1][0]
        assert exc.member == culprit and "partial-" not in str(exc) and str(tmp_path) not in str(exc), str(exc)
    except OSError as exc:
        raise AssertionError(f"UnsafeInput 이 아니라 {type(exc).__name__} 가 샜습니다") from exc
    assert [(p.name, p.read_bytes()) for p in files_under(out)] == [("keep.txt", b"keep")]
    assert sorted(p.name for p in tmp_path.iterdir()) == ["n.zip", "out"]


def _f51_link(target: Path, link: Path) -> None:
    """`link` 를 `target` 폴더로 가는 링크로 만든다 — Windows 는 정션(권한이 필요 없다), 그 밖은 심볼릭 링크."""
    import os
    if os.name == "nt":
        import _winapi
        _winapi.CreateJunction(str(target), str(link))
    else:
        os.symlink(target, link, target_is_directory=True)


def _f51_unlink(link: Path) -> None:
    import os
    (os.rmdir if os.name == "nt" else os.unlink)(link)          # 링크만 지운다 — 가리키는 폴더는 그대로


def _f51_tree(root: Path) -> list:
    return sorted((p.relative_to(root).as_posix(), p.read_bytes()) for p in files_under(root))


def test_f51_a_link_inside_the_target_folder_does_not_take_the_extraction_outside(tmp_path):
    """이미 있는 대상 폴더 안에 **밖을 가리키는 링크**(심볼릭 링크 · Windows 의 정션)가 있으면, 그 아래로 풀리는 멤버는 대상 밖에 쓰인다.
    옮기기 전에 옮길 자리의 실제 경로를 전부 본다 — 하나라도 밖이면 `UnsafeInput` 이고 **아무것도 옮기지 않는다**.
    고치기 전(F5 가 임시 폴더에 풀게 하면서 생겼다): 임시 폴더 안의 경로만 보고 옮겨, 밖의 폴더에 `b.txt` 가 쓰였다."""
    from otai.safeio import UnsafeInput, safe_extract
    outside, dest = tmp_path / "outside", tmp_path / "dest"
    outside.mkdir()
    dest.mkdir()
    (dest / "a.txt").write_bytes(b"keep")
    _f51_link(outside, dest / "d")
    z = make_zip(tmp_path / "l.zip", [("a.txt", b"NEW"), ("d/b.txt", b"written through the link")])
    try:
        try:
            got = safe_extract(z, dest)
        except UnsafeInput as exc:
            got = exc
        state = (_f51_tree(outside), (dest / "a.txt").read_bytes())
    finally:
        _f51_unlink(dest / "d")
    assert isinstance(got, UnsafeInput) and got.member == "d/b.txt" and "밖" in got.reason, got
    assert state == ([], b"keep"), state
    assert sorted(p.name for p in tmp_path.iterdir()) == ["dest", "l.zip", "outside"]


def test_f51_control_a_link_that_stays_inside_the_target_folder_is_followed(tmp_path):
    """대조군: 대상 폴더 **안**을 가리키는 링크는 막지 않는다 — 실제 경로가 대상 안이면 전처럼 푼다."""
    from otai.safeio import safe_extract
    dest = tmp_path / "dest"
    (dest / "real").mkdir(parents=True)
    _f51_link(dest / "real", dest / "d")
    z = make_zip(tmp_path / "l.zip", [("d/b.txt", b"b")])
    try:
        assert safe_extract(z, dest) == ["d/b.txt"]
        assert (dest / "real" / "b.txt").read_bytes() == b"b"
    finally:
        _f51_unlink(dest / "d")


F51_BLOCKED = {
    # 이름 → (대상 폴더에 먼저 있는 것을 만드는 함수, 멤버 목록, 막히는 멤버). 첫 멤버는 옮길 수 있고 뒤의 멤버가 막힌다
    "a-file-where-a-folder-is-needed": (lambda d: (d / "d").write_bytes(b"i am a file"),
                                        [("a.txt", b"NEW"), ("d/b.txt", b"b")], "d/b.txt"),
    "a-folder-where-a-file-is-needed": (lambda d: (d / "z.txt").mkdir(),
                                        [("a.txt", b"NEW"), ("z.txt", b"z")], "z.txt"),
}


@pytest.mark.parametrize("blocked", sorted(F51_BLOCKED))
def test_f51_a_target_folder_that_blocks_one_member_gets_none_of_them(tmp_path, blocked):
    """대상 폴더에 이미 있는 것 때문에 멤버 하나를 놓을 수 없으면(폴더 자리에 파일 · 파일 자리에 폴더) **하나도 옮기지 않고**
    `UnsafeInput` 으로 그 멤버를 말한다. 고치기 전: 앞의 멤버(`a.txt`)를 덮어쓴 뒤 `OSError` 로 멈췄다 — '전부 풀리거나 아무것도
    남지 않는다' 가 깨졌다."""
    from otai.safeio import UnsafeInput, safe_extract
    prepare, members, culprit = F51_BLOCKED[blocked]
    dest = tmp_path / "dest"
    dest.mkdir()
    (dest / "a.txt").write_bytes(b"keep")
    prepare(dest)
    before = _f51_tree(dest)
    z = make_zip(tmp_path / "c.zip", members)
    try:
        got = safe_extract(z, dest)
    except UnsafeInput as exc:
        got = exc
    except OSError as exc:
        got = f"{type(exc).__name__} 가 샜습니다"
    assert (_f51_tree(dest), isinstance(got, UnsafeInput) and got.member) == (before, culprit), (got, _f51_tree(dest))
    assert sorted(p.name for p in tmp_path.iterdir()) == ["c.zip", "dest"]


def test_f51_control_an_existing_file_of_the_same_name_is_still_replaced(tmp_path):
    """대조군: 대상에 같은 이름의 **파일**이 있는 것은 막지 않는다 — 전처럼 새 것으로 바뀌고, zip 에 없는 파일은 그대로다."""
    from otai.safeio import safe_extract
    dest = tmp_path / "dest"
    (dest / "d").mkdir(parents=True)
    for rel in ("a.txt", "d/b.txt", "keep.txt"):
        (dest / rel).write_bytes(b"old")
    z = make_zip(tmp_path / "g.zip", [("a.txt", b"NEW-a"), ("d/b.txt", b"NEW-b")])
    assert safe_extract(z, dest) == ["a.txt", "d/b.txt"]
    assert _f51_tree(dest) == [("a.txt", b"NEW-a"), ("d/b.txt", b"NEW-b"), ("keep.txt", b"old")]


# 서명은 맞는데 모양이 틀린 매니페스트 — 서명 키를 쥔 쪽의 실수(또는 고의)다. 검증은 예외가 아니라 결과로 말한다 (F5 의 약속)
F51_MANIFESTS = {
    # 이름 → (매니페스트의 글자, zip 에 더 넣는 멤버). 고치기 전: AttributeError · TypeError · KeyError 가 verify_bundle 밖으로 샜다
    "manifest-is-a-list": ("[]", []),
    "manifest-is-text": ('"x"', []),
    "files-is-text": ('{"sig_alg": "ed25519", "files": "abc"}', []),
    "files-is-null": ('{"sig_alg": "ed25519", "files": null}', []),
    "file-entry-is-a-number": ('{"sig_alg": "ed25519", "files": [5]}', []),
    "file-entry-without-path": ('{"sig_alg": "ed25519", "files": [{"sha256": "00"}]}', []),
    "file-entry-without-sha256": ('{"sig_alg": "ed25519", "files": [{"path": "a.txt"}]}', [("a.txt", b"a")]),
}


def _f51_signed(sandbox: Path, tmp_path: Path, manifest: str, extra=()) -> tuple:
    """그 글자를 매니페스트로 삼아 **테스트 키로 서명한** 번들. (zip, 공개키). 전제(pytest.fail): 서명이 실제로 맞는다."""
    from otai import bundle
    key, pub = support.fixed_keys(sandbox)
    canonical = manifest.encode("utf-8")
    signature = bundle._sign(canonical, key)
    if not bundle._verify_sig(canonical, signature, pub):
        pytest.fail("전제 깨짐: 테스트 키의 서명이 맞지 않습니다")
    z = make_zip(tmp_path / "signed.zip", [(bundle.MANIFEST_NAME, canonical), (bundle.SIG_NAME, signature), *extra])
    return z, pub


@pytest.mark.parametrize("shape", sorted(F51_MANIFESTS))
def test_f51_a_signed_manifest_of_the_wrong_shape_is_reported_not_raised(sandbox, tmp_path, shape):
    """서명이 맞아도 매니페스트의 모양이 틀리면(객체가 아니다 · `files` 가 목록이 아니다 · 항목에 글자인 `path` · `sha256` 이 없다)
    `verify_bundle` 은 `ok=False` 와 이유로 말하고 `apply_bundle` 은 아무것도 바꾸지 않는다 — 서명은 보낸 이를 증명할 뿐 잘 만들어졌음을
    증명하지 않는다(ADR-041). 고치기 전: 파이썬 예외가 그대로 나왔다."""
    from otai.bundle import apply_bundle, read_current, verify_bundle
    text, extra = F51_MANIFESTS[shape]
    z, pub = _f51_signed(sandbox, tmp_path, text, extra)
    try:
        v = verify_bundle(z, pub)
        a = apply_bundle(z, pub, tmp_path / "data")
    except Exception as exc:                                    # noqa: BLE001
        raise AssertionError(f"{type(exc).__name__} 가 샜습니다 — 결과(ok=False)로 말해야 합니다: {exc}") from exc
    assert (v.ok, a.ok) == (False, False) and "매니페스트" in v.reason, v.reason
    assert read_current(tmp_path / "data") is None and files_under(tmp_path / "data") == []


def test_f51_control_a_signed_manifest_of_the_right_shape_still_verifies(sandbox, tmp_path):
    """대조군: 같은 방법으로 서명한 **모양이 맞는** 매니페스트(파일 하나)는 검증을 통과한다 — 위 검사가 전부 거부해서 통과한 것이 아니다.
    서명이 틀리면 전처럼 '서명 검증 실패' 다(모양을 보기 전이다)."""
    import hashlib
    from otai.bundle import verify_bundle
    digest = hashlib.sha256(b"a").hexdigest()
    z, pub = _f51_signed(sandbox, tmp_path, '{"sig_alg": "ed25519", "files": [{"path": "a.txt", "sha256": "%s"}]}' % digest, [("a.txt", b"a")])
    assert verify_bundle(z, pub).ok is True
    wrong = make_zip(tmp_path / "wrong.zip", [("manifest.json", b"[]"), ("manifest.sig", b"x" * 64)])
    assert verify_bundle(wrong, pub).reason == "서명 검증 실패"


# ── F52 · `policy approve` 가 --candidate 없이 기본 정책을 승인했다 · `policy rollback` 은 --to 없이 추적 출력으로 죽었다
def _f52_cli(*argv):
    """`run_cli` — 예외가 명령 밖으로 새면 그것을 단언 실패로 바꾼다(고치기 전의 모양이 예외다)."""
    try:
        return run_cli(*argv)
    except Exception as exc:                                    # noqa: BLE001
        raise AssertionError(f"{type(exc).__name__} 가 명령 밖으로 샜습니다: {exc}") from exc


def _f52_strict(sandbox: Path, data: str = "data") -> tuple:
    """운영자가 승인해 둔 더 엄격한 정책(신선도 10일). (정책 폴더, 그 정책의 id)."""
    _approve(sandbox, data, freshness_days=SHORT)
    root = sandbox / data / "policy"
    return root, _current(root)


def _f52_events(sandbox: Path, name: str = "audit.db") -> list:
    from otai.store import Store
    if not (sandbox / name).exists():
        return []
    s = Store(str(sandbox / name))
    try:
        return [e["action"] for e in s.events()]
    finally:
        s.close()


F52_WITHOUT_A_CHOICE = {
    # 이름 → (명령, 그 줄이 말해야 하는 것들). 전부 한 줄 · 종료 코드 2 · 아무것도 바뀌지 않는다
    "approve": (["policy", "approve"], ["otai policy approve: error: the following arguments are required: --candidate —",
                                         "--candidate default"]),
    "approve-with-data": (["policy", "approve", "--data", "data"], ["required: --candidate —", "--candidate default"]),
    "approve-with-audit-log": (["policy", "approve", "--store", "audit.db", "--as-of", AS_OF],
                               ["required: --candidate —", "--candidate default"]),
    "approve-without-as-of-either": (["policy", "approve", "--store", "audit.db"], ["required: --candidate, --as-of —"]),
    "rollback": (["policy", "rollback"], ["otai policy rollback: error: the following arguments are required: --to —",
                                           "data/policy"]),
    "rollback-with-audit-log": (["policy", "rollback", "--store", "audit.db", "--as-of", AS_OF], ["required: --to —"]),
    "rollback-without-as-of-either": (["policy", "rollback", "--store", "audit.db"], ["required: --to, --as-of —"]),
}


@pytest.mark.parametrize("case", sorted(F52_WITHOUT_A_CHOICE))
def test_f52_approve_and_rollback_do_nothing_without_an_explicit_choice(sandbox, case):
    """무엇을 승인할지(`--candidate`) · 어디로 되돌릴지(`--to`)를 적지 않으면 짐작하지 않는다 — 표준 오류에 한 줄 · 종료 코드 2 ·
    표준 출력은 비고 · 승인된 정책은 그대로이고 · 감사 기록도 남지 않는다.
    고치기 전: `policy approve` 는 **기본 정책을 승인했다**(운영자의 10일 정책이 말없이 365일로 — 종료 코드 0) ·
    `policy rollback` 은 TypeError 추적 출력이었다."""
    root, strict = _f52_strict(sandbox)
    argv, says = F52_WITHOUT_A_CHOICE[case]
    r = _f52_cli(*argv)
    assert (r.rc, r.out, _current(root), _f14c_show()) == (2, "", strict, SHORT), (r.rc, r.out, r.err)
    assert r.err.count("\n") == 1 and r.err.endswith("\n") and all(s in r.err for s in says), r.err
    assert sorted(p.name for p in root.iterdir()) == sorted([strict, "current"]) and _f52_events(sandbox) == []


@pytest.mark.parametrize("action", ["approve", "rollback"])
def test_f52_a_policy_command_without_its_choice_is_one_line_and_exit_code_2_in_a_real_process(sandbox, action):
    """실제 프로세스로: 표준 출력은 비고 · 표준 오류는 한 줄(추적 출력이 아니다) · 종료 코드 2 — argparse 의 '필수 인자' 와 같다."""
    rc, out, lines = _o9_one_line(sandbox, lambda sb: ["policy", action])
    assert (rc, out, len(lines)) == (2, "", 1) and lines[0].startswith(f"otai policy {action}: error: "), (rc, out, lines[-2:])
    assert not (sandbox / "data" / "policy").exists()


def test_f52_candidate_default_is_the_written_way_to_approve_the_default_policy(sandbox):
    """기본 정책으로 되돌리는 길은 닫지 않는다 — `--candidate default` 라고 **적으면** 기본 정책을 승인한다(감사 기록도 남는다).
    `default` 라는 이름의 파일이 옆에 있어도 그 낱말은 기본 정책이다. 고치기 전: `default` 를 파일로 읽으려다 FileNotFoundError
    였고, 그런 파일이 있으면 그 파일을 승인했다."""
    from otai.policy import DEFAULT_POLICY
    root, strict = _f52_strict(sandbox)
    (sandbox / "default").write_text(json.dumps({"freshness_days": 5}), encoding="utf-8")
    r = _f52_cli("policy", "approve", "--candidate", "default", "--store", "audit.db", "--as-of", AS_OF)
    assert (r.rc, r.out.strip(), _f14c_show()) == (0, "승인: %s" % DEFAULT_POLICY.version, 365), (r.rc, r.out, r.err)
    assert _current(root) == DEFAULT_POLICY.sha256[:12] != strict and _f52_events(sandbox) == ["policy_approved"]


def test_f52_control_a_file_named_default_is_reached_by_writing_it_as_a_path(sandbox):
    """대조군: 이름이 `default` 인 파일은 `./default` 라고 적으면 전처럼 그 파일을 읽는다."""
    _f52_strict(sandbox)
    (sandbox / "default").write_text(json.dumps({"freshness_days": 5}), encoding="utf-8")
    r = _f52_cli("policy", "approve", "--candidate", "./default")
    assert (r.rc, _f14c_show()) == (0, 5), (r.rc, r.out, r.err)


def test_f52_preview_reads_candidate_default_as_the_default_policy(sandbox):
    """`policy preview --candidate default` 는 후보를 주지 않은 미리보기와 같은 말을 한다 — 같은 낱말은 두 명령에서 같은 뜻이다.
    고치기 전: `default` 를 파일로 읽으려다 FileNotFoundError 였다."""
    _f52_strict(sandbox)
    argv = ["policy", "preview", "--assets", "fixtures/assets", "--advisory", A1, "--as-of", AS_OF]
    bare, written = _f52_cli(*argv), _f52_cli(*argv, "--candidate", "default")
    if bare.rc != 0 or "변경 0건" in bare.out:
        pytest.fail(f"전제 깨짐: 후보 없는 미리보기가 변화를 말하지 않습니다 rc={bare.rc} {bare.out[:120]}")
    assert (written.rc, written.out) == (0, bare.out), (written.rc, written.out[:200], written.err)


def test_f52_control_preview_without_a_candidate_still_compares_with_the_default_policy(sandbox):
    """대조군: `preview` 는 아무것도 쓰지 않는다 — 후보가 없으면 전처럼 기본 정책과 견준다(종료 코드 0)."""
    _f52_strict(sandbox)
    assert _f14c_preview() > 0


def test_f52_control_the_as_of_line_alone_is_the_line_it_was(sandbox):
    """대조군: 고른 것은 적었고 감사 로그의 기준 시점만 빠진 경우의 한 줄은 전과 글자까지 같다(F2)."""
    root, strict = _f52_strict(sandbox)
    (sandbox / "five.json").write_text(json.dumps({"freshness_days": 5}), encoding="utf-8")
    got = [run_cli("policy", "approve", "--candidate", "five.json", "--store", "audit.db"),
           run_cli("policy", "rollback", "--to", strict, "--store", "audit.db")]
    assert [(r.rc, r.out, r.err) for r in got] == [
        (2, "", "otai policy %s: error: the following arguments are required: --as-of\n" % a) for a in ("approve", "rollback")]
    assert _current(root) == strict and _f52_events(sandbox) == []


def test_f52_control_rollback_moves_current_and_the_step_before_it_is_checked(sandbox):
    """대조군(Task 28 의 테스트 보강): 되돌리기가 `current` 를 **실제로 옮긴다** — 되돌리기 직전에 다른 정책이 지금 정책인 것을
    먼저 확인한다(F14c 의 테스트는 두 번째 승인이 실패해도 통과한다). --data 없이 ./data 에 쓰고 읽는다(X4 의 --data 쪽)."""
    root, strict = _f52_strict(sandbox)
    (sandbox / "five.json").write_text(json.dumps({"freshness_days": 5}), encoding="utf-8")
    second = run_cli("policy", "approve", "--candidate", "five.json")
    moved = _current(root)
    assert (second.rc, _f14c_show()) == (0, 5) and moved != strict, (second.rc, second.out, second.err)
    r = run_cli("policy", "rollback", "--to", strict)
    assert (r.rc, r.out, _current(root), _f14c_show()) == (0, "롤백: %s\n" % strict, strict, SHORT), (r.rc, r.out, r.err)
    assert sorted(p.name for p in root.iterdir()) == sorted([strict, moved, "current"])


@pytest.mark.parametrize("flag,folder", [((), "data"), (("--data", "pol"), "pol")], ids=["dot-data", "data-pol"])
def test_f52_control_web_names_the_policy_folder_by_its_absolute_path(sandbox, f14c_web, flag, folder):
    """대조군(Task 28 의 테스트 보강): `web` 이 시작할 때 말하는 정책 폴더는 **절대 경로**다 — 띄워 둔 뒤 현재 폴더가 바뀌어도
    같은 폴더를 가리키는 말이어야 한다. F14c 의 테스트는 줄 끝이 `pol` 인 것만 봤다."""
    r, _c = f14c_web(*flag)
    lines = [ln for ln in r.out.splitlines() if ln.startswith("  정책 ")]
    assert r.rc == 0 and len(lines) == 1, (r.rc, r.out)
    said = Path(lines[0][len("  정책 "):])
    assert said.is_absolute() and said == (sandbox / folder).resolve(), lines[0]


def test_f52_control_the_preview_helper_fails_loudly_when_preview_fails(sandbox):
    """대조군(Task 28 의 테스트 보강): `_f14c_preview` 는 미리보기가 실패하면 **테스트를 실패시킨다** — 전에는 (종료 코드, 마지막 줄)을
    돌려줘서, 두 번의 미리보기가 똑같이 실패하면 '둘이 같다' 는 단언이 통과했다."""
    _stuck_policy_dir(sandbox)                                   # 지금 정책을 읽지 못해 미리보기가 종료 코드 2 로 끝난다
    try:
        got = _f14c_preview("--data", "pol")
    except BaseException as exc:                                 # noqa: BLE001 — pytest.fail 은 Exception 이 아니다
        got = type(exc).__name__
    assert got == "Failed", got


F52_UNREADABLE = {"a-file-that-is-not-there": "f52-nope.json", "a-folder": "fixtures"}


@pytest.mark.parametrize("action", ["approve", "preview"])
@pytest.mark.parametrize("what", sorted(F52_UNREADABLE))
def test_f52_a_candidate_that_cannot_be_read_is_one_line_and_exit_code_2(sandbox, action, what):
    """`--candidate` 가 가리키는 것을 읽을 수 없으면(없는 파일 · 폴더) 표준 오류에 그 이름을 말하는 한 줄 · 종료 코드 2 —
    이 명령이 정책을 받아들이지 않을 때와 같다. 아무것도 바뀌지 않는다. 고치기 전: FileNotFoundError · PermissionError 추적 출력."""
    root, strict = _f52_strict(sandbox)
    extra = ["--assets", "fixtures/assets", "--advisory", A1, "--as-of", AS_OF] if action == "preview" else []
    r = _f52_cli("policy", action, "--candidate", F52_UNREADABLE[what], *extra)
    assert (r.rc, r.out, _current(root)) == (2, "", strict), (r.rc, r.out, r.err)
    assert r.err.count("\n") == 1 and r.err.startswith("정책을 받아들이지 않습니다: ") and F52_UNREADABLE[what] in r.err, r.err


@pytest.mark.parametrize("action", ["approve", "rollback"])
def test_f52_a_data_path_that_is_a_file_is_refused_in_one_line(sandbox, action):
    """`--data` 가 폴더가 아니라 파일이면 쓰는 명령 둘은 한 줄 · 종료 코드 2 로 멈춘다 — 그 파일은 그대로다.
    고치기 전: `approve` 는 FileExistsError 추적 출력, `rollback` 은 '실패: <id>' · 종료 코드 1(까닭을 말하지 않았다)."""
    (sandbox / "ten.json").write_text(json.dumps({"freshness_days": SHORT}), encoding="utf-8")
    before = (sandbox / "ten.json").read_bytes()
    choice = ["--candidate", "ten.json"] if action == "approve" else ["--to", GOOD_ID]
    r = _f52_cli("policy", action, *choice, "--data", "ten.json")
    assert (r.rc, r.out, (sandbox / "ten.json").read_bytes()) == (2, "", before), (r.rc, r.out, r.err)
    assert r.err.count("\n") == 1 and r.err.startswith(f"otai policy {action}: error: --data ") and "ten.json" in r.err, r.err


def _f52_plant(sandbox: Path, root: Path, trick: str) -> str:
    """`--to` 에 줄 글자와, 고치기 전 코드가 그것을 '있는 정책' 으로 보게 만드는 `policy.json` 을 심는다. 그 글자를 돌려준다."""
    good = json.dumps({"basis": "정책 폴더 밖의 파일"})
    if trick == "parent":                  # <data>/policy/../policy.json
        (root.parent / "policy.json").write_text(good, encoding="utf-8")
        return ".."
    if trick == "sibling":                 # <data>/policy/../x/policy.json
        (root.parent / "x").mkdir()
        (root.parent / "x" / "policy.json").write_text(good, encoding="utf-8")
        return "../x"
    if trick == "absolute":                # 어디든 — 절대 경로를 이으면 앞의 폴더가 버려진다
        (sandbox / "elsewhere").mkdir()
        (sandbox / "elsewhere" / "policy.json").write_text(good, encoding="utf-8")
        return str((sandbox / "elsewhere").resolve())
    if trick == "empty":                   # <data>/policy/policy.json
        (root / "policy.json").write_text(good, encoding="utf-8")
        return ""
    if trick == "nested":                  # 승인된 정책의 폴더를 다른 표기로
        return "./" + _current(root)
    name = {"too-short": "abcdef01234", "not-hex": "zzzzzzzzzzzz", "upper-case": "ABCDEF012345"}[trick]
    (root / name).mkdir()
    (root / name / "policy.json").write_text(good, encoding="utf-8")
    return name


@pytest.mark.parametrize("trick", ["absolute", "empty", "nested", "not-hex", "parent", "sibling", "too-short", "upper-case"])
def test_f52_rollback_refuses_a_to_that_is_not_a_policy_id(sandbox, trick):
    """`--to` 는 승인된 정책의 id(16진수 소문자 12자)만 받는다. 그 모양이 아니면 — `..` · `../x` · 절대 경로 · 빈 글자 · 다른 표기 ·
    손으로 만든 폴더 이름 — 그 자리에 `policy.json` 이 **있어도** 한 줄 · 종료 코드 2 로 거절하고 `current` 는 그대로다.
    고치기 전: 받은 글자를 경로에 이어 `policy.json` 이 있으면 되돌렸다 — `current` 에 `..` 이나 절대 경로가 적히고, 정책 폴더 밖의
    파일이 '승인된 정책' 이 됐다."""
    root, strict = _f52_strict(sandbox)
    to = _f52_plant(sandbox, root, trick)
    r = _f52_cli("policy", "rollback", "--to", to, "--store", "audit.db", "--as-of", AS_OF)
    assert (r.rc, r.out, _current(root), _f14c_show()) == (2, "", strict, SHORT), (r.rc, r.out, r.err, _current(root))
    assert r.err.count("\n") == 1 and r.err.startswith("otai policy rollback: error: --to ") and repr(to) in r.err, r.err
    assert _f52_events(sandbox) == []


def test_f52_control_rollback_to_an_id_that_was_approved_still_works_and_a_missing_one_still_fails(sandbox):
    """대조군: 모양이 맞는 id 는 전과 같다 — 승인된 적 있는 정책으로는 되돌리고(감사 기록이 남는다), 그런 정책이 없으면 '실패' · 종료 코드 1."""
    root, strict = _f52_strict(sandbox)
    (sandbox / "five.json").write_text(json.dumps({"freshness_days": 5}), encoding="utf-8")
    if run_cli("policy", "approve", "--candidate", "five.json").rc != 0 or _current(root) == strict:
        pytest.fail("전제 깨짐: 두 번째 정책을 승인하지 못했습니다")
    missing = run_cli("policy", "rollback", "--to", "0123456789ab")
    back = run_cli("policy", "rollback", "--to", strict, "--store", "audit.db", "--as-of", AS_OF)
    assert (missing.rc, missing.out, back.rc, _current(root)) == (1, "실패: 0123456789ab\n", 0, strict), (missing.err, back.err)
    assert _f52_events(sandbox) == ["policy_rolled_back"]
