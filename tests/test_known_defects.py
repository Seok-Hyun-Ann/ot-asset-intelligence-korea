"""알려진 결함 F1~F9 — **올바른 동작**을 검사한다. 지금 코드는 어기므로 strict xfail 이다.

고치면 그 테스트가 통과(XPASS)하고 strict 라서 실패로 알린다 → known_defect 표시와
known_defects.KNOWN_DEFECTS 항목을 함께 지운다. 0.5단계에서 전부 고친다.

전제가 깨진 경우(테스트가 엉뚱한 이유로 실패하는 경우)는 pytest.fail 로 알린다 —
xfail(raises=AssertionError) 에 걸리지 않아 '실패' 로 보인다.
"""
import csv
import io
import json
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


# ── F1 · 사이트 프로파일의 문자열 "false" 를 '연결을 전부 적었다' 로 읽는다 (false safe)
@known_defect("F1")
@pytest.mark.parametrize("value", ["false", "False", "no", "아니오"])
def test_f1_string_false_is_not_complete(tmp_path, value):
    from otai.paths import evaluate_reachability
    from otai.safeio import UnsafeInput
    try:
        topo = support.site_topology(tmp_path, value, drop_conduits=True)   # 실측: 지금은 8대가 '아니오'
    except (ValueError, UnsafeInput):
        return                                  # 고친 모양 1: 불리언이 아니면 거부한다
    falses = [a for a in ASSET_IDS if evaluate_reachability(topo, a, as_of=AS_OF).verdict is Tri.FALSE]
    assert falses == [], f"conduits_complete={value!r} 인데 '닿지 않는다' 가 나왔습니다: {falses}"


# ── F2 · CLI 가 기준 시점 이후에 KEV 에 오른 항목을 그 시점 판정에 쓴다
QUEUE_FW48 = ["queue", "--assets", asset_path("melsec-iqr-fw48"), "--advisory", A1,
              "--lens", "default", "--data", "empty", "--as-of", AS_OF]


def test_f2_control_kev_known_on_as_of_shows_up(sandbox):
    """대조군: 기준 시점 당일 등재된 KEV 는 보여야 한다 — 안 보이면 F2 테스트가 공허하다."""
    r = run_cli(*QUEUE_FW48, "--kev", support.kev_file(sandbox / "k-past", [("CVE-2025-15080", "2026-09-11")]))
    assert r.rc == 0, r.err
    assert "KEV: CVE-2025-15080" in r.out


@known_defect("F2")
def test_f2_queue_ignores_kev_added_after_as_of(sandbox):
    none = run_cli(*QUEUE_FW48, "--kev", support.kev_file(sandbox / "k-none", []))
    late = run_cli(*QUEUE_FW48, "--kev", support.kev_file(sandbox / "k-late", [("CVE-2025-15080", "2026-09-12")]))
    if none.rc != 0 or late.rc != 0:
        pytest.fail(f"전제 깨짐: queue 실행 실패 {none.err}{late.err}")
    assert late.out == none.out, "기준 시점 다음 날 등재된 KEV 가 판정에 들어갔습니다"


@known_defect("F2")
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
