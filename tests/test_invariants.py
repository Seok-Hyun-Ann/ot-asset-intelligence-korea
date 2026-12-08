"""② 핵심 규칙 — README '설계에서 양보하지 않은 것' 과 ADR 이 약속한 것.

여기 있는 테스트는 **지금 코드에서 통과한다.** 찾아 고친 결함(F1~F24 · F30 · F36 · F37 · F41~F52)이 어기던 약속은
test_defect_regressions.py 가 지킨다(F10 은 아래 3b 절) (ADR-052). 지금 코드가 어기는 약속은 test_known_defects.py 에
strict xfail 로 있다 (열린 결함 46개 — 0.5b 에서 고친다. **그 가운데 일곱은 거짓 안전이거나 그쪽이다: 이 파일의 테스트가
통과한다는 것이 그 경로까지 말하지는 않는다**).
"""
import ast
import json
import os
import re
import subprocess
import sys

import pytest

import support
from support import (A1, A2, ABSENT, API_GETS, APPEND_ONLY, AS_OF, ASSET_IDS, KEV, REPO, TOPOLOGY,
                     asset_path, decide, priority_item, run_cli, site_topology, store_with_rows)
from otai.logic import Tri


# ------------------------------------------------------------------ 1. 삼진 논리
@pytest.mark.parametrize("t", list(Tri), ids=lambda t: t.name)
def test_tri_refuses_bool(t):
    with pytest.raises(TypeError, match="Tri 를 bool 로"):
        bool(t)
    with pytest.raises(TypeError):
        if t:
            pass
    with pytest.raises(TypeError):
        not t  # noqa: B015


# ------------------------------------------------------------------ 2. '안전' 단정 금지
ALLOWED = [re.compile(p) for p in (
    r"안전하다는\s*뜻이\s*(?:\*\*|<b>)?\s*아(?:니|닙|님)",   # "… 안전하다는 뜻이 아닙니다"
    r"안전하다고도\s*위험하다고도\s*하지\s*않",
    r"'안전'\s*(?:으로|이라고)\s*읽",
    r"안전하지\s*않",
    r"공정\s*안전\s*영향(?!\s*(?:이|은|는)?\s*없)",
    r"안전\s*중요도?",
    r"안전\s*하한",
    r"안전\s*핵심",
    r"안전\s*영향(?!\s*(?:이|은|는)?\s*없)",
    r"^\s*안전\s*$",                                       # 문자열 전체가 라벨 하나 (예: 렌즈 축 이름)
)]
FORBIDDEN_KO = [re.compile(p) for p in (
    r"안전(?:합니다|함\b|하다(?!는\s*뜻이|고도)|한\s*(?:상태|자산|장비|설비)|하므로|으로\s*(?:확인|판정|분류))",
    r"위험\s*(?:이\s*)?없(?:음|습니다|다)",
    r"문제\s*(?:가\s*)?없(?:음|습니다|다)",
    r"취약(?:점(?:이|은)?|하지)\s*(?:없|않)",
    r"조치\s*(?:가\s*)?(?:불필요|필요\s*없)",
    r"이상\s*없(?:음|습니다)",
    r"위험하지\s*않",
    r"조치(?:할|를\s*할)?\s*필요(?:가|는|도)?\s*없",
    r"조치하지\s*않아도",
    r"우려(?:가|는)?\s*없",
)]
FORBIDDEN_EN = re.compile(r"\b(?:is safe|safe|secure|no risk|not vulnerable)\b", re.I)


def safe_claims(text: str, english: bool = True) -> list:
    """'안전하다' 류 단정을 찾는다. 허용 문구(부정·라벨)를 먼저 지우고, 금지 문구와 남은 '안전' 을 잡는다."""
    t = text
    for p in ALLOWED:
        t = p.sub(" ", t)
    hits = [m.group(0) for p in FORBIDDEN_KO for m in p.finditer(t)]
    hits += [t[max(0, m.start() - 15):m.end() + 15] for m in re.finditer("안전", t)]
    if english:
        hits += [m.group(0) for m in FORBIDDEN_EN.finditer(t)]
    return hits


def test_scanner_catches_planted_claims_and_spares_caveats():
    for bad in ("이 자산은 안전합니다", "위험 없음", "조치 불필요", "This asset is safe",
                "취약점 없음", "위험하지 않습니다", "조치할 필요가 없습니다", "조치하지 않아도 됩니다",
                "보안상 우려가 없습니다", "공정 안전 영향 없음"):
        assert safe_claims(bad), bad
    for ok in ("'현재 일치 항목 없음' 은 **안전하다는 뜻이 아닙니다.**",
               "해당하는 권고문이 없습니다 — 안전하다는 뜻이 아닙니다",
               "안전하다고도 위험하다고도 하지 않았습니다.", "공정 안전 영향", "안전 하한"):
        assert not safe_claims(ok), ok


def test_phrase_tables_make_no_safe_claim():
    from otai import applicability, card, priority, report
    texts = [*applicability.PHRASES.values(), *priority.BUCKET_PHRASES.values(),
             *card.BADGE.values(), *report.DISCLAIMERS]
    assert [t for t in texts if safe_claims(str(t))] == []


@pytest.mark.parametrize("adv", [A1, A2], ids=["036-02", "071-04"])
@pytest.mark.parametrize("asset_id", ASSET_IDS)
def test_decide_cards_make_no_safe_claim(sandbox, asset_id, adv):
    r = run_cli("decide", "--asset", asset_path(asset_id), "--advisory", adv, "--as-of", AS_OF)
    assert r.rc == 0, r.err
    assert safe_claims(r.out) == []


def _report(ext, assets=None):
    files = [asset_path(a) for a in (assets or ASSET_IDS)]
    r = run_cli("report", "--assets", *files, "--advisory", A1, A2, "--topology", TOPOLOGY,
                "--kev", KEV, "--data", "empty", "--out", f"out/r.{ext}", "--as-of", AS_OF)
    assert r.rc == 0, r.err
    return r


def test_queue_and_report_make_no_safe_claim(sandbox):
    q = run_cli("queue", "--assets", *[asset_path(a) for a in ASSET_IDS], "--advisory", A1, A2,
                "--kev", KEV, "--data", "empty", "--topology", TOPOLOGY, "--as-of", AS_OF)
    assert q.rc == 0, q.err
    assert safe_claims(q.out) == []
    for ext in ("html", "csv"):
        _report(ext)
        assert safe_claims((sandbox / f"out/r.{ext}").read_text(encoding="utf-8-sig")) == [], ext


def test_report_xlsx_makes_no_safe_claim(sandbox):
    openpyxl = pytest.importorskip("openpyxl")
    _report("xlsx")
    hits = []
    for ws in openpyxl.load_workbook(sandbox / "out/r.xlsx").worksheets:
        if ws.title in ("NIST OT Overlay", "KISA 점검항목"):
            continue    # 표준 항목명(예: 'Safe Mode', 'Fail-Safe Procedures')은 우리 판정 문구가 아니다
        for row in ws.iter_rows(values_only=True):
            hits += [(ws.title, v) for v in row if isinstance(v, str) and safe_claims(v)]
    assert hits == []


def _strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _strings(v)


def test_api_text_makes_no_safe_claim(client):
    hits = []
    for name, url in API_GETS:
        r = client.get(url)
        assert r.status_code == 200, (name, r.status_code)
        for s in _strings(r.json()):
            if safe_claims(s, english=False):    # 권고문 원문(영어)은 우리 문구가 아니다 — 한국어만
                hits.append((name, s[:120]))
    assert hits == []


# ------------------------------------------------------------------ 3. 미상은 미상으로
def test_unknown_version_stays_insufficient_information():
    d = decide("melsec-iqr-fwunknown")
    assert d.status == "insufficient_information"
    assert d.fields["missing"] == ["controller_firmware.version"]


@pytest.mark.parametrize("raw", [None, "", "unknown"])
def test_missing_version_never_compares(raw):
    from otai.versions import in_range, parse_range
    assert in_range(raw, parse_range("<=48")) is Tri.UNKNOWN


# ------------------------------------------------------------------ 3b. 영향 범위 끝과 수정 버전 사이 (F10 · ADR-052)
# 정답의 출처: ICSA-26-036-02 는 영향 범위를 `<=48`, 조치를 "update firmware version 49 or later" 로 적는다.
# 48 과 49 사이의 버전(48.1)에 대해 권고문은 아무 말도 하지 않는다 — 말하지 않은 것을 '비영향 확인' 으로 쓰지 않는다.
def _fw_asset(tmp_path, version, *, base="melsec-iqr-fw49", method="manual"):
    """예시 자산의 펌웨어 버전만 바꾼 합성 자산. method 는 관측값(manual)으로 명시한다 —
    설정값(project_file)은 ADR-038 이 이미 '정보 부족' 으로 보내므로 이 규칙을 검사하지 못한다."""
    from otai.model import load_asset
    body = support.load_body(asset_path(base))
    body["asset_id"] = f"t-fw-{version}"
    for comp in body["components"]:
        comp["version"] = {"raw": version}
        comp["method"] = method
    p = tmp_path / f"fw-{version}-{base}.json"
    p.write_text(json.dumps(body, ensure_ascii=False), encoding="utf-8")
    return load_asset(p)


def _a1(tmp_path=None, *, drop_fix=False, change=None, name="variant"):
    """ICSA-26-036-02. change(doc) 를 주면 그렇게 고친 합성 사본을 읽는다 (원문은 건드리지 않는다)."""
    from otai.csaf import load_advisory
    if not drop_fix and change is None:
        return load_advisory(REPO / A1)
    doc = support.load_body(A1)
    if drop_fix:
        for v in doc["vulnerabilities"]:
            v["remediations"] = [r for r in v["remediations"] if r["category"] != "vendor_fix"]
    if change is not None:
        change(doc)
    p = tmp_path / f"icsa-26-036-02-{'nofix' if drop_fix else name}.json"
    p.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    return load_advisory(p)


def _bounded_range(doc):
    """영향 범위에 **시작이 있는** 권고문으로 바꾼다: 4.0 이상 4.2 미만이 영향, 조치는 "4.3 or later".
    (저장소의 권고문 2건은 전부 `<N` · `<=N` 꼴이라 시작이 없다.)"""
    def walk(branches):
        for b in branches or ():
            if b.get("category") == "product_version_range":
                b["name"] = "vers:intdot/>=4.0|<4.2"
            walk(b.get("branches"))
    walk(doc["product_tree"]["branches"])
    for v in doc["vulnerabilities"]:
        for r in v["remediations"]:
            if r["category"] == "vendor_fix":
                r["details"] = r["details"].replace("version 49 or later", "version 4.3 or later")


def test_f10_version_between_range_end_and_fix_is_not_confirmed_unaffected(tmp_path):
    from otai.applicability import decide_applicability
    from otai.priority import evaluate_priority
    asset = _fw_asset(tmp_path, "48.1")
    d = decide_applicability(asset, _a1(), AS_OF)
    assert d.status == "insufficient_information"
    assert d.next_best_question and "48.1" in d.next_best_question and "49" in d.next_best_question
    assert any("48.1" in m and "49" in m for m in d.fields["missing"]), d.fields
    assert evaluate_priority(d, asset).bucket != "P4"          # '종결' 등급으로 가지 않는다


@pytest.mark.parametrize("version,status", [
    ("48", "affected_confirmed"), ("48.0", "affected_confirmed"),          # 범위 안
    ("49", "not_affected_confirmed"), ("49.0", "not_affected_confirmed"),  # 수정 버전 — 권고문이 말한 값
    ("50", "not_affected_confirmed"), ("49.1", "not_affected_confirmed"),  # 수정 버전보다 높다
])
def test_f10_control_versions_the_advisory_speaks_about_are_unchanged(tmp_path, version, status):
    """대조군: 권고문이 말한 버전(범위 안 · 수정 버전 이상)의 판정은 그대로다."""
    from otai.applicability import decide_applicability
    assert decide_applicability(_fw_asset(tmp_path, version), _a1(), AS_OF).status == status


def test_f10_patch_evidence_cannot_make_a_gap_version_fixed(tmp_path):
    """패치 증거가 있어도 버전이 수정 버전보다 낮으면 '수정 확인' 이 아니다 — 증거와 버전이 서로 어긋난다."""
    from otai.applicability import decide_applicability
    patched = _fw_asset(tmp_path, "49", base="melsec-iqr-patched")
    gap = _fw_asset(tmp_path, "48.1", base="melsec-iqr-patched")
    assert decide_applicability(patched, _a1(), AS_OF).status == "fixed"          # 대조군
    assert decide_applicability(gap, _a1(), AS_OF).status == "insufficient_information"


def test_f10_without_a_known_fix_version_the_verdict_is_unchanged(tmp_path):
    """한계를 굳힌다: 권고문에서 수정 버전을 읽지 못하면 틈이 어디까지인지 알 수 없어 예전처럼 판정한다."""
    from otai.applicability import decide_applicability, fixed_versions
    adv = _a1(tmp_path, drop_fix=True)
    assert fixed_versions(adv, "CSAFPID-0001") == ()
    assert decide_applicability(_fw_asset(tmp_path, "48.1"), adv, AS_OF).status == "not_affected_confirmed"


def test_f10_fix_version_comes_from_the_vendor_fix_sentence():
    """수정 버전의 출처: 그 제품에 걸린 vendor_fix 조치 문장의 '<버전> or later'. 두 권고문의 실제 문장으로 확인한다."""
    from otai.applicability import fixed_versions
    from otai.csaf import load_advisory
    assert fixed_versions(_a1(), "CSAFPID-0001") == ("49",)
    assert fixed_versions(_a1(), "CSAFPID-9999") == ()                    # 다른 제품의 조치는 읽지 않는다
    a2 = load_advisory(REPO / A2)
    assert fixed_versions(a2, "CSAFPID-0001") == ("3.1.6",)               # "Update to V3.1.6 or later version"
    none_available = next(pid for v in a2.vulnerabilities for r in v.remediations
                          if r.get("category") == "none_available" for pid in r.get("product_ids", ()))
    assert fixed_versions(a2, none_available) == ()                       # "Currently no fix is available"


@pytest.mark.parametrize("version,status", [
    ("3.9", "not_affected_confirmed"),          # 범위의 시작(4.0)보다 낮다 — 권고문이 말한 자리. 예전 판정 그대로
    ("3", "not_affected_confirmed"),
    ("4.0", "affected_confirmed"), ("4.1", "affected_confirmed"),
    ("4.2", "insufficient_information"),        # 범위 끝(4.2 미만)과 수정 버전(4.3) 사이
    ("4.2.5", "insufficient_information"),
    ("4.3", "not_affected_confirmed"), ("5", "not_affected_confirmed"),
])
def test_f10_only_the_gap_above_the_range_end_is_unknown(tmp_path, version, status):
    """'사이' 는 영향 범위의 **위쪽 끝**과 수정 버전 사이만이다. 범위의 아래쪽 밖은 수정 버전보다 낮아도 예전 판정 그대로다."""
    from otai.applicability import decide_applicability, fixed_versions
    adv = _a1(tmp_path, change=_bounded_range, name="bounded")
    if fixed_versions(adv, "CSAFPID-0001") != ("4.3",):
        pytest.fail("전제 깨짐: 합성 권고문에서 수정 버전 4.3 을 읽지 못했다")
    assert decide_applicability(_fw_asset(tmp_path, version), adv, AS_OF).status == status


@pytest.mark.parametrize("rng,version,expected", [
    ("<=48", "48.1", True), ("<=48", "48", False), ("<=48", "47", False), ("<49", "49", True),
    ("vers:intdot/>=4.0|<4.2", "4.2", True), ("vers:intdot/>=4.0|<4.2", "3.9", False),
    ("vers:intdot/>=4.0|<4.2", "4.1", False), ("=48", "48.1", True), ("=48", "47", False), ("=48", "48", False),
    ("vers:intdot/!=48", "48", False), ("vers:all/*", "99", False), ("<=48", None, False), ("<=48", "unknown", False),
    ("garbage", "49", False),
])
def test_f10_above_upper_end(rng, version, expected):
    from otai.versions import above_upper_end, parse_range
    assert above_upper_end(version, parse_range(rng)) is expected


def test_f10_fix_version_is_not_read_from_a_mitigation_sentence(tmp_path):
    """수정 버전은 `vendor_fix` 조치에서만 읽는다. 완화 조치(mitigation) 문장에 "50 or later" 가 있어도 수정 버전이 아니다."""
    from otai.applicability import fixed_versions

    def change(doc):
        for v in doc["vulnerabilities"]:
            v["remediations"] = [r for r in v["remediations"] if r["category"] != "vendor_fix"]
            v["remediations"][0]["details"] += " Use engineering software version 50 or later."
            assert v["remediations"][0]["category"] == "mitigation"

    assert fixed_versions(_a1(tmp_path, change=change, name="mitigation"), "CSAFPID-0001") == ()


# ------------------------------------------------------------------ 4. 도달성 — 모름은 '아니오' 가 아니다
def _reach(topo, asset_id):
    from otai.paths import evaluate_reachability
    return evaluate_reachability(topo, asset_id, as_of=AS_OF)


def _reference():
    from otai.topology import load_topology
    return load_topology(REPO / TOPOLOGY)


def test_asset_absent_from_topology_is_unknown():
    assert _reach(_reference(), "no-such-asset").verdict is Tri.UNKNOWN


def test_no_topology_is_unknown():
    assert _reach(None, "melsec-iqr-fw48").verdict is Tri.UNKNOWN


def test_fully_observed_path_confirms():
    r = _reach(_reference(), "melsec-iqr-fw48")
    assert r.verdict is Tri.TRUE
    assert len(r.confirmed_paths) > 0


def test_unreachable_is_possible_on_a_handwritten_topology():
    """'아니오' 가 아예 안 나오는 구현이면 위 테스트들이 공허해진다 — 실제로 나오는지 본다."""
    assert _reach(_reference(), "melsec-iqr-lowrisk").verdict is Tri.FALSE


def test_one_inferred_edge_blocks_confirmation(tmp_path):
    from otai.topology import load_topology
    doc = support.load_body(TOPOLOGY)
    into = [e for e in doc["edges"] if e["dst"] == "plc-fw48"]
    assert into, "fw48 로 들어가는 엣지가 있어야 한다"
    for e in into:
        e["status"] = "inferred"
    p = tmp_path / "t.json"
    p.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    r = _reach(load_topology(p), "melsec-iqr-fw48")
    assert r.verdict is Tri.UNKNOWN
    assert r.confirmed_paths == ()
    assert len(r.blocking_edges) > 0


@pytest.mark.parametrize("value", [ABSENT, False], ids=["absent", "false"])   # 0 은 불리언이 아니다 — 거부를 test_defect_regressions 의 F1 이 검사한다
def test_site_without_complete_declaration_never_says_unreachable(tmp_path, value):
    # 연결 목록을 비워야 '아니오' 가 나올 수 있는 조건이 된다 (support.site_topology 참조)
    topo = site_topology(tmp_path, value, drop_conduits=True)
    falses = [a for a in ASSET_IDS if _reach(topo, a).verdict is Tri.FALSE]
    assert falses == []


def test_site_complete_declaration_can_say_unreachable(tmp_path):
    """대조군: '연결을 전부 적었다'(JSON true) + 연결 없음이면 '아니오' 가 나와야 한다 — 위 테스트가 공허하지 않다."""
    topo = site_topology(tmp_path, True, drop_conduits=True)
    assert any(_reach(topo, a).verdict is Tri.FALSE for a in ASSET_IDS)


# ------------------------------------------------------------------ 5. 안전 하한
FIRING = [  # (자산, 토폴로지, 버킷, 발화 규칙) — A1 기준, 2026-12-01 실측
    ("melsec-iqr-eol-remote", False, "P1", ["H04"]),
    ("melsec-iqr-fw48", True, "P0", ["H02", "H03"]),
    ("melsec-iqr-r08pcpu", True, "P1", ["H03"]),
]
FIRING_IDS = [f[0] for f in FIRING]


@pytest.mark.parametrize("asset_id,with_topo,bucket,rules", FIRING, ids=FIRING_IDS)
def test_hard_rules_fire_on_fixtures(asset_id, with_topo, bucket, rules):
    it = priority_item(asset_id, with_topo)
    assert (it.bucket, it.fired_rules) == (bucket, rules)


@pytest.mark.parametrize("lens", ["default", "ops", "security", "no-such-lens"])
@pytest.mark.parametrize("asset_id,with_topo,bucket,rules", FIRING, ids=FIRING_IDS)
def test_lens_cannot_move_a_fired_rule(asset_id, with_topo, bucket, rules, lens):
    it = priority_item(asset_id, with_topo, lens=lens)
    assert (it.bucket, it.fired_rules) == (bucket, rules)


def test_exception_cannot_lower_a_fired_rule(tmp_path):
    from otai.store import Store
    s = Store(str(tmp_path / "s.db"))
    try:
        s.grant_exception("melsec-iqr-eol-remote", "ICSA-26-036-02", reason="test", approver="tester",
                          granted_as_of="2026-09-01", expires_as_of="2026-12-31", bucket_accepted="P4")
        exc = s.active_exception("melsec-iqr-eol-remote", "ICSA-26-036-02", AS_OF)
    finally:
        s.close()
    assert exc is not None
    it = priority_item("melsec-iqr-eol-remote", exception=exc)
    assert (it.bucket, it.fired_rules) == ("P1", ["H04"])
    assert it.exception_applied is False


def test_policy_base_bucket_cannot_move_a_fired_rule():
    """기본 등급을 전부 바꿔도 발화한 규칙의 등급·발화 목록은 그대로다 — 발화한 항목의 등급은 규칙의 하한에서 나온다.

    0.5단계(F3)부터 정책은 기본 등급을 올리기만 할 수 있다. 전부 P4 로 내리는 정책은 이제 만들 수 없고
    (test_defect_regressions 의 base-all-P4 가 거부를 검사한다), 여기서는 만들 수 있는 가장 큰 변경(전부 P0)으로 본다.
    """
    from otai.policy import DEFAULT_POLICY, Policy
    pol = Policy(base_bucket={k: "P0" for k in DEFAULT_POLICY.base_bucket})
    for asset_id, with_topo, bucket, rules in FIRING:
        it = priority_item(asset_id, with_topo, policy=pol)
        assert (it.bucket, it.fired_rules) == (bucket, rules), asset_id


# ------------------------------------------------------------------ 5b. KEV·출처 충돌 강제규칙 (H01 · H05)
# 정의 (otai/priority.py HARD_RULES): H01 = KEV 등재 + 적용 확정/가능 + 유효 경로 → 최소 P1, 공정 안전 영향이면 P0.
# H05 = 소스 충돌 + 높은 잠재 안전 영향(safety_criticality=high) → 최소 P1.
# 정답은 이 정의와 예시 자산 필드에서 나온다: fw48 = 적용 확인 · safety high · 참조 토폴로지에서 도달, lowrisk = safety low.
def _kev(tmp_path, entries):
    from otai.kev import load_kev
    return load_kev(support.kev_file(tmp_path, entries))


def test_h01_fires_and_escalates_for_a_kev_listed_reachable_asset(tmp_path):
    it = priority_item("melsec-iqr-fw48", True, kev=_kev(tmp_path, [("CVE-2025-15080", "2026-09-01")]))
    assert "H01" in it.fired_rules
    assert it.bucket == "P0"                     # safety_criticality=high → H01 이 P0 로 올린다


def test_h01_alone_escalates_to_p0(tmp_path):
    """H01 의 P0 상향을 따로 지킨다 — fw48 은 H02 로 이미 P0 라 상향이 빠져도 모른다.
    r08pcpu 는 KEV 없이 P1(H03 만), safety high 라 KEV 가 붙으면 H01 이 P0 로 올려야 한다."""
    assert priority_item("melsec-iqr-r08pcpu", True).bucket == "P1"        # 대조: KEV 없으면 H03 만
    it = priority_item("melsec-iqr-r08pcpu", True, kev=_kev(tmp_path, [("CVE-2025-15080", "2026-09-01")]))
    assert "H01" in it.fired_rules and "H02" not in it.fired_rules
    assert it.bucket == "P0"


def test_h01_waits_for_a_valid_path_without_topology(tmp_path):
    it = priority_item("melsec-iqr-fw48", False, kev=_kev(tmp_path, [("CVE-2025-15080", "2026-09-01")]))
    assert "H01" not in it.fired_rules
    assert any(p.rule_id == "H01" for p in it.pending_escalations)    # '유효 경로 미확인' 으로 보류


def test_h01_needs_the_advisorys_own_cve_in_kev(tmp_path):
    it = priority_item("melsec-iqr-fw48", True, kev=_kev(tmp_path, [("CVE-2099-0001", "2026-09-01")]))
    assert "H01" not in it.fired_rules
    assert not any(p.rule_id == "H01" for p in it.pending_escalations)


@pytest.mark.parametrize("lens", ["default", "ops", "security", "no-such-lens"])
def test_lens_and_exception_cannot_move_h01(tmp_path, lens):
    from otai.store import Store
    kev = _kev(tmp_path, [("CVE-2025-15080", "2026-09-01")])
    base = priority_item("melsec-iqr-fw48", True, kev=kev)
    s = Store(str(tmp_path / "s.db"))
    try:
        s.grant_exception("melsec-iqr-fw48", "ICSA-26-036-02", reason="test", approver="tester",
                          granted_as_of="2026-09-01", expires_as_of="2026-12-31", bucket_accepted="P4")
        exc = s.active_exception("melsec-iqr-fw48", "ICSA-26-036-02", AS_OF)
    finally:
        s.close()
    it = priority_item("melsec-iqr-fw48", True, kev=kev, lens=lens, exception=exc)
    assert (it.bucket, it.fired_rules) == (base.bucket, base.fired_rules)
    assert "H01" in it.fired_rules and it.exception_applied is False


def test_h05_fires_on_a_source_conflict_with_high_safety_impact():
    from otai.priority import BUCKET_ORDER
    it = priority_item("melsec-iqr-fw48", False, source_conflict=True)
    assert "H05" in it.fired_rules
    assert BUCKET_ORDER[it.bucket] <= BUCKET_ORDER["P1"]          # 최소 P1 (P0·P? 가 더 급하면 그쪽)


def test_h05_needs_a_source_conflict():
    assert "H05" not in priority_item("melsec-iqr-fw48", False, source_conflict=False).fired_rules


def test_h05_needs_high_safety_impact():
    it = priority_item("melsec-iqr-lowrisk", False, source_conflict=True)    # safety_criticality=low
    assert "H05" not in it.fired_rules


# ------------------------------------------------------------------ 6. 재현성
CLOCK_FUNCS = {
    "time": {"time", "time_ns", "monotonic", "perf_counter", "localtime", "gmtime"},
    "datetime": {"now", "utcnow", "today"},      # datetime.now() · datetime.utcnow() · date.today()
}
SOURCES = {"st_mtime", "getmtime", "uuid1", "uuid4", "urandom"}
FORBIDDEN_MODULES = {"random", "uuid", "secrets"}
# 판정 경로 밖에서 쓰는 것 (2026-12-01 실측): 서버 처리 시간 표시 · 프로젝트 파일 mtime = 관측 시각
ALLOW = {("otai/api.py", "perf_counter"), ("otai/projectfile.py", "st_mtime")}


def _clock_reads(tree):
    """(줄, 이름) 목록. 별칭을 풀어서 찾는다 — `import time as _t`, `from datetime import datetime as dt`."""
    mod_alias, cls_alias, hits = {}, {}, []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                top = a.name.split(".")[0]
                if top in FORBIDDEN_MODULES:
                    hits.append((node.lineno, top))
                if top in ("time", "datetime"):
                    mod_alias[a.asname or top] = top
        elif isinstance(node, ast.ImportFrom):
            mod = (node.module or "").split(".")[0]
            if mod in FORBIDDEN_MODULES:
                hits.append((node.lineno, mod))
            for a in node.names:
                if mod == "time" and a.name in CLOCK_FUNCS["time"]:
                    hits.append((node.lineno, a.name))          # 시계 함수를 직접 가져온다
                if mod == "datetime" and a.name in ("datetime", "date"):
                    cls_alias[a.asname or a.name] = a.name
                if mod == "os" and a.name == "urandom":
                    hits.append((node.lineno, "urandom"))
    for node in ast.walk(tree):
        if not isinstance(node, ast.Attribute):
            continue
        v = node.value
        if isinstance(v, ast.Name) and mod_alias.get(v.id) == "time" and node.attr in CLOCK_FUNCS["time"]:
            hits.append((node.lineno, node.attr))                   # time.time() · _t.perf_counter()
        elif isinstance(v, ast.Name) and v.id in cls_alias and node.attr in CLOCK_FUNCS["datetime"]:
            hits.append((node.lineno, node.attr))                   # datetime.now() · dt.now() · date.today()
        elif (isinstance(v, ast.Attribute) and isinstance(v.value, ast.Name)
              and mod_alias.get(v.value.id) == "datetime" and v.attr in ("datetime", "date")
              and node.attr in CLOCK_FUNCS["datetime"]):
            hits.append((node.lineno, node.attr))                   # datetime.datetime.now()
        elif node.attr in SOURCES:
            hits.append((node.lineno, node.attr))                   # p.stat().st_mtime · uuid.uuid4
    return hits


def test_clock_scanner_sees_aliases():
    """별칭으로 숨긴 시계 읽기도 잡는다 (2026-12-01 검토: api.py 는 `import time as _t` 를 쓴다)."""
    src = ("import time as _t\nfrom datetime import datetime as dt\nimport datetime as dtm\n"
           "from time import perf_counter as pc\nfrom os import urandom\nimport uuid\n"
           "a = _t.time(); b = dt.now(); c = dtm.date.today(); d = pc(); e = p.stat().st_mtime\n")
    names = sorted(n for _, n in _clock_reads(ast.parse(src)))
    assert names == sorted(["time", "now", "today", "perf_counter", "urandom", "uuid", "st_mtime"]), names


def test_engine_reads_no_wall_clock():
    bad, used = [], set()
    for py in sorted((REPO / "otai").glob("*.py")):
        rel = py.relative_to(REPO).as_posix()
        for lineno, name in _clock_reads(ast.parse(py.read_text(encoding="utf-8"))):
            if (rel, name) in ALLOW:
                used.add((rel, name))
            else:
                bad.append(f"{rel}:{lineno} {name}")
    assert bad == []
    assert used == ALLOW, f"쓰이지 않는 허용 항목이 있습니다 (죽은 항목): {ALLOW - used}"


def test_same_input_same_bytes(sandbox):
    assets = [asset_path(a) for a in ASSET_IDS]
    for args in (["decide", "--asset", asset_path("melsec-iqr-fw48"), "--advisory", A1, "--json"],
                 ["queue", "--assets", *assets, "--advisory", A1, A2, "--kev", KEV, "--data", "empty",
                  "--topology", TOPOLOGY, "--json"]):
        a = run_cli(*args, "--as-of", AS_OF)
        b = run_cli(*args, "--as-of", AS_OF)
        assert a.rc == 0 and a.out == b.out, args[0]
    for ext in ("csv", "html", "xlsx"):
        for name in ("a", "b"):
            r = run_cli("report", "--assets", *assets, "--advisory", A1, A2, "--topology", TOPOLOGY,
                        "--kev", KEV, "--data", "empty", "--out", f"out/{name}.{ext}", "--as-of", AS_OF)
            assert r.rc == 0, r.err
        assert (sandbox / f"out/a.{ext}").read_bytes() == (sandbox / f"out/b.{ext}").read_bytes(), ext


def test_bundle_bytes_repeat(sandbox):
    from otai.bundle import export_bundle
    key, _ = support.fixed_keys(sandbox)
    for name in ("a", "b"):
        export_bundle([("csaf/adv.json", sandbox / A1)], sandbox / f"{name}.zip", as_of=AS_OF, key_path=key)
    assert (sandbox / "a.zip").read_bytes() == (sandbox / "b.zip").read_bytes()


def test_hash_seed_does_not_change_output(sandbox):
    outs = []
    for seed in ("0", "1"):
        env = {**os.environ, "PYTHONHASHSEED": seed, "PYTHONPATH": str(REPO)}
        p = subprocess.run([sys.executable, "-X", "utf8", "-m", "otai", "queue",
                            "--assets", *[asset_path(a) for a in ASSET_IDS], "--advisory", A1, A2,
                            "--kev", KEV, "--data", "empty", "--topology", TOPOLOGY, "--json",
                            "--as-of", AS_OF],
                           cwd=sandbox, env=env, capture_output=True)
        assert p.returncode == 0, p.stderr.decode("utf-8", "replace")
        outs.append(p.stdout)
    assert outs[0] == outs[1]


# ------------------------------------------------------------------ 6b. 텍스트 파일은 줄바꿈을 적고 쓴다 (F8 · ADR-052)
# 파이썬은 텍스트 모드에서 "\n" 을 OS 의 줄바꿈으로 바꾼다 — 줄바꿈을 적지 않은 쓰기는 Windows 에서 CRLF 가 되어
# 같은 입력의 결과 파일이 OS 마다 다른 바이트가 된다. 명령마다 돌려 보는 대신 소스에서 쓰기 호출을 전부 찾는다.
_TEXT_OPENERS = ("open", "fdopen", "NamedTemporaryFile", "TemporaryFile", "SpooledTemporaryFile")


def _text_writes_without_newline(source: str):
    """줄바꿈을 못 박지 않고 텍스트 파일을 쓰는 호출의 (줄 번호, 함수 이름) 목록.

    `newline="\n"` (LF 로 쓴다) 또는 `newline=""` (받은 그대로 쓴다 — csv 모듈) 만 '적은 것' 으로 친다.
    `newline=None` 은 기본값과 같아서 OS 를 따른다.
    """
    hits = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        name = f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""
        keywords = {k.arg: k.value for k in node.keywords}
        if name == "write_text":
            writes_text = True
        elif name in _TEXT_OPENERS:
            # 모드는 mode= 이거나 앞쪽 인자 둘 가운데 모드처럼 생긴 문자열이다 (open(p, "w") · p.open("w") · NamedTemporaryFile("w")).
            modes = [keywords["mode"]] if "mode" in keywords else list(node.args[:2])
            modes = [m.value for m in modes if isinstance(m, ast.Constant) and isinstance(m.value, str)
                     and re.fullmatch(r"[rwxabt+]{1,4}", m.value)]
            writes_text = any(set(m) & set("wxa+") and "b" not in m for m in modes)
        else:
            continue
        newline = keywords.get("newline")
        stated = isinstance(newline, ast.Constant) and newline.value in ("\n", "")
        if writes_text and not stated:
            hits.append((node.lineno, name))
    return hits


@pytest.mark.parametrize("bad", [
    'p.write_text(doc, encoding="utf-8")',
    'Path(out).write_text(json.dumps(doc) + "\\n", encoding="utf-8")',
    'open(p, "w", encoding="utf-8")',
    'open(p, mode="a", encoding="utf-8")',
    'p.open("w")',
    'tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, encoding="utf-8")',
    'os.fdopen(fd, "w")',
    'open(p, "r+")',
    'p.write_text(doc, encoding="utf-8", newline=None)',
    'open(p, "w", encoding="utf-8", newline=os.linesep)',
])
def test_newline_scanner_catches_a_planted_bad_write(bad):
    """검사 자체의 검사: 줄바꿈을 적지 않은 쓰기를 심으면 잡는다 — 못 잡으면 아래 테스트가 공허하다."""
    assert [lineno for lineno, _name in _text_writes_without_newline("x = 1\n" + bad + "\n")] == [2]


@pytest.mark.parametrize("ok", [
    'p.write_text(doc, encoding="utf-8", newline="\\n")',
    'open(p, "w", encoding="utf-8-sig", newline="")',
    'tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="")',
    'open(p, "wb")',
    'open(p)',
    'open(p, "r", encoding="utf-8")',
    'p.write_bytes(raw)',
    'zf.open(info)',
    'tempfile.NamedTemporaryFile(suffix=".zip")',
    'sys.stdout.write("x\\n")',
])
def test_newline_scanner_leaves_other_calls_alone(ok):
    assert _text_writes_without_newline(ok + "\n") == []


def test_every_text_write_in_the_engine_states_its_newline():
    bad = []
    for py in sorted((REPO / "otai").glob("*.py")):
        bad += [f"{py.name}:{lineno} {name}" for lineno, name in
                _text_writes_without_newline(py.read_text(encoding="utf-8"))]
    assert bad == [], "줄바꿈을 적지 않은 텍스트 쓰기 — newline=\"\\n\" (CSV 모듈이 쓰는 파일은 newline=\"\") 을 주세요: %s" % bad


# ------------------------------------------------------------------ 7. 덮어쓰기 금지
@pytest.mark.parametrize("sql", ["UPDATE {t} SET id = id", "DELETE FROM {t}"], ids=["update", "delete"])
@pytest.mark.parametrize("table", APPEND_ONLY)
def test_append_only_tables_refuse_rewrite(tmp_path, table, sql):
    s = store_with_rows(tmp_path / "s.db")
    try:
        before = s.conn.one(f"SELECT COUNT(*) AS c FROM {table}")["c"]
        assert before >= 1
        with pytest.raises(s.conn.integrity_error, match="append-only"):
            s.conn.execute(sql.format(t=table))
        assert s.conn.one(f"SELECT COUNT(*) AS c FROM {table}")["c"] == before
    finally:
        s.close()


def test_only_asset_rows_are_upserted():
    """append-only 표를 upsert 하는 코드가 생기면 트리거를 비켜 간다 — upsert 는 repo.py(현재 자산 행)만."""
    pat = re.compile(r"INSERT\s+OR\s+REPLACE|REPLACE\s+INTO|ON\s+CONFLICT[^;]*?DO\s+UPDATE", re.I | re.S)
    hits = []
    for py in sorted((REPO / "otai").glob("*.py")):
        src = py.read_text(encoding="utf-8")
        hits += [f"{py.name}:{src.count(chr(10), 0, m.start()) + 1}" for m in pat.finditer(src)]
    assert all(h.startswith("repo.py:") for h in hits), hits


# ------------------------------------------------------------------ 8. 그 시점에 알려져 있던 KEV
def test_kev_at_keeps_only_what_was_known(tmp_path):
    from otai.kev import load_kev
    from otai.timeline import kev_at
    cat = load_kev(support.kev_file(tmp_path, [("CVE-2099-0001", "2026-09-12"),
                                               ("CVE-2099-0002", "2026-09-11"),
                                               ("CVE-2099-0003", "")]))
    assert set(kev_at(cat, AS_OF).entries) == {"CVE-2099-0002", "CVE-2099-0003"}
    assert kev_at(None, AS_OF) is None


def test_api_ignores_kev_added_after_as_of(make_client, sandbox):
    """ADR-037: 웹 API 는 기준 시점 다음 날 등재된 KEV 를 그 시점 판정에 쓰지 않는다 (api.py 의 kev_at)."""
    c = make_client(kev_path=support.kev_file(sandbox / "k-late", [("CVE-2025-15080", "2026-09-12")]))
    items = c.get("/api/actions").json()["items"]
    assert items, "판정 항목이 있어야 한다"
    assert all("CVE-2025-15080" not in (it.get("kev_cves") or []) for it in items)
    assert all("H01" not in (it.get("fired_rules") or []) for it in items)


def test_api_uses_kev_known_on_as_of(make_client, sandbox):
    """대조군: 기준 시점 당일 등재된 KEV 는 보여야 한다 — 안 보이면 위 테스트가 공허하다."""
    c = make_client(kev_path=support.kev_file(sandbox / "k-past", [("CVE-2025-15080", "2026-09-11")]))
    items = c.get("/api/actions").json()["items"]
    assert any("CVE-2025-15080" in (it.get("kev_cves") or []) for it in items)


# ------------------------------------------------------------------ 9. 보고서는 주장하지 않는 것을 싣는다
def test_report_with_zero_actions_says_not_safe(sandbox):
    r = run_cli("report", "--assets", asset_path("plc-l2-014"), "--advisory", A1, A2, "--kev", KEV,
                "--data", "empty", "--out", "out/zero.html", "--as-of", AS_OF)
    assert r.rc == 0, r.err
    html = (sandbox / "out/zero.html").read_text(encoding="utf-8")
    assert "해당하는 권고문이 없습니다 — 안전하다는 뜻이 아닙니다" in html
    assert "합성 자산 1대가 포함되어 있습니다." in html


def test_report_xlsx_counts_synthetic_assets(sandbox):
    openpyxl = pytest.importorskip("openpyxl")
    r = run_cli("report", "--assets", asset_path("plc-l2-014"), "--advisory", A1, A2, "--kev", KEV,
                "--data", "empty", "--out", "out/zero.xlsx", "--as-of", AS_OF)
    assert r.rc == 0, r.err
    rows = list(openpyxl.load_workbook(sandbox / "out/zero.xlsx")["요약"].iter_rows(values_only=True))
    assert any(row[0] == "합성 자산" and str(row[1]).startswith("1대") for row in rows), rows
