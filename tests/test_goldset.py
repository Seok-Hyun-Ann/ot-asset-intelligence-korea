"""③ 정답 있는 판정 — 정답은 **권고문 원문**에서 나온다 (ADR-006). 지금 출력에서 거꾸로 만들지 않았다.

2026-12-01 에 권고문·자산 필드만 보고 24쌍의 정답을 먼저 적은 뒤 코드와 대조했다 — 24/24 일치.
코드와 다르게 나오면 테스트를 고치지 말고 멈춰서 보고한다.
"""
import pytest

from support import A1, A2, MELSEC_IDS, decide
from otai.logic import Tri

SHORT = {A1: "036-02", A2: "071-04"}

EXPECTED = [
    # (자산, 권고문, 정답, 근거 — 권고문 필드 · 자산 필드)
    ("melsec-iqr-fw48", A1, "affected_confirmed",
     "product_tree.branches[0].branches[0].name 이 model_raw 와 일치, 48 ∈ '<=48' (ADR-006 A)"),
    ("melsec-iqr-fw49", A1, "not_affected_confirmed", "49 ∉ '<=48', 패치 증거 없음 (ADR-006 B)"),
    ("melsec-iqr-fwunknown", A1, "insufficient_information", "버전 미상 (ADR-006 C)"),
    ("melsec-iqr-partial", A1, "affected_likely",
     "제품군만 일치(Composite), 47 ∈ '<=48' (ADR-006 D · SPEC 표 18)"),
    ("melsec-iqr-family-only", A1, "candidate", "후보 + 버전 미상 (SPEC 표 19)"),
    ("melsec-iqr-patched", A1, "fixed",
     "49 = vulnerabilities[0].remediations[0] 의 수정 버전 + remediation_evidence(ICSA-26-036-02)"),
    ("melsec-iqr-stale", A1, "stale", "48 ∈ 범위지만 관측 2023-01-05 — 기준 시점보다 약 3.7년 전"),
    ("melsec-iqr-eol-remote", A1, "insufficient_information",
     "모델 일치·버전 미상 (수명주기는 적용성 입력이 아니다)"),
    ("melsec-iqr-lowrisk", A1, "not_affected_confirmed", "49 ∉ '<=48'"),
    ("melsec-iqr-r08pcpu", A1, "affected_confirmed",
     "R08PCPU ∈ 'R08/16/32/120PCPU' 압축 표기, 48 ∈ '<=48'"),
    ("plc-l2-014", A1, "no_known_match", "제조사 다름 (ADR-006 E)"),
    ("s7-1518-mfp-v316", A1, "no_known_match", "제조사 다름"),
    *[(a, A2, "no_known_match", "제조사 다름 — Siemens 권고문") for a in MELSEC_IDS],
    ("plc-l2-014", A2, "no_known_match", "주문번호 6XX-000 은 어느 model_numbers 에도 없다"),
    ("s7-1518-mfp-v316", A2, "not_affected_confirmed",
     "주문번호 6ES7518-4AX00-1AB0 = branches[77] model_numbers[0] (CSAFPID-0078), V3.1.6 ∉ 'vers:intdot/<3.1.6'"),
]


@pytest.mark.parametrize("asset_id,advisory,expected,why", EXPECTED,
                         ids=[f"{SHORT[e[1]]}--{e[0]}" for e in EXPECTED])
def test_goldset(asset_id, advisory, expected, why):
    assert decide(asset_id, advisory).status == expected, why


# 버전 경계 — 권고문의 실제 범위 표현에서 골랐다.
# 48.0 · 48.1 · 3.1 은 권고문 문장이 아니라 versions.py 의 0 채움 관례(_pad)를 따른다.
VERSION_CASES = [
    ("<=48", "47", Tri.TRUE), ("<=48", "48", Tri.TRUE), ("<=48", "49", Tri.FALSE),
    ("<=48", None, Tri.UNKNOWN), ("<=48", "", Tri.UNKNOWN), ("<=48", "unknown", Tri.UNKNOWN),
    ("<=48", "V48", Tri.TRUE), ("<=48", "48.0", Tri.TRUE), ("<=48", "48.1", Tri.FALSE),
    ("vers:intdot/<3.1.6", "V3.1.6", Tri.FALSE), ("vers:intdot/<3.1.6", "3.1.5", Tri.TRUE),
    ("vers:intdot/<3.1.6", "3.1.10", Tri.FALSE),          # 숫자 비교 — 사전순이 아니다
    ("vers:intdot/<3.1.6", "3.1", Tri.TRUE),
    ("vers:intdot/<3.1.6", None, Tri.UNKNOWN),
    ("vers:intdot/<2.9.9", "2.9.9", Tri.FALSE), ("vers:intdot/<2.9.9", "2.9.8", Tri.TRUE),
    ("vers:intdot/<4.1.2", "4.1.2", Tri.FALSE), ("vers:intdot/<4.1.2", "4.1.1", Tri.TRUE),
    ("vers:intdot/<4.1.2", "4.10", Tri.FALSE),
    ("vers:all/*", "1.0", Tri.TRUE), ("vers:all/*", None, Tri.UNKNOWN),   # ADR-023
    (None, "48", Tri.UNKNOWN),
]


@pytest.mark.parametrize("rng,version,expected", VERSION_CASES)
def test_version_boundaries(rng, version, expected):
    from otai.versions import in_range, parse_range
    assert in_range(version, parse_range(rng)) is expected
