# -*- coding: utf-8 -*-
"""적용성 판정 엔진 — 부록 D 의사코드의 구현.

**결정적 규칙 모듈이다. LLM 이 관여하지 않는다** (표 32 금지 항목:
버전 비교, affected/not_affected 확정).

상태 매핑은 표 19 를 따른다:

  제품    버전         구성      VEX              출력
  일치    영향 범위    충족      known_affected   affected_confirmed
  일치    미상         미상      없음             insufficient_information
  후보    미상         미상      없음             candidate
  후보    영향 범위    미상      없음             affected_likely
  일치    범위 밖      무관      없음             not_affected_confirmed
  일치    수정 버전    패치 증거 -                fixed
  상충    상충         상충      상충             conflicting_evidence
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import date, timedelta
from typing import Dict, List, Optional, Tuple

from .csaf import Advisory, ProductEntry
from .identity import IdentityResult, resolve_product
from .logic import Tri
from .model import DEFAULT_FRESHNESS_DAYS, Asset, Component, CLAIMED_METHODS, OBSERVED_METHODS
from .capability import grants_from_cvss, requires_from_cvss
from .timeline import as_of_date as read_as_of
from .versions import above_upper_end, in_range, parse_range

# 1.1.0: vers:all/* 를 와일드카드로 인식 (ADR-023). 판정이 바뀌므로 버전을 올린다.
# 1.2.0 (ADR-052) — 같은 입력에 판정 카드가 바뀌는 수정 넷을 한 번에 담는다:
#   · F7  method "project" 도 설정값이다 — 그 값만으로는 확정에 가지 않는다
#         (범위 안 → '적용 가능성 높음', 밖 → '정보 부족')
#   · F10 영향 범위 밖이지만 수정 버전보다 낮은 버전은 '비영향 확인'·'수정 확인' 이 아니라 '정보 부족'
#   · F11 input_hash 에 부품의 method 를 넣는다 — 판정은 그대로이고 카드의 지문이 바뀐다
#   · F12 모르는 method 는 관측값이 아니다 — 오타는 거부, 빈칸은 미확인(확정에 가지 않는다)
# 1.2.0 은 이 가지 밖으로 나간 적이 없다(공개된 판은 1.1.0 이다). 그래서 같은 판에 담는다 (ADR-052 F43):
#   · F43 기준 시점 뒤의 관측을 되돌릴 때 method 도 되돌린다 — 과거 시점 카드의 지문이 바뀐다. 버전이 없는
#         카드는 확인 방법의 문장('설정된 값' · '확인 방법이 적혀 있지 않습니다')을 붙이지 않는다 — 판정은 그대로다
#   · F49 명령줄 · ask · 스크립트도 기준 시점에 아직 나오지 않은 권고문을 판정에 넣지 않는다(웹은 원래 그랬다) —
#         쌍마다의 판정 · 지문은 그대로이고, 과거 시점의 목록 · 보고서 · 근거에서 그 권고문의 줄이 빠진다
RULE_VERSION = "applicability/1.2.0"

# 부록 B 한국어 문구 — UI 문자열의 정본
PHRASES = {
    "affected_confirmed": "적용 확인",
    "affected_likely": "적용 가능성 높음",
    "candidate": "후보",
    "insufficient_information": "정보 부족",
    "not_affected_confirmed": "비영향 확인",
    "fixed": "수정 확인",
    "conflicting_evidence": "근거 충돌",
    "stale": "정보 오래됨",
    "no_known_match": "현재 일치 항목 없음",
}

# 확정 상태는 신선한 증거를 요구한다
CONFIRMED_STATES = ("affected_confirmed", "not_affected_confirmed")

#: 관측이 아니라 **주장**인 수집 방법 (ADR-038).
#:
#: 엔지니어링 프로젝트 파일은 '이 프로젝트가 대상으로 설정한 버전' 을 담는다.
#: 장비에서 읽은 값이 아니다 — 장비를 바꿨거나 현장에서 펌웨어를 올렸으면
#: 프로젝트는 그대로여도 실제는 다르다. 이 값으로 '안전' 쪽 결론에 도달하면
#: 아무도 관측하지 않은 버전으로 안전을 선언하는 것이다.
#:
#: 식별(주문번호)은 여기 해당하지 않는다 — 그건 문서화된 현장 기록이고,
#: 오래되면 신선도 정책이 따로 잡는다.
#:
#: 목록은 `model.py` 에 있다 — 자산을 읽는 쪽이 모르는 값을 거부할 때 같은 목록을 쓴다.
#: **관측값이라고 아는 것만 관측값이다** (ADR-052 F12). 예전에는 거꾸로 '설정값이라고
#: 아는 것만 설정값' 이어서, 오타·대문자·빈칸이 전부 관측값으로 통했다.


def is_claimed(component) -> bool:
    """이 부품의 버전을 확정 근거로 쓸 수 없는가 — 설정값이거나 확인 방법이 비어 있다."""
    return bool(component is not None and component.method not in OBSERVED_METHODS)


@dataclass
class Decision:
    status: str
    phrase_ko: str
    identity_level: Optional[str]
    identity_confidence: float
    decisive_conditions: List[str]
    fields: Dict[str, List[str]]
    evidence: Dict[str, object]
    next_best_question: Optional[str]
    as_of: str
    rule_version: str
    parser_version: str
    input_hash: str
    asset_id: str
    cves: Tuple[str, ...] = ()
    max_cvss: Optional[float] = None
    cvss_vector: Optional[str] = None
    grants: Tuple[str, ...] = ()      # 이 취약점이 공격자에게 주는 능력
    requires: Tuple[str, ...] = ()    # 쓰려면 이미 있어야 하는 능력
    # 상태가 stale 일 때만 채운다: 오래되기 직전의 확정 판정과 그 관측 시점 (ADR-052 F13).
    # 우선순위 엔진이 '마지막 확인대로 유지' 에 쓴다. **카드(`to_card`)에는 넣지 않는다** —
    # 카드의 상태는 stale 그대로이고, 무엇을 유지했는지는 행동 큐 항목의 근거 줄이 말한다.
    last_confirmed_status: Optional[str] = None
    last_confirmed_observed_at: Optional[str] = None

    def to_card(self) -> dict:
        return {
            "asset_id": self.asset_id,
            "status": self.status,
            "phrase_ko": self.phrase_ko,
            "identity_level": self.identity_level,
            "identity_confidence": self.identity_confidence,
            "decisive_conditions": self.decisive_conditions,
            "fields": self.fields,
            "evidence": self.evidence,
            "next_best_question": self.next_best_question,
            "cves": list(self.cves),
            "max_cvss": self.max_cvss,
            "cvss_vector": self.cvss_vector,
            "grants": list(self.grants),
            "requires": list(self.requires),
            "as_of": self.as_of,
            "rule_version": self.rule_version,
            "parser_version": self.parser_version,
            "input_hash": self.input_hash,
        }

    def canonical_json(self) -> str:
        """결정적 직렬화. wall-clock 은 어디에도 등장하지 않는다."""
        return json.dumps(self.to_card(), ensure_ascii=False, sort_keys=True, indent=2)


# --------------------------------------------------------------------------
# 부품 선택
# --------------------------------------------------------------------------
def select_component(asset: Asset, product: ProductEntry) -> Optional[Component]:
    """권고문의 product 가 가리키는 자산 부품을 고른다.

    슬라이스 1 규칙: 부품 type 토큰과 제품명 토큰의 중첩이 가장 큰 것.
    부품이 하나뿐이면 그것을 쓴다.

    **부품이 여럿인데 어느 것도 제품명과 겹치지 않으면 None 을 돌려준다.**
    임의로 첫 부품을 골라 비교하면 엉뚱한 부품의 버전으로 '비영향 확인' 이
    나올 수 있다 — HMI 의 OS 버전으로 런타임 권고를 판정하는 식의 false safe.
    None 은 상위에서 UNKNOWN 으로 이어져 정보 부족 판정이 된다.
    """
    if not asset.components:
        return None
    if len(asset.components) == 1:
        return asset.components[0]

    import re
    tok = lambda s: set(re.findall(r"[a-z0-9]+", (s or "").lower()))
    pname = tok(product.product_name) | tok(product.full_name)
    best, best_score = None, 0
    for c in asset.components:
        score = len(tok(c.type) & pname)
        if score > best_score:
            best, best_score = c, score
    return best  # 중첩이 전혀 없으면 None


def _compute_input_hash(asset: Asset, advisory: Advisory, as_of: str,
                        freshness_days: int) -> str:
    """판정을 재현하는 데 필요한 입력만 해싱한다 (NFR-EXP-001).

    신선도 정책도 입력이다 — 같은 자산·같은 권고라도 정책이 다르면 stale 과
    affected_confirmed 로 갈리므로 해시가 달라야 한다.
    """
    payload = {
        "as_of": as_of,
        "freshness_days": freshness_days,
        "rule_version": RULE_VERSION,
        "parser_version": advisory.parser_version,
        "advisory_sha256": advisory.sha256,
        "asset_id": asset.asset_id,
        "identity": {
            "vendor_raw": asset.identity.vendor_raw,
            "family_raw": asset.identity.family_raw,
            "model_raw": asset.identity.model_raw,
            "order_number": asset.identity.order_number,
        },
        "components": [
            {
                "type": c.type,
                "version_raw": c.version_raw,
                "version_state": c.version_state,
                "observed_at": c.observed_at,
                # 확인 방법도 입력이다 — 관측값이냐 설정값이냐가 판정을 가른다 (ADR-038 · ADR-052 F11).
                "method": c.method,
            }
            for c in asset.components
        ],
        "remediation_evidence": [
            {"advisory_id": r.get("advisory_id"), "observed_at": r.get("observed_at")}
            for r in asset.remediation_evidence
        ],
    }
    blob = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


#: 조치 문장에서 수정 버전을 읽는 **유일한** 모양: "<버전> or later".
#: 실제 문장 — "update firmware version 49 or later" (ICSA-26-036-02),
#: "Update to V3.1.6 or later version" (ICSA-26-071-04).
_FIX_VERSION_RE = re.compile(
    r"(?<![A-Za-z0-9.])[vV]?([0-9]+(?:\.[0-9]+)*)\s+or\s+later\b", re.IGNORECASE)


def fixed_versions(advisory: Advisory, product_id: str) -> Tuple[str, ...]:
    """권고문이 이 product 에 대해 말한 **수정 버전** (ADR-052 F10). 모르면 빈 튜플.

    출처는 하나다: 그 product 에 걸린 `remediations[]` 중 `category == "vendor_fix"`
    인 조치의 `details` 문장에 있는 "<버전> or later". CSAF 에는 수정 버전을 담는
    전용 칸이 없고(`product_status.fixed` 는 product id 목록이다), 우리가 가진 두
    권고문은 둘 다 이 문장으로만 말한다.

    **읽지 못하면 지어내지 않는다.** 문장 모양이 다르거나 조치가 없으면 빈 튜플이고,
    그때는 '범위 끝과 수정 버전 사이' 를 알 수 없어 예전 판정이 그대로 나온다.
    """
    found = []
    for v in advisory.vulnerabilities:
        for r in v.remediations:
            if r.get("category") != "vendor_fix":
                continue
            if product_id not in (r.get("product_ids") or ()):
                continue
            for m in _FIX_VERSION_RE.finditer(str(r.get("details") or "")):
                if m.group(1) not in found:
                    found.append(m.group(1))
    return tuple(found)


def _vex_status(advisory: Advisory, product_ids) -> Dict[str, bool]:
    """권고문이 이 product 들에 대해 선언한 VEX 상태를 모은다."""
    seen = {"known_affected": False, "known_not_affected": False,
            "fixed": False, "under_investigation": False}
    for v in advisory.vulnerabilities:
        for pid in product_ids:
            for key in v.status_of(pid):
                if key in seen:
                    seen[key] = True
    return seen


def _cvss_for(advisory: Advisory, product_ids) -> Tuple[Optional[float], Optional[str]]:
    """일치한 product 에 걸린 CVE 중 최대 CVSS 와 그 벡터."""
    ids = set(product_ids)
    best, vector = None, None
    for v in advisory.vulnerabilities:
        if not any(pid in ids for pid in v.product_status.get("known_affected", ())):
            continue
        score, vec = v.cvss()
        if score is not None and (best is None or score > best):
            best, vector = score, vec
    return best, vector


def _affected_cves(advisory: Advisory, product_ids) -> Tuple[str, ...]:
    """일치한 product 들이 known_affected 로 걸린 CVE 목록.

    우선순위 엔진(슬라이스 2)이 KEV·EPSS 와 조인하는 키다. 하나의 권고가 431개
    CVE 를 담는 경우(Siemens SSA-019113)가 실제로 있으므로 단수가 아니라 목록이다.
    """
    ids = set(product_ids)
    out = []
    for v in advisory.vulnerabilities:
        if not v.cve:
            continue
        if any(pid in ids for pid in v.product_status.get("known_affected", ())):
            out.append(v.cve)
    return tuple(sorted(set(out)))


# --------------------------------------------------------------------------
# 부록 D: decide_applicability
# --------------------------------------------------------------------------
def decide_applicability(
    asset: Asset,
    advisory: Advisory,
    as_of: str,
    freshness_days: int = DEFAULT_FRESHNESS_DAYS,
) -> Decision:
    # 기준 시점은 사람이 준 값이다 — 읽을 수 없으면 입력 오류다 (ADR-052 O9b). 받는 표기는 하나다 (F42):
    # 이 글자가 그대로 지문에 들어가므로, 같은 날을 두 가지로 적을 수 있으면 같은 판정에 지문이 둘 생긴다.
    as_of_date = read_as_of(as_of)

    projected = asset.as_of(as_of_date)
    input_hash = _compute_input_hash(projected, advisory, as_of, freshness_days)

    matched: List[str] = []
    mismatched: List[str] = []
    missing: List[str] = []
    conditions: List[str] = []
    question: Optional[str] = None
    raw_expression: Optional[str] = None

    def build(status: str, level=None, conf=0.0, cves=(), cvss=(None, None),
              last_confirmed=(None, None)) -> Decision:
        score, vector = cvss
        return Decision(
            status=status,
            phrase_ko=PHRASES[status],
            identity_level=level,
            identity_confidence=conf,
            decisive_conditions=conditions,
            fields={"matched": matched, "mismatched": mismatched, "missing": missing},
            evidence={
                "advisory_id": advisory.advisory_id,
                "advisory_title": advisory.title,
                "publisher": advisory.publisher_name,
                "publisher_category": advisory.publisher_category,
                "advisory_sha256": advisory.sha256,
                "source_path": advisory.source_path,
                "current_release_date": advisory.current_release_date,
                "raw_expression": raw_expression,
            },
            next_best_question=question,
            as_of=as_of,
            rule_version=RULE_VERSION,
            parser_version=advisory.parser_version,
            input_hash=input_hash,
            asset_id=asset.asset_id,
            cves=tuple(cves),
            max_cvss=score,
            cvss_vector=vector,
            grants=tuple(sorted(grants_from_cvss(vector))),
            requires=tuple(sorted(requires_from_cvss(vector))),
            last_confirmed_status=last_confirmed[0],
            last_confirmed_observed_at=last_confirmed[1],
        )

    # --- 1. 자산에 식별 재료가 있는가 ---
    ident: IdentityResult = resolve_product(projected, advisory)
    if not ident.resolvable:
        missing.append("identity.vendor_raw / model_raw")
        conditions.append("자산에 제조사·모델 정보가 전혀 없어 제품을 특정할 수 없습니다.")
        question = "이 장치의 제조사와 모델(주문번호)을 확인해 주세요. 판정에 필요한 최소 정보입니다."
        return build("insufficient_information")

    # --- 2. 식별 충돌 ---
    if ident.conflicting:
        names = sorted({m.product.product_name for m in ident.matches})
        conditions.append("동일 확신 수준에서 서로 다른 제품이 일치합니다: %s" % ", ".join(names))
        return build("conflicting_evidence", ident.best_level, ident.confidence)

    # --- 3. 권고문에 일치하는 제품이 없음 ---
    if not ident.matches:
        mismatched.append("vendor/product_name")
        conditions.append(
            "이 권고문의 대상 제품 목록에서 일치 항목을 찾지 못했습니다 "
            "(권고 대상: %s)." % (advisory.products[0].vendor if advisory.products else "미상")
        )
        # 부록 B: "안전 표현 금지" — 이 경로의 어떤 문구에도 안전 어휘를 쓰지 않는다
        conditions.append(
            "이는 이 권고문 한 건에 한정된 결과입니다. 다른 권고문의 영향 여부는 "
            "별도로 판정해야 합니다."
        )
        question = "다른 권고문 범위를 넓히거나, 제조사·모델 표기가 정확한지 확인해 주세요."
        return build("no_known_match", None, 0.0)

    level = ident.best_level
    conf = ident.confidence
    matched_pids = [m.product.product_id for m in ident.matches]
    cves = _affected_cves(advisory, matched_pids)
    cvss = _cvss_for(advisory, matched_pids)
    matched.append("vendor=%s" % (ident.matches[0].product.vendor or "?"))
    matched.append("product_name=%s" % ident.matches[0].product.product_name)
    conditions.append("식별 수준 %s — %s" % (level, ident.matches[0].reason))

    # --- 4. 버전 범위를 삼진 논리로 평가 ---
    results: List[Tri] = []
    deciding: Optional[Component] = None
    ranges_seen: List[str] = []
    ambiguous_component = False
    below_fix: List[str] = []      # 범위의 위쪽 끝을 넘었는데 이 수정 버전들보다 낮다 (F10)
    for m in ident.matches:
        comp = select_component(projected, m.product)
        if comp is None and len(projected.components) > 1:
            ambiguous_component = True
        rng = parse_range(m.product.version_raw)
        if m.product.version_raw is not None and m.product.version_raw not in ranges_seen:
            ranges_seen.append(m.product.version_raw)
        version_raw = comp.version_raw if comp else None
        r = in_range(version_raw, rng)
        results.append(r)
        if deciding is None or r is Tri.TRUE:
            deciding = comp
        if r is Tri.FALSE and above_upper_end(version_raw, rng):
            # 범위의 **위쪽 끝을 넘었다**고 끝이 아니다. 권고문이 "N 이상으로 올려라" 고
            # 했는데 이 버전이 N 보다 낮으면, 범위 끝과 N 사이에 있다 — 권고문이 말하지
            # 않은 자리다. 범위의 아래쪽 밖(시작보다 낮은 버전)은 해당하지 않는다.
            # 일치한 product 마다(= 구간마다) 그 product 의 수정 버전으로 따로 본다.
            # 비교는 범위 평가와 같은 관례(0 채움 · V 접두)를 쓴다.
            for fix in fixed_versions(advisory, m.product.product_id):
                if in_range(version_raw, parse_range("<" + fix)) is Tri.TRUE \
                        and fix not in below_fix:
                    below_fix.append(fix)

    # 여러 product 가 일치하면(Siemens 의 겹치는 범위) 원문을 전부 보존한다
    raw_expression = " | ".join(ranges_seen) if ranges_seen else None
    version_verdict = Tri.or_(*results) if results else Tri.UNKNOWN

    comp_desc = deciding.type if deciding else "component"
    # 영향 범위의 끝과 수정 버전 **사이**에 있는가 (ADR-052 F10): 어느 구간에도 들지
    # 않고(전체 판정 FALSE), 일치한 product 가운데 하나라도 '그 구간의 위쪽 끝을 넘었고
    # 그 product 의 수정 버전보다 낮다'. '안전' 쪽 결론(비영향 확인·수정 확인)을 막는다.
    in_gap = version_verdict is Tri.FALSE and bool(below_fix)
    # 이 버전이 관측값인가 설정값인가. 아래 결론 단계가 이걸 본다 (ADR-038).
    claimed = is_claimed(deciding)
    # 확인 방법이 비어 있는 것은 '프로젝트 파일' 이 아니라 '모른다' 다 — 없는 출처를 지어내지 않는다 (F12).
    from_project = claimed and deciding.method in CLAIMED_METHODS
    # 확인 방법의 문장은 **적힌 버전**에 대한 말이다('이 버전은 …'). 버전이 없으면 — 미상이거나, 기준 시점 뒤의 관측이라
    # 되돌려졌으면(`Asset.as_of`) — 가리킬 버전이 없으므로 말하지 않는다 (ADR-052 F43). 판정은 그대로다:
    # 버전이 없으면 확인 방법이 무엇이든 '정보 부족' 이고, 아래의 '대조하지 못했습니다' 가 그 이유다.
    has_version = deciding is not None and deciding.version_raw not in (None, "")
    if from_project and has_version:
        conditions.append(
            "이 버전은 엔지니어링 프로젝트 파일에 **설정된** 값입니다. 장비에서 읽은 "
            "값이 아니므로 확정 근거로 쓰지 않습니다."
        )
    elif claimed and has_version:
        conditions.append(
            "이 버전을 **어떻게 확인했는지(확인 방법)가 적혀 있지 않습니다.** 장비에서 "
            "읽은 값인지 알 수 없으므로 확정 근거로 쓰지 않습니다."
        )
    stated = "설정된" if from_project else "적힌"
    if version_verdict is Tri.TRUE:
        matched.append("%s=%s ∈ %s" % (comp_desc, deciding.version_raw, raw_expression))
        conditions.append(
            "버전 %s 가 영향 범위 %s 에 포함됩니다." % (deciding.version_raw, raw_expression)
        )
    elif version_verdict is Tri.FALSE:
        mismatched.append("%s=%s ∉ %s" % (comp_desc, deciding.version_raw, raw_expression))
        conditions.append(
            "버전 %s 가 영향 범위 %s 밖입니다." % (deciding.version_raw, raw_expression)
        )
        if in_gap:
            fixes = ", ".join(below_fix)
            missing.append("%s.version — %s 는 영향 범위 %s 와 수정 버전 %s 사이"
                           % (comp_desc, deciding.version_raw, raw_expression, fixes))
            conditions.append(
                "그러나 권고문이 말한 수정 버전 %s 보다 낮습니다. 영향 범위의 끝과 수정 "
                "버전 사이의 버전에 대해 권고문은 아무 말도 하지 않습니다 — 말하지 않은 "
                "것을 '비영향 확인' 으로 쓰지 않습니다." % fixes
            )
            question = (
                "%s 의 정확한 버전을 확인해 주세요. 지금 적힌 %s 는 영향 범위 %s 와 수정 "
                "버전 %s 사이에 있습니다 — 표기가 정확한지, 정확하다면 제조사가 이 버전을 "
                "어떻게 분류하는지 확인이 필요합니다."
                % (comp_desc, deciding.version_raw, raw_expression, fixes)
            )
    else:
        missing.append("%s.version" % comp_desc)
        conditions.append(
            "버전을 확인할 수 없어 영향 범위 %s 와 대조하지 못했습니다. "
            "미상을 '해당 없음'으로 처리하지 않습니다." % raw_expression
        )
        question = (
            "%s 의 정확한 버전을 확인해 주세요. 현재 영향 범위는 %s 이며, "
            "이 값 하나로 적용 확인과 비영향 확인이 갈립니다." % (comp_desc, raw_expression)
        )

    # 부품을 특정하지 못한 경우가 더 정확한 진단이므로 위 문구를 덮어쓴다
    if ambiguous_component:
        missing.append("어느 부품에 대한 권고인지 불명")
        conditions.append(
            "자산에 부품이 여럿인데 권고 대상 제품과 이름이 겹치는 부품이 없어 "
            "비교 대상을 특정하지 못했습니다. 임의로 한 부품을 골라 비교하지 않습니다."
        )
        question = (
            "이 권고문이 가리키는 부품이 %s 중 무엇인지 확인해 주세요."
            % ", ".join(c.type for c in projected.components)
        )

    # --- 5. VEX 상태 ---
    # not_affected 와 fixed 는 '안전' 쪽 결론이므로 표 19 의 '일치' 를 요구한다.
    # 식별이 후보 수준일 때 여기로 빠지면 잘못된 제품의 벤더 선언으로 비영향을
    # 확정하게 된다 — false safe 의 전형적인 경로다.
    vex = _vex_status(advisory, matched_pids)
    if vex["known_not_affected"] and ident.is_matched:
        conditions.append("공급자가 이 제품을 known_not_affected 로 선언했습니다.")
        return build("not_affected_confirmed", level, conf, cves, cvss)
    if vex["under_investigation"]:
        conditions.append("공급자가 아직 조사 중(under_investigation)으로 선언했습니다.")
        return build("insufficient_information", level, conf, cves, cvss)

    # --- 6. 패치 증거 → fixed (표 10: 설치 증거가 있어야 한다) ---
    remediation = projected.remediation_for(advisory.advisory_id)
    if remediation and version_verdict is Tri.FALSE and ident.is_matched and not claimed \
            and not in_gap:      # 수정 버전보다 낮은데 '수정 확인' 일 수는 없다 (F10)
        matched.append("remediation_evidence=%s" % remediation.get("evidence_id"))
        conditions.append(
            "수정 버전 설치 증거(%s)가 확인되었습니다." % remediation.get("evidence_id")
        )
        # 참고: 패치 증거가 오래되어도 fixed 를 유지한다. 표 10 은 fixed 의 후속을
        # '회귀 상태 모니터' 로 규정하므로 재관측은 stale 이 아니라 모니터링 대상이다.
        return build("fixed", level, conf, cves, cvss)

    # --- 7. 표 19 매핑 ---
    if ident.is_matched and claimed:
        # 식별은 확정됐지만 **버전이 관측값이 아니다**. 확정 어휘를 쓰지 않는다.
        if version_verdict is Tri.TRUE:
            status = "affected_likely"
            conditions.append(
                "%s 버전이 영향 범위 안이지만, 실제 장비의 버전을 확인하기 "
                "전에는 '확인'이 아닌 '가능성 높음'으로 유지합니다." % stated
            )
        elif version_verdict is Tri.FALSE:
            # 범위 밖이어도 **비영향으로 확정하지 않는다.** 프로젝트가 최신이
            # 아닐 수 있고, 그 경우 실제 장비는 영향 범위 안에 있다.
            status = "insufficient_information"
            conditions.append(
                "%s 버전은 영향 범위 밖이지만, 그것이 실제 장비의 버전이라는 "
                "증거가 없습니다. 미상을 '해당 없음'으로 처리하지 않습니다." % stated
            )
        else:
            # 비교 자체를 못 했다. '범위 밖' 이라고 말하면 거짓이다 — 위쪽 4단계가
            # 이미 "대조하지 못했습니다" 를 달아 뒀으므로 덧붙이지 않는다.
            status = "insufficient_information"
        question = question or ((
            "%s 의 **실제** 펌웨어 버전을 장비에서 확인해 주세요. 프로젝트 파일의 "
            "설정값(%s)과 다를 수 있습니다." if from_project else
            "%s 의 **실제** 펌웨어 버전을 장비에서 확인해 주세요. 적혀 있는 값(%s)은 "
            "확인 방법이 비어 있어 근거로 쓰지 못합니다.")
            % (comp_desc, deciding.version_raw if deciding else "미상")
        )
    elif ident.is_matched:
        if version_verdict is Tri.TRUE:
            status = "affected_confirmed"
        elif in_gap:
            # 범위 밖이지만 수정 버전보다 낮다 — 모르는 것은 모른다고 한다 (F10)
            status = "insufficient_information"
        elif version_verdict is Tri.FALSE:
            status = "not_affected_confirmed"
        else:
            status = "insufficient_information"
    else:
        # 후보 수준 식별 — 확정 어휘를 쓰지 않는다
        if version_verdict is Tri.TRUE:
            status = "affected_likely"
            conditions.append(
                "제품 식별이 %s 수준이라 '확인'이 아닌 '가능성 높음'으로 유지합니다." % level
            )
            question = question or (
                "정확한 모델(주문번호)을 확인해 주세요. 확정되면 적용 확인으로 승격됩니다."
            )
        else:
            # 식별이 약하면 범위 밖이라도 비영향으로 확정하지 않는다 (false safe 방지)
            status = "candidate"
            conditions.append(
                "제품 식별이 %s 수준이므로 버전 비교 결과를 확정 근거로 쓰지 않습니다." % level
            )
            question = question or "정확한 모델(주문번호)을 확인해 주세요."

    # --- 8. 신선도: '확정'은 신선한 증거를 요구한다 (표 10 stale) ---
    if status in CONFIRMED_STATES and deciding is not None:
        od = deciding.observed_date
        if od is not None and (as_of_date - od) > timedelta(days=freshness_days):
            conditions.insert(
                0,
                "관측 시점 %s 이 신선도 정책(%d일)을 초과했습니다. 재수집 전에는 확정하지 않습니다."
                % (deciding.observed_at, freshness_days),
            )
            question = "%s 의 버전을 다시 관측해 주세요." % comp_desc
            # 오래되기 직전의 판정을 버리지 않고 함께 넘긴다 (ADR-052 F13).
            return build("stale", level, conf, cves, cvss,
                         last_confirmed=(status, deciding.observed_at))

    return build(status, level, conf, cves, cvss)
