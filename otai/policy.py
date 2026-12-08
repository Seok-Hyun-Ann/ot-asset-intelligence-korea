# -*- coding: utf-8 -*-
"""정책 거버넌스 (FR-GOV-001, 표 41).

**규칙 DSL 을 만들지 않는다.** 대신 이미 매개변수인 것들을 파일로 빼고,
파일 내용 해시로 버전을 만든다. 규칙의 *구조*는 코드가, *임계값*은 정책이 쥔다.

  `Policy.version` = "policy/<sha256[:12]>"   (등급을 매기는 코드의 판 `priority.PRIORITY_ENGINE_VERSION` 과 다른 것이다)

승인·롤백은 번들의 `current` 포인터 패턴을 그대로 쓴다 (ADR-018).
영향 미리보기는 "같은 입력을 정책 A·B 로 돌려 diff" 다 — 지금 구조(`input_hash`,
`as_of`, append-only decision)가 이미 그 형태다.
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

CURRENT_FILE = "current"

# 판정에 영향을 주지 않는 필드 — 변경돼도 영향 미리보기에 나오지 않는다
METADATA_FIELDS = frozenset({"author", "approved_by", "basis"})

# --------------------------------------------------------------------------
# 안전 하한 — 정책이 넘지 못하는 선 (README '안전 하한', ADR-052 F3)
#
# 정책은 등급을 **올리기만** 하고, 강제규칙의 발화 조건은 **발화가 늘어나는
# 쪽으로만** 옮긴다. 아래 값은 엔진(`priority.HARD_RULES` · `BASE_BUCKET` ·
# `paths.MAX_HOPS`)의 기본값을 옮겨 적은 것이다 — `priority` 가 이 모듈을
# import 하므로 거꾸로 가져올 수 없다. 두 표가 같은지는 테스트가 본다.
# --------------------------------------------------------------------------
#: 정책이 쓸 수 있는 등급. `P?` 는 엔진이 '확인 필요' 로만 쓴다 — 정책 값이 아니다.
_RANK = {"P0": 0, "P1": 1, "P2": 2, "P3": 3, "P4": 4}

_FLOOR_OF_RULE = {"H01": "P1", "H02": "P0", "H03": "P1", "H04": "P1", "H05": "P1"}
_BASE_OF_STATUS = {
    "affected_confirmed": "P2",
    "affected_likely": "P3",
    "candidate": "P3",
    "insufficient_information": "P3",
    "stale": "P3",
    "conflicting_evidence": "P3",
    "not_affected_confirmed": "P4",
    "fixed": "P4",
    "no_known_match": "P4",
}
_VENDOR_CRITICAL_CVSS = 9.0
_MAX_HOPS = 5
_FRESHNESS_DAYS = 365      # `model.DEFAULT_FRESHNESS_DAYS`


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_buckets(name: str, table, floor: Dict[str, str], *, complete: bool) -> None:
    """등급 표 하나를 검사한다 — 아는 키, 아는 등급, 기본값보다 낮지 않음."""
    if not isinstance(table, dict):
        raise ValueError("%s 는 객체여야 합니다 (받은 것: %r)" % (name, table))
    unknown = sorted(str(k) for k in table if k not in floor)
    if unknown:
        raise ValueError("%s 에 모르는 항목이 있습니다: %s (아는 항목: %s)"
                         % (name, ", ".join(unknown), ", ".join(sorted(floor))))
    if complete:
        missing = sorted(k for k in floor if k not in table)
        if missing:
            raise ValueError("%s 에 빠진 항목이 있습니다: %s — 빠진 상태는 엔진이 P3 으로 "
                             "읽어 기본 등급보다 내려갈 수 있습니다" % (name, ", ".join(missing)))
    for key in sorted(table):
        value = table[key]
        if not isinstance(value, str) or value not in _RANK:
            raise ValueError("%s[%s] 는 %s 중 하나여야 합니다 (받은 것: %r)"
                             % (name, key, " · ".join(_RANK), value))
        if _RANK[value] > _RANK[floor[key]]:
            raise ValueError(
                "%s[%s] = %s 는 기본값 %s 보다 낮습니다 — 정책은 등급을 올리기만 할 수 "
                "있습니다 (안전 하한)" % (name, key, value, floor[key]))


@dataclass(frozen=True)
class Policy:
    """기본값은 코드의 현재 상수와 동일하다 — `policy/default` 로 기존 해시가 재현된다."""
    freshness_days: int = 365
    vendor_critical_cvss: float = 9.0
    max_hops: int = 5
    base_bucket: Dict[str, str] = field(default_factory=lambda: {
        "affected_confirmed": "P2",
        "affected_likely": "P3",
        "candidate": "P3",
        "insufficient_information": "P3",
        "stale": "P3",
        "conflicting_evidence": "P3",
        "not_affected_confirmed": "P4",
        "fixed": "P4",
        "no_known_match": "P4",
    })
    hard_rule_floors: Dict[str, str] = field(default_factory=lambda: {
        "H01": "P1", "H02": "P0", "H03": "P1", "H04": "P1", "H05": "P1",
    })
    lens_presets: Dict[str, Dict[str, float]] = field(default_factory=lambda: {
        "default": {"안전": 1.0, "악용": 1.0, "도달성": 1.0, "기술": 1.0, "수명": 1.0, "정비": 1.0},
        "ops": {"안전": 2.0, "악용": 1.0, "도달성": 1.0, "기술": 0.5, "수명": 1.0, "정비": 2.0},
        "security": {"안전": 1.0, "악용": 2.5, "도달성": 2.0, "기술": 1.5, "수명": 1.0, "정비": 0.3},
    })
    # 표 41: 승인자 자리를 비워두지 않는다
    author: str = "project owner"
    approved_by: str = "project owner"
    basis: str = "슬라이스 2~4 의 코드 상수와 동일한 기본값"

    def __post_init__(self):
        """**등급을 내리거나 강제규칙 발화를 끄는 정책은 만들 수 없다** (ADR-052 F3).

        `Policy(...)` · `dataclasses.replace` · `load_policy` · `active_policy` 가 전부
        여기를 지난다. 검사는 만들 때 한 번이다 — 만든 뒤 사전을 직접 고치는 것은
        막지 못한다.
        """
        # 강제규칙 하한: 올리기만. 적지 않은 규칙은 엔진이 코드의 하한을 쓴다.
        _check_buckets("hard_rule_floors", self.hard_rule_floors, _FLOOR_OF_RULE,
                       complete=False)
        # 기본 등급: 올리기만. 상태를 빠뜨리면 엔진이 P3 으로 읽으므로 전부 적게 한다.
        _check_buckets("base_bucket", self.base_bucket, _BASE_OF_STATUS, complete=True)
        # H03 의 임계값: 낮추기만 (낮을수록 더 많이 발화한다). `0 <= v <= 9.0` 이
        # **참이어야** 통과하므로 NaN(모든 비교가 거짓)도 여기서 걸린다.
        v = self.vendor_critical_cvss
        number = isinstance(v, (int, float)) and not isinstance(v, bool)
        if not number or not (0.0 <= v <= _VENDOR_CRITICAL_CVSS):
            raise ValueError(
                "vendor_critical_cvss 는 0 이상 %.1f 이하의 수여야 합니다 (받은 것: %r) — "
                "기본값보다 높이면 H03 이 발화하지 않는 항목이 생깁니다 (안전 하한)"
                % (_VENDOR_CRITICAL_CVSS, v))
        # 경로 탐색 홉 수: 늘리기만 (줄이면 경로를 덜 찾아 H01·H03 이 꺼진다).
        # 경로 탐색과 도달성 판정이 전부 이 값을 받는다 (ADR-052 F14).
        if not _is_int(self.max_hops) or self.max_hops < _MAX_HOPS:
            raise ValueError(
                "max_hops 는 %d 이상의 정수여야 합니다 (받은 것: %r) — 줄이면 찾는 경로가 "
                "줄어 강제규칙이 발화하지 않을 수 있습니다 (안전 하한)"
                % (_MAX_HOPS, self.max_hops))
        # 신선도: 줄이기만 (ADR-052 F14). 늘리면 오래된 '비영향 확인' 이 확정인 채로 남는다.
        # 줄이는 쪽이 안전한 것은 F13 덕이다 — 오래된 '적용 확인' 은 등급을 유지하고,
        # 오래된 '비영향 확인' 은 P4 → P3 으로 올라간다. 모든 판정 길이 이 값을 읽는다.
        if not _is_int(self.freshness_days) or not (1 <= self.freshness_days <= _FRESHNESS_DAYS):
            raise ValueError(
                "freshness_days 는 1 이상 %d 이하의 정수여야 합니다 (받은 것: %r) — 기본값보다 "
                "늘리면 오래된 관측으로 내린 '비영향 확인' 이 확정인 채로 남습니다 (안전 하한)"
                % (_FRESHNESS_DAYS, self.freshness_days))

    # ---- 버전 -----------------------------------------------------------
    def canonical(self) -> str:
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False)

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.canonical().encode("utf-8")).hexdigest()

    @property
    def version(self) -> str:
        return "policy/%s" % self.sha256[:12]

    # ---- 변경 추적 -------------------------------------------------------
    def diff(self, other: "Policy") -> Dict[str, Tuple[object, object]]:
        a, b = asdict(self), asdict(other)
        return {k: (a[k], b[k]) for k in sorted(a) if a[k] != b[k]}

    def touched_evaluators(self, other: "Policy") -> Tuple[str, ...]:
        """바뀐 필드가 어느 평가자를 건드리는가 — 영향 범위를 좁히는 데 쓴다 (2C).

        메타데이터(작성자·승인자·근거)는 판정에 영향을 주지 않으므로 제외한다.
        """
        mapping = {
            "freshness_days": ("신선도",),
            "vendor_critical_cvss": ("벤더 Critical",),
            "max_hops": ("유효 경로", "중요 자산 도달", "외부 상위 Zone 도달"),
            "base_bucket": ("기본 버킷",),
            "hard_rule_floors": ("강제규칙 floor",),
            "lens_presets": ("정렬만",),
        }
        out = []
        for k in self.diff(other):
            if k in METADATA_FIELDS:
                continue
            out.extend(mapping.get(k, (k,)))
        return tuple(sorted(set(out)))

    def affects_verdicts(self, other: "Policy") -> bool:
        """판정을 바꿀 수 있는 변경인가. 메타데이터만 바뀌었으면 False."""
        return bool(set(self.diff(other)) - METADATA_FIELDS)


DEFAULT_POLICY = Policy()


def effective_freshness(policy: Policy, requested: Optional[int] = None) -> int:
    """판정에 쓸 신선도(일) — 명령줄에서 따로 주지 않았으면 승인된 정책의 값 (ADR-052 F14).

    따로 준 값은 정책보다 **짧을 때만** 받는다. 길게 주는 것은 정책의 선을 명령 한 줄로
    넘는 것이다 — 조용히 정책 값으로 깎지도 않는다(준 값과 다른 기준으로 판정하게 된다).
    """
    if requested is None:
        return policy.freshness_days
    if requested > policy.freshness_days:
        raise ValueError(
            "--freshness-days %d 은(는) 승인된 정책의 %d일보다 깁니다 — 신선도는 줄이기만 "
            "할 수 있습니다 (정책 %s)" % (requested, policy.freshness_days, policy.version))
    return requested


def load_policy(path) -> Policy:
    from .safeio import bounded_json_load
    data = bounded_json_load(path)
    if not isinstance(data, dict):
        raise ValueError("정책 파일은 JSON 객체여야 합니다: %s" % Path(path).name)
    known = {f for f in Policy.__dataclass_fields__}
    unknown = set(data) - known
    if unknown:
        raise ValueError("알 수 없는 정책 필드: %s" % ", ".join(sorted(unknown)))
    return Policy(**data)


def save_policy(policy: Policy, path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(asdict(policy), ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                 encoding="utf-8", newline="\n")
    return p


# --------------------------------------------------------------------------
# 승인과 롤백 — 번들과 같은 패턴
# --------------------------------------------------------------------------
def _root(data_dir) -> Path:
    return Path(data_dir) / "policy"


def read_current(data_dir) -> Optional[str]:
    p = _root(data_dir) / CURRENT_FILE
    if not p.exists():
        return None
    return p.read_text(encoding="utf-8").strip() or None


def approve(policy: Policy, data_dir) -> str:
    """정책을 승인해 활성화한다. 이전 버전은 지우지 않는다."""
    root = _root(data_dir)
    version_dir = root / policy.sha256[:12]
    version_dir.mkdir(parents=True, exist_ok=True)
    save_policy(policy, version_dir / "policy.json")

    tmp = root / (CURRENT_FILE + ".tmp")
    tmp.write_text(policy.sha256[:12] + "\n", encoding="utf-8", newline="\n")
    os.replace(tmp, root / CURRENT_FILE)
    return policy.version


def rollback(data_dir, to_id: str) -> bool:
    root = _root(data_dir)
    if not (root / to_id / "policy.json").exists():
        return False
    tmp = root / (CURRENT_FILE + ".tmp")
    tmp.write_text(to_id + "\n", encoding="utf-8", newline="\n")
    os.replace(tmp, root / CURRENT_FILE)
    return True


def active_policy(data_dir) -> Policy:
    cur = read_current(data_dir)
    if cur is None:
        return DEFAULT_POLICY
    p = _root(data_dir) / cur / "policy.json"
    if not p.exists():
        return DEFAULT_POLICY
    try:
        return load_policy(p)
    except ValueError as exc:
        # 검사가 생기기 전에 승인된 정책일 수 있다. **조용히 쓰지도, 조용히 기본값으로
        # 바꾸지도 않는다** — 어느 쪽이든 사람이 모르는 사이에 등급의 기준이 바뀐다.
        raise ValueError(
            "승인된 정책 %s 을(를) 쓸 수 없습니다: %s — `otai policy rollback` 으로 "
            "다른 정책을 고르거나 고친 정책을 다시 승인해 주세요" % (cur, exc)) from exc


# --------------------------------------------------------------------------
# 영향 미리보기 (FR-GOV-001)
# --------------------------------------------------------------------------
@dataclass
class PreviewRow:
    asset_id: str
    advisory_id: str
    status_a: str
    status_b: str
    bucket_a: str
    bucket_b: str

    @property
    def changed(self) -> bool:
        return self.status_a != self.status_b or self.bucket_a != self.bucket_b


@dataclass
class PreviewReport:
    policy_a: str
    policy_b: str
    touched: Tuple[str, ...]
    rows: List[PreviewRow]

    @property
    def changed(self) -> List[PreviewRow]:
        return [r for r in self.rows if r.changed]

    def summary(self) -> str:
        L = ["정책 %s → %s" % (self.policy_a, self.policy_b)]
        L.append("영향 평가자: %s" % (", ".join(self.touched) or "없음"))
        L.append("검사 %d건 · 변경 %d건" % (len(self.rows), len(self.changed)))
        for r in self.changed:
            L.append("  %-24s %-18s %s→%s  %s→%s"
                     % (r.asset_id, r.advisory_id, r.status_a, r.status_b,
                        r.bucket_a, r.bucket_b))
        if not self.changed:
            L.append("  판정이 뒤집히는 항목이 없습니다.")
        return "\n".join(L)


def preview(assets, advisories, policy_a: Policy, policy_b: Policy, *,
            as_of: str, kev=None, topology=None) -> PreviewReport:
    """같은 입력을 두 정책으로 돌려 뒤집히는 판정을 찾는다."""
    from .applicability import decide_applicability
    from .priority import evaluate_priority

    rows: List[PreviewRow] = []
    for asset in assets:
        for adv in advisories:
            da = decide_applicability(asset, adv, as_of=as_of,
                                      freshness_days=policy_a.freshness_days)
            db = decide_applicability(asset, adv, as_of=as_of,
                                      freshness_days=policy_b.freshness_days)
            ia = evaluate_priority(da, asset, kev=kev, topology=topology, policy=policy_a)
            ib = evaluate_priority(db, asset, kev=kev, topology=topology, policy=policy_b)
            rows.append(PreviewRow(asset.asset_id, adv.advisory_id,
                                   da.status, db.status, ia.bucket, ib.bucket))
    return PreviewReport(policy_a.version, policy_b.version,
                         policy_a.touched_evaluators(policy_b), rows)
