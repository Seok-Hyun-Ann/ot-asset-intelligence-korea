# -*- coding: utf-8 -*-
"""공격 경로 엔진 (SPEC 10장).

**단순 최단 경로가 아니다** (SPEC 10.1). 각 엣지의 전제조건을 **능력 상태 전이**로
평가한다. 탐색 상태는 `(노드, 보유 능력 집합)` 이며, 같은 노드라도 능력이 다르면
다른 상태다.

**ADR-014**: 경로의 모든 엣지가 observed 일 때만 도달성이 확정(TRUE)된다.
추론 엣지가 섞이면 경로는 존재하되 상태는 UNKNOWN 이다.

경로 확신도 = **가장 약한 핵심 엣지** × 증거 신선도 (SPEC 10.1).
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from datetime import date
from typing import Dict, FrozenSet, List, Optional, Sequence, Tuple

from .capability import CONTROL_WRITE, NETWORK, PHRASES, describe
from .logic import Tri
from .model import parse_ts
from .topology import INFERRED, OBSERVED, UNKNOWN, Edge, Node, Topology

MAX_HOPS = 5      # NFR-PERF-002 의 전제
MAX_PATHS = 500   # 경로 열거는 지수적이다 — 결정적으로 자른다 (R11 그래프 과밀)
#: 탐색 한도 둘. 시계를 읽지 않고 **센다** — 같은 입력이면 같은 자리에서 멈춘다. 걸리면 결과에
#: '다 못 봤다' 가 실리고, 그 결과로는 '경로 없음' 을 말하지 않는다 (ADR-052 F18).
MAX_STATES = 200_000     # `_closure` 가 따라가는 (노드, 능력) 상태 수
MAX_STEPS = 1_000_000    # 열거가 들여다보는 엣지 수
#: 목록에 실리는 길이 가장 짧은 길(같은 연결을 두 번 지나야 하는 길) 말고 따로 있는지 찾아볼 때의 홉 수 상한
#: (ADR-052 F47 — 알려진 결함 F30). 엣지 수가 이보다 적으면 엣지 수까지만 본다 — 같은 엣지를 두 번 지나지 않는 길은 엣지 수보다
#: 길 수 없으므로, 그때의 '없다' 는 끝까지 본 것이다.
SIMPLE_ROUTE_HOPS = 16

# 경로 상태 — 엣지 상태에서 파생된다
PATH_CONFIRMED = "confirmed"    # 모든 엣지 observed
PATH_INFERRED = "inferred"      # inferred 가 섞임
PATH_UNKNOWN = "unknown"        # unknown 엣지가 섞임

PATH_PHRASES = {
    PATH_CONFIRMED: "확인된 경로",
    PATH_INFERRED: "추론 경로",
    PATH_UNKNOWN: "정보 부족 경로",
}


@dataclass(frozen=True)
class Hop:
    edge: Edge
    caps_after: FrozenSet[str]

    def describe(self) -> str:
        return "%s --%s--> %s  [%s]  능력: %s" % (
            self.edge.src, self.edge.label, self.edge.dst,
            self.edge.status, describe(self.caps_after),
        )


@dataclass(frozen=True)
class AttackPath:
    entry: str
    target: str
    hops: Tuple[Hop, ...]
    status: str
    confidence: float
    weakest: Optional[Edge]

    @property
    def edge_keys(self) -> Tuple[str, ...]:
        return tuple(h.edge.key for h in self.hops)

    @property
    def nodes(self) -> Tuple[str, ...]:
        return (self.entry,) + tuple(h.edge.dst for h in self.hops)

    @property
    def is_confirmed(self) -> bool:
        return self.status == PATH_CONFIRMED

    @property
    def caps(self) -> FrozenSet[str]:
        """이 경로 끝에서 가진 능력. 0홉 경로(표적이 곧 진입점)는 출발할 때의 것뿐이다."""
        return self.hops[-1].caps_after if self.hops else _START_CAPS

    @property
    def loops_back(self) -> bool:
        """표적이 곧 진입점일 때, 그 노드에서 **나갔다가 되돌아오는** 경로인가 (ADR-052 F47).

        다른 진입점에서 오는 경로가 아니다 — 공격자는 이미 이 노드에 서 있다. 그래도 목록에 싣는다:
        되돌아오는 길에서 얻은 능력(예: 제어 쓰기)은 0홉 경로에 없는 것이고, 그것이 판정을 가른다.
        """
        return bool(self.hops) and self.entry == self.target


#: 진입점에 선 공격자가 가진 능력 — 네트워크 도달뿐이다
_START_CAPS = frozenset({NETWORK})

#: 0홉 경로를 사람에게 보일 때의 말 (`paths` · `render`)
ZERO_HOP_PHRASE = "이 노드가 진입점으로 선언돼 있습니다 — 지나야 할 연결이 없습니다 (0홉)"
#: 진입점에 놓인 표적에서 나갔다가 되돌아오는 경로(`AttackPath.loops_back`)를 사람에게 보일 때의 말 (`paths`)
LOOP_PHRASE = "이 노드(진입점)에서 나갔다가 되돌아오는 경로입니다 — 다른 진입점에서 오는 경로가 아닙니다"
#: 진입점에 놓인 표적의 차단 후보 아래에 붙이는 말 (`paths` · `render`) — 0홉 경로는 어떤 엣지도 지나지 않는다
ENTRY_BLOCK_PHRASE = "이 노드는 진입점입니다 — 어느 연결을 끊어도 0홉 경로는 남습니다 (남는 경로가 0 이 되지 않습니다)"


def _freshness(edge: Edge, as_of_date: Optional[date]) -> float:
    """증거가 오래될수록 확신도를 깎는다 (SPEC 10.1)."""
    obs = parse_ts(edge.evidence.get("observed_at"))
    if obs is None or as_of_date is None:
        return 0.5
    days = (as_of_date - obs).days
    if days <= 30:
        return 1.0
    if days <= 90:
        return 0.9
    if days <= 365:
        return 0.7
    return 0.4


def _path_status(edges: Sequence[Edge]) -> str:
    if any(e.status == UNKNOWN for e in edges):
        return PATH_UNKNOWN
    if any(e.status == INFERRED for e in edges):
        return PATH_INFERRED
    return PATH_CONFIRMED


def _score(edges: Sequence[Edge], as_of_date) -> Tuple[float, Optional[Edge]]:
    """가장 약한 핵심 엣지가 경로 확신도를 결정한다."""
    worst, worst_edge = 1.0, None
    for e in edges:
        base = float(e.evidence.get("confidence", 0.0) or 0.0)
        val = base * _freshness(e, as_of_date)
        if val <= worst:
            worst, worst_edge = val, e
    return round(worst, 4), worst_edge


class PathList(tuple):
    """`find_paths` 의 결과 — 경로 목록과, **그 목록이 어디서 잘렸는지** (ADR-052 F18).

    `tuple` 이라서 `len()` · 순회 · 자르기는 그대로다. 잘림을 목록 옆에 싣는 까닭:
    목록이 비었다는 것만으로는 '경로가 없다' 를 말할 수 없기 때문이다. 홉 수 상한 ·
    `MAX_PATHS` · 작업량 한도 가운데 무엇이 탐색을 끊었는지 받는 쪽이 알아야 한다.
    """
    #: 열거를 다 하지 못했다 (`MAX_PATHS` · `MAX_STEPS` · 조기 종료) — 개수는 'N개 **이상**' 이다
    truncated: bool = False
    #: 닿는 진입점을 다 찾았다 (`MAX_STATES` 에 걸리지 않았다)
    closure_complete: bool = True
    max_hops: int = MAX_HOPS
    #: (진입점, 최소 홉 수) — **홉 수 상한 없이** 표적에 닿는 진입점 전부. 비어 있고
    #: `closure_complete` 일 때만 '경로 없음' 이다.
    reach: Tuple[Tuple[str, int], ...] = ()

    @property
    def shortest(self) -> Optional[int]:
        """상한 없이 본 가장 짧은 길의 홉 수. 닿지 않으면 None."""
        return min((h for _, h in self.reach), default=None)

    @property
    def unlisted(self) -> Tuple[Tuple[str, int], ...]:
        """표적에 닿지만 **목록에는 경로가 하나도 없는** 진입점 (진입점, 최소 홉 수).

        홉 수 상한을 넘는 길만 있거나, 같은 연결을 두 번 지나야 하는 길이다.
        열거가 잘렸으면(`truncated`) 아직 보지 않은 진입점도 여기 든다.
        """
        listed = {p.entry for p in self}
        return tuple((e, h) for e, h in self.reach if e not in listed)

    @property
    def exhaustive(self) -> bool:
        """아무것도 탐색을 끊지 않았다 — 목록이 곧 전부다 (목록에 없는 진입점의 길도 없다)."""
        return not self.truncated and self.closure_complete and not self.unlisted


def _path_list(paths, truncated, closure_complete, max_hops, reach) -> PathList:
    out = PathList(paths)
    out.truncated = truncated
    out.closure_complete = closure_complete
    out.max_hops = max_hops
    out.reach = tuple(reach)
    return out


def _moves(topo: Topology, node_id: str, caps: FrozenSet[str], observed_only: bool,
           skip_key: Optional[str]):
    """이 상태에서 지날 수 있는 엣지와 지난 뒤의 능력. 엣지는 key 순이다 (인덱스가 정렬해 둔다)."""
    for edge in topo.out_edges(node_id):
        if observed_only and edge.status != OBSERVED:
            continue
        # 전제조건: 요구 능력을 이미 갖고 있어야 지나갈 수 있다
        if edge.requires and not caps.issuperset(edge.requires):
            continue
        if skip_key is not None and edge.key == skip_key:
            continue
        if not edge.grants or caps.issuperset(edge.grants):
            yield edge, caps
        else:
            yield edge, caps | frozenset(edge.grants)


def _closure(topo: Topology, target_id: str, entry_ids: Sequence[str], observed_only: bool = False,
             require_capability: Optional[str] = None, skip_key: Optional[str] = None):
    """**홉 수 상한 없이** 상태 `(노드, 능력)` 을 끝까지 따라간다.

    돌려주는 것: (상태 → 표적까지 남은 최소 홉 수, 진입점별 최소 홉 수, 다 봤는가).

    '경로 없음' 을 말해도 되는지는 이것이 정한다 (ADR-052 F18). 같은 엣지를 다시 지나는 길도
    세므로 `find_paths` 가 열거하는 경로보다 **넓다** — 여기서 닿지 않으면 어떤 경로도 없다.
    남은 홉 수는 열거의 가지치기에도 쓴다: 남은 홉으로 표적에 닿을 수 없는 가지는 들어가지 않는다.
    상태 수가 `MAX_STATES` 를 넘으면 멈추고 '다 못 봤다' 고 돌려준다.
    """
    starts = [(e, _START_CAPS) for e in entry_ids]
    seen = set(starts)
    queue = deque(starts)
    rev: Dict[tuple, list] = {}
    complete = True
    while queue:
        state = queue.popleft()
        for edge, caps in _moves(topo, state[0], state[1], observed_only, skip_key):
            nxt = (edge.dst, caps)
            rev.setdefault(nxt, []).append(state)
            if nxt not in seen:
                if len(seen) >= MAX_STATES:
                    complete = False
                    continue
                seen.add(nxt)
                queue.append(nxt)

    # 표적에 **도착한** 상태에서 거꾸로 — 각 상태에서 표적까지 남은 최소 홉 수
    dist = {s: 0 for s in rev
            if s[0] == target_id and (require_capability is None or require_capability in s[1])}
    queue = deque(dist)
    while queue:
        state = queue.popleft()
        for prev in rev.get(state, ()):
            if prev not in dist:
                dist[prev] = dist[state] + 1
                queue.append(prev)

    # 출발 상태의 값은 '첫 홉 + 그다음 상태의 값' 으로 센다. 다만 진입점이 곧 표적이면 이미 닿아 있다
    # — 0홉이다 (ADR-052 F21). 요구 능력이 있으면 출발할 때의 능력(네트워크)으로 충족될 때만이다.
    reach = []
    for entry in entry_ids:
        best = None
        if entry == target_id and (require_capability is None or require_capability in _START_CAPS):
            reach.append((entry, 0))
            continue
        for edge, caps in _moves(topo, entry, _START_CAPS, observed_only, skip_key):
            left = dist.get((edge.dst, caps))
            if left is not None and (best is None or left + 1 < best):
                best = left + 1
        if best is not None:
            reach.append((entry, best))
    return dist, tuple(reach), complete


def _search(
    topo: Topology,
    target_id: str,
    as_of_date,
    max_hops: int,
    entry_ids: Sequence[str],
    max_paths: int,
    stop_on_confirmed: bool = False,
    observed_only: bool = False,
    require_capability: Optional[str] = None,
    stop_on_first: bool = False,
    closure=None,
    through_target: bool = False,
) -> PathList:
    """홉 수 안의 경로를 **빠짐없이** 열거한다 — 같은 엣지를 두 번 지나지 않는 모든 길 (ADR-052 F18).

    전에는 한 번 지난 `(노드, 능력)` 상태를 다시 들어가지 않았다. 그 상태에 먼 갈래로 먼저 닿으면
    홉이 모자라 거기서 끊기고, 가까운 갈래는 '이미 본 상태' 라 버려졌다 — 4홉 경로가 있는데 0개.
    지금은 상태를 다시 들어가되, 남은 홉으로 표적에 닿을 수 없는 가지만 `_closure` 의 값으로 친다.

    경로는 **표적에 처음 닿는 데서 끝난다** — 표적을 지나 더 가지 않는다. `through_target=True` 는 표적을
    지나갔다가 되돌아오는 길까지 따라간다. 그 길은 목록에 싣지 않는다: 요구 능력을 얻는 가장 짧은 길이 왜
    목록에 없는지 가릴 때만 쓴다 (`_longer_route` · ADR-052 F47).
    """
    # `closure` 는 같은 (토폴로지 · 표적 · 진입점 · 조건) 으로 이미 계산한 값을 다시 쓸 때만 넘긴다
    dist, reach, complete = closure or _closure(topo, target_id, entry_ids, observed_only,
                                                require_capability)
    results: List[AttackPath] = []
    truncated = False
    steps = 0
    keys: Dict[int, str] = {}       # id(edge) → key. key 는 부를 때마다 문자열을 만든다 — 한 번만 만든다

    # 표적이 곧 진입점이면 **0홉 경로**가 하나 있다 (ADR-052 F21). 엣지가 없으니 끊을 것도,
    # 추론이 섞일 것도 없다 — 진입점 선언 자체가 근거다. 공격자가 이미 서 있는 자리를
    # '닿는 경로가 없다' 고 하지 않는다. **진입점을 도는 것보다 먼저** 싣는다 (ADR-052 F47): 이름이 앞선
    # 다른 진입점의 열거가 `max_paths` · `MAX_STEPS` 를 다 쓰면 이 경로가 목록에서 빠졌다.
    if target_id in entry_ids and (require_capability is None or require_capability in _START_CAPS):
        if max_paths < 1:
            truncated = True
        else:
            results.append(AttackPath(entry=target_id, target=target_id, hops=(),
                                      status=PATH_CONFIRMED, confidence=1.0, weakest=None))
            if stop_on_first or stop_on_confirmed:
                truncated = True

    for entry_id in entry_ids:
        if truncated:
            break
        stack: List[Tuple[str, FrozenSet[str], Tuple[Hop, ...]]] = [(entry_id, _START_CAPS, ())]
        while stack and not truncated:
            node_id, caps, hops = stack.pop()
            if len(hops) >= max_hops:
                continue
            used = {keys[id(h.edge)] for h in hops}
            for edge, new_caps in _moves(topo, node_id, caps, observed_only, None):
                steps += 1
                if steps > MAX_STEPS:
                    truncated = True
                    break
                key = keys.get(id(edge))
                if key is None:
                    key = keys[id(edge)] = edge.key
                if key in used:
                    continue  # 같은 엣지 재사용 금지 (순환 방지)
                if complete:
                    # 남은 홉으로 표적에 닿을 수 없으면 들어가지 않는다. 이 값은 엣지 재사용까지
                    # 허용하고 센 것이라 실제보다 작거나 같다 — 있는 경로를 치지 않는다.
                    left = dist.get((edge.dst, new_caps))
                    if left is None or len(hops) + 1 + left > max_hops:
                        continue
                if edge.dst == target_id and (require_capability is None or require_capability in new_caps):
                    if len(results) >= max_paths:
                        truncated = True    # 하나 더 있다는 것을 **본 뒤에** 잘렸다고 한다
                        break
                    new_hops = hops + (Hop(edge, new_caps),)
                    edges = [h.edge for h in new_hops]
                    conf, weakest = _score(edges, as_of_date)
                    status = _path_status(edges)
                    results.append(
                        AttackPath(
                            entry=entry_id,
                            target=target_id,
                            hops=new_hops,
                            status=status,
                            confidence=conf,
                            weakest=weakest,
                        )
                    )
                    if stop_on_first or (stop_on_confirmed and status == PATH_CONFIRMED):
                        truncated = True    # 일부러 멈췄다 — 목록은 전부가 아니다
                        break
                if edge.dst == target_id and not through_target:
                    continue                # 경로는 표적에 처음 닿는 데서 끝난다
                stack.append((edge.dst, new_caps, hops + (Hop(edge, new_caps),)))

    # 결정적 정렬: 확인된 경로 우선, 짧은 것 우선, 확신도 높은 것 우선
    order = {PATH_CONFIRMED: 0, PATH_INFERRED: 1, PATH_UNKNOWN: 2}
    results.sort(key=lambda p: (order[p.status], len(p.hops), -p.confidence, p.edge_keys))
    out = _path_list(results, truncated, complete, max_hops, reach)
    out._closure = (dist, reach, complete)
    return out


def _entry_ids(topo: Topology, entry_ids: Optional[Sequence[str]]) -> List[str]:
    return sorted(entry_ids) if entry_ids else [n.node_id for n in topo.entry_points]


def find_paths(
    topo: Topology,
    target_id: str,
    as_of: Optional[str] = None,
    max_hops: int = MAX_HOPS,
    entry_ids: Optional[Sequence[str]] = None,
    max_paths: Optional[int] = None,
    stop_on_confirmed: bool = False,
    observed_only: bool = False,
) -> PathList:
    """진입점에서 target 까지의 공격 경로를 능력 상태 전이로 탐색한다.

    돌려주는 것은 `max_hops` 안의, 같은 엣지를 두 번 지나지 않는 경로 **전부**다(`max_paths` 까지).
    표적이 곧 진입점이면 엣지가 없는 **0홉 경로**가 그 가운데 하나다 (ADR-052 F21).
    목록이 어디서 잘렸는지는 결과에 실려 있다 (`PathList.truncated` · `.unlisted` · `.exhaustive`) —
    **빈 목록을 '경로 없음' 으로 읽지 않는다.** 그 판정은 `evaluate_reachability` 가 한다.

    `stop_on_confirmed=True` 면 확인 경로를 하나 찾는 즉시 멈춘다 — 도달성
    판정에는 존재 여부만 필요하고 전수 열거는 필요 없다.
    `observed_only=True` 면 관측 엣지만 지난다 — 나오는 경로는 전부 확인된 경로다.
    """
    as_of_date = parse_ts(as_of) if as_of else None
    for e in entry_ids or ():
        topo.nodes[e]       # 없는 진입점은 전처럼 KeyError
    return _search(topo, target_id, as_of_date, max_hops, _entry_ids(topo, entry_ids),
                   MAX_PATHS if max_paths is None else max_paths,
                   stop_on_confirmed=stop_on_confirmed, observed_only=observed_only)


def hop_limit_note(paths: Sequence[AttackPath]) -> Optional[str]:
    """경로 목록이 **몇 홉까지 본 것인지** 한 문장으로 (`paths` · `render` 가 목록 머리에 늘 싣는다, ADR-052 O13).

    `search_note` 는 경로가 하나도 없는 진입점과 잘린 열거만 말한다. 진입점마다 홉 수 안의 경로가
    하나씩 있으면 조용하다 — 그래도 더 긴 경로는 목록에 없다(참조 토폴로지의 cell-press: 5홉에
    2개 · 8홉에 10개). '더 긴 경로가 있을 때만' 적지 않고 **늘** 적는다: 더 긴 경로가 있는지 알려면
    홉 수를 끝없이 늘려 가며 다시 열거해야 하고 그 열거에도 한도가 있어, 조용하다는 것이 '더 없다'
    를 뜻하지 못한다. 목록의 범위는 값 하나로 언제나 참이다.

    그 홉 수가 **어디서 왔는지는 말하지 않는다** (ADR-052 F48). 목록은 자기가 몇 홉까지 본 것인지만 안다 —
    `paths` · `render` 명령은 승인된 정책의 값을 넘기지만 `scripts/demo.py` 는 엔진의 기본값으로 찾는다.
    전에는 어느 쪽이든 "(정책의 max_hops)" 라고 적었다.
    """
    if not isinstance(paths, PathList):
        return None
    return ("이 목록은 %d홉까지의 경로입니다 (max_hops) — 더 긴 경로가 있어도 여기에는 싣지 않습니다"
            % paths.max_hops)


def search_note(paths: Sequence[AttackPath]) -> Optional[str]:
    """경로 목록이 **전부가 아닐 때** 그 사실을 한 문장으로. 전부면 None.

    `paths` · `render` · 웹의 공격 경로가 목록 옆에 이 문장을 싣는다. 안 실으면 '경로 0개' 가
    '경로 없음' 으로, '500개' 가 '500개뿐' 으로 읽힌다 (ADR-052 F18).
    """
    if not isinstance(paths, PathList):
        return None
    notes = []
    if paths.truncated:
        notes.append("경로가 %d개 **이상**입니다 — 열거를 여기서 멈췄습니다 (전부가 아닙니다)" % len(paths))
    if not paths.closure_complete:
        notes.append("탐색을 끝까지 하지 못했습니다 — 여기 없는 경로가 있을 수 있습니다")
    elif not paths.truncated and paths.unlisted:
        far = [(e, h) for e, h in paths.unlisted if h > paths.max_hops]
        near = [e for e, h in paths.unlisted if h <= paths.max_hops]
        if far:
            # 그 길이 열거되는 길인지는 여기서 모른다 — '올리면 찾는다' 고 약속하지 않는다 (ADR-052 O11)
            notes.append("진입점 %s 에서는 %d홉 안에 경로가 없지만 **더 긴 길이 있습니다** (가장 짧은 것 %d홉) — "
                         "경로가 없다는 뜻이 아닙니다. 이 목록은 max_hops(%d홉)까지만 봅니다"
                         % (", ".join(e for e, _ in far), paths.max_hops, min(h for _, h in far),
                            paths.max_hops))
        if near:
            notes.append("진입점 %s 에서는 같은 연결을 두 번 지나야 닿습니다 — 그런 길은 경로 목록에 싣지 않습니다"
                         % ", ".join(near))
    return " · ".join(notes) if notes else None


# --------------------------------------------------------------------------
# 도달성 평가 — 슬라이스 2 의 P? 를 푸는 자리 (ADR-014)
# --------------------------------------------------------------------------
@dataclass
class Reachability:
    verdict: Tri
    confirmed_paths: Tuple[AttackPath, ...]
    unconfirmed_paths: Tuple[AttackPath, ...]
    blocking_edges: Tuple[Edge, ...]
    reason: str
    #: 판정의 까닭 — 기계가 읽는 값(`CAUSE_*`). 받는 쪽이 `reason` 문장을 뜯어 보지 않게 한다.
    cause: str = ""
    #: 경로 열거가 잘렸다 — `confirmed_paths` · `unconfirmed_paths` 는 전부가 아니다 (ADR-052 F18)
    truncated: bool = False
    #: 닿는 진입점을 다 찾았다. False 면 `reach` 도 전부가 아니다
    closure_complete: bool = True
    #: 홉 수 상한 **없이** 이 자산에 닿는 진입점 (진입점, 최소 홉 수)
    reach: Tuple[Tuple[str, int], ...] = ()
    max_hops: int = MAX_HOPS
    #: 홉 수 안의 경로로는 확정하지 못했는데(능력 근거 없음 · 모두 추론) **상한 없이 보면 확정할 길이
    #: 있을 때** 그 길의 최소 홉 수. 없으면 None (ADR-052 O13). 이름과 달리 `max_hops` 보다 **작거나 같을 수
    #: 있다**: 목록에 실리지 않는 길(`longer_listable=False`)은 홉 수 안에 있어도 목록에 없다.
    longer_hops: Optional[int] = None
    #: 그 길이 `max_hops` 를 올리면 경로 목록에 실리는 길인가. False 면 까닭은 `longer_why` 에 있다
    longer_listable: bool = False
    #: 그 길이 목록에 실리지 않는 까닭 (`LONGER_*`). 실리는 길이거나 그런 길이 없으면 빈 문자열 (ADR-052 F47)
    longer_why: str = ""
    #: 이 판정이 요구한 능력(`require_capability`). 요구하지 않았으면 None — '모름' 의 문장이 이 값으로 말한다 (ADR-052 F48)
    capability: Optional[str] = None


CAUSE_NO_TOPOLOGY = "no_topology"
CAUSE_NOT_IN_TOPOLOGY = "not_in_topology"
CAUSE_NO_ENTRY_POINT = "no_entry_point"
CAUSE_CONFIRMED = "confirmed_path"
CAUSE_ENTRY_POINT = "entry_point"          # 자산의 노드가 곧 진입점이다 (0홉)
CAUSE_UNCONFIRMED = "unconfirmed_path"
CAUSE_NO_CAPABILITY = "no_capability_evidence"
CAUSE_BEYOND_HOPS = "beyond_max_hops"      # 홉 수 안에는 없고 더 긴 길이 있다
CAUSE_UNLISTED = "unlisted_path"           # 같은 연결을 두 번 지나야 닿는다 — 목록에 싣지 않는 길
CAUSE_SEARCH_CUT = "search_cut"            # 탐색 한도에 걸려 끝까지 보지 못했다
CAUSE_EDGES_INCOMPLETE = "edges_incomplete"
CAUSE_NO_PATH = "no_path"

#: 확정할 수 있는 길(`Reachability.longer_hops`)이 **왜 경로 목록에 실리지 않는가** (ADR-052 F47)
LONGER_REUSE = "reuses_connection"          # 같은 연결을 두 번 지나야 한다
LONGER_THROUGH_TARGET = "through_target"    # 이 장비를 지나갔다가 되돌아온다 (목록의 경로는 처음 닿는 데서 끝난다)
LONGER_UNCHECKED = "unchecked"              # 탐색 한도에 걸려 가리지 못했다

#: 도달성이 '모름' 인 까닭을 **현업자의 말**로 (노출 찾기 · controls 가 쓴다, ADR-052 O11).
#: 까닭마다 문장이 다르다 — 전부 "일부 구간이 추론" 이라고 하면, 추론 구간이 하나도 없는 망에서
#: 사람은 없는 추론 구간을 찾으러 간다.
_WHY_UNKNOWN = {
    CAUSE_UNCONFIRMED: "일부 구간이 추론이라 확정할 수 없습니다",
    CAUSE_NO_CAPABILITY: "닿는 길은 있으나 그 길로 %(can)s 근거가 없습니다",
    CAUSE_NO_ENTRY_POINT: "망 구성도에 진입점이 적혀 있지 않습니다 — 닿지 않는다고 단정하지 않습니다",
    CAUSE_EDGES_INCOMPLETE: "망 구성도의 연결 목록이 전부가 아닙니다 — 닿는 길을 보지 못했을 뿐입니다",
    CAUSE_BEYOND_HOPS: "%(hops)d홉 안에서는 닿는 길을 찾지 못했지만 탐색이 거기서 끊겼습니다 — "
                       "더 긴 길이 있어 닿지 않는다고 단정하지 않습니다",
    CAUSE_UNLISTED: "같은 연결을 두 번 지나야 닿는 길이 있습니다 — 경로 목록에는 싣지 않는 길이지만 "
                    "닿지 않는다고 단정하지 않습니다",
    CAUSE_SEARCH_CUT: "경로 탐색을 끝까지 하지 못했습니다 — 닿지 않는다고 단정하지 않습니다",
    CAUSE_NOT_IN_TOPOLOGY: "이 장비가 망 구성도에 없습니다 — 닿지 않는다고 단정하지 않습니다",
    CAUSE_NO_TOPOLOGY: "망 구성도가 없습니다",
}


def _capability_words(r: "Reachability") -> Tuple[str, str]:
    """이 판정이 요구한 능력을 현업자의 말로: ('…다는'(근거가 없다), '…는'(길이 있다)) (ADR-052 F48).

    전에는 무엇을 요구했든 "제어 쓰기" 라고 했다. 노출 찾기 · H02 는 제어 쓰기를 요구하지만
    `evaluate_reachability` 는 어떤 능력이든 받는다.
    """
    cap = getattr(r, "capability", None)
    if cap == CONTROL_WRITE:
        return "제어 쓰기를 할 수 있다는", "제어 쓰기를 할 수 있는"
    if cap is None:
        return "요구한 능력을 얻는다는", "요구한 능력을 얻는"
    name = PHRASES.get(cap, cap)
    return "'%s' 능력을 얻는다는" % name, "'%s' 능력을 얻는" % name


def why_unknown(r: "Reachability") -> str:
    """'모름' 인 도달성의 까닭 한 문장(마침표 없음). 모르는 까닭 값이면 판정 이유를 그대로 돌려준다."""
    text = _WHY_UNKNOWN.get(r.cause)
    if not text:
        return r.reason
    text = text % {"hops": r.max_hops, "can": _capability_words(r)[0]}
    more = longer_words(r)
    return "%s — 다만 %s" % (text, more) if more else text


def longer_words(r: "Reachability") -> str:
    """홉 수 밖에 **이 '모름' 을 풀 수도 있는** 길이 있을 때 그것을 현업자의 말로 (마침표 없음). 없으면 빈 문자열.

    그 길이 있으면 그것이 다음 할 일이다 — 노출 찾기 · controls 가 '모름' 의 까닭 뒤에 붙인다 (ADR-052 O13).
    무엇이 있는지만 말한다: 추론 때문에 모르는 것이면 '모든 구간이 확인된 길', 능력 근거가 없어 모르는
    것이면 '제어 쓰기를 할 수 있는 길'(요구한 능력에 따라 다르다) 이다. 뒤의 것은 그 길의 구간이 전부 확인된 것인지까지는 보지 않았다.
    목록에 실리지 않는 길이면 **확인한 까닭만** 말하고(`longer_why`), 찾아보지 않은 것은 찾지 않았다고 말한다.
    """
    longer = getattr(r, "longer_hops", None)
    if longer is None:
        return ""
    what = "모든 구간이 확인된" if r.cause == CAUSE_UNCONFIRMED else _capability_words(r)[1]
    if getattr(r, "longer_listable", False):
        return ("%d홉 안에서만 본 것이고, %s 더 긴 길이 있습니다 (가장 짧은 것 %d홉 · 정책의 "
                "max_hops 를 %d 이상으로 올리면 그 길까지 봅니다)" % (r.max_hops, what, longer, longer))
    why = getattr(r, "longer_why", "") or LONGER_REUSE
    if why == LONGER_THROUGH_TARGET:
        return ("%s 길이 있지만 가장 짧은 것(%d홉)은 이 장비를 지나갔다가 되돌아오는 길입니다 — 그런 길은 경로 "
                "목록에 싣지 않아 확인하지 못합니다. 이 장비를 지나치지 않는 더 긴 길이 있는지는 찾지 않았습니다"
                % (what, longer))
    if why == LONGER_UNCHECKED:
        return ("%s 길이 있지만(찾은 것 %d홉) 그 길이 경로 목록에 실리는 길인지는 탐색 한도에 걸려 확인하지 "
                "못했습니다" % (what, longer))
    return ("%s 길이 있지만 가장 짧은 것(%d홉)은 같은 연결을 두 번 지나야 합니다 — 그런 길은 경로 목록에 "
            "싣지 않아 확인하지 못합니다. 같은 연결을 두 번 지나지 않는 더 긴 길이 있는지는 찾지 않았습니다"
            % (what, longer))


def _longer_route(topo: Topology, target_id: str, as_of_date, max_hops: int, entries: Sequence[str],
                  observed_only: bool, require_capability: Optional[str]):
    """홉 수 안의 경로로는 확정하지 못했을 때: **상한 없이 보면 확정할 길이 있는가** (ADR-052 O13).

    돌려주는 것: (이유 끝에 붙일 말, 그 길의 최소 홉 수 또는 None, `max_hops` 를 올리면 목록에 실리는가,
    실리지 않는 까닭 `LONGER_*`).

    홉 수만으로는 '그 길이 능력을 주는가 · 관측 엣지만인가' 를 알 수 없다. 그래서 조건을 걸고
    (`require_capability` · `observed_only`) 끝까지 따라가 본다 — 조건에 맞는 길이 없으면 아무 말도
    붙이지 않는다(더 긴 길이 있어도 판정을 바꾸지 못하는 길은 다음 할 일이 아니다). '올리면
    그 길까지 본다' 는 말은 F18 처럼 확인하고 한다: 그 홉 수로 실제 열거되는 경로가 있는가.
    **'확정된다' 고 약속하는 것은 관측 엣지만으로 찾았을 때뿐이다** — 능력만 걸고 찾은 길은 추론
    구간을 지날 수 있어, 올린 뒤에도 '모름'(추론)일 수 있다.

    **목록에 없는 까닭도 확인한 것만 말한다** (ADR-052 F47). 끝까지 따라간 값(`_closure`)에는 있는데 목록에
    없는 길은 둘이다: 같은 연결을 두 번 지나는 길, 그리고 이 장비를 지나갔다가 되돌아오는 길(목록의 경로는
    표적에 처음 닿는 데서 끝난다 — 능력을 요구할 때만 생긴다: E→T 는 네트워크만, T→X→T 가 제어 쓰기를 준다).
    어느 쪽인지는 표적을 지나가도 되는 열거로 가린다. 탐색 한도에 걸려 가리지 못했으면 그렇다고 말한다.
    """
    kind = ("관측 엣지만으로 %s 능력을 얻고 닿는" % require_capability if observed_only and require_capability
            else "관측 엣지만으로 닿는" if observed_only
            else "%s 능력을 얻고 닿는" % require_capability)
    closure = _closure(topo, target_id, entries, observed_only, require_capability)
    _, reach, complete = closure
    if not reach:
        if complete:
            return "", None, False, ""
        return (" · %d홉 밖에 %s 더 긴 길이 있는지는 탐색 한도에 걸려 끝까지 보지 못했습니다" % (max_hops, kind),
                None, False, "")
    shortest = min(h for _, h in reach)
    if not complete:
        # 끝까지 따라가지 못했다 — 찾은 길이 가장 짧은 것인지 모른다. 있다는 것만 말한다.
        return (" · 홉 수 상한 없이 따라가면 %s 길이 있습니다 (찾은 것 %d홉). 다만 탐색 한도에 걸려 끝까지 보지 "
                "못했습니다 — 그 길이 경로 목록에 실리는 길인지는 확인하지 못했습니다" % (kind, shortest),
                shortest, False, LONGER_UNCHECKED)
    if shortest > max_hops:
        follows = _search(topo, target_id, as_of_date, shortest, entries, 1, observed_only=observed_only,
                          require_capability=require_capability, stop_on_first=True, closure=closure)
        if follows:
            then = ("그 길이 확인된 경로로 잡힙니다" if observed_only
                    else "그 길까지 봅니다 (그 길의 구간이 모두 확인된 것인지는 그때 봅니다)")
            return (" · 다만 이것은 %d홉 안의 경로만 본 것입니다 — 홉 수 상한 없이 따라가면 %s **더 긴 길이 "
                    "있습니다** (가장 짧은 것 %d홉). 정책의 max_hops 를 %d 이상으로 올리면 %s"
                    % (max_hops, kind, shortest, shortest, then)), shortest, True, ""
        if follows.truncated:
            # 그 홉 수로 열거해 보다가 한도에 걸렸다 — 실리는 길인지 아닌지 모른다 ('두 번 지나야 한다' 고 하지 않는다)
            return (" · 홉 수 상한 없이 따라가면 %s **더 긴 길이 있습니다** (가장 짧은 것 %d홉). 다만 그 길이 경로 "
                    "목록에 실리는 길인지는 탐색 한도에 걸려 확인하지 못했습니다" % (kind, shortest),
                    shortest, False, LONGER_UNCHECKED)
    # 가장 짧은 길이 목록에 없다(홉 수 안인데 목록에 없거나, 그 홉 수로 올려도 열거되지 않는다). 능력을 요구하지
    # 않으면 같은 연결을 두 번 지나야 하는 길이다 — 표적을 지나 되돌아오는 길은 표적에 처음 닿은 데서 이미 끝난
    # 더 짧은 길이 있어 가장 짧은 길이 될 수 없다. 능력을 요구하면 둘 중 어느 쪽인지 가려야 한다.
    why = LONGER_REUSE
    if require_capability is not None:
        via = _search(topo, target_id, as_of_date, shortest, entries, 1, observed_only=observed_only,
                      require_capability=require_capability, stop_on_first=True, closure=closure,
                      through_target=True)
        why = LONGER_THROUGH_TARGET if via else LONGER_UNCHECKED if via.truncated else LONGER_REUSE
    if why == LONGER_THROUGH_TARGET:
        return (" · 홉 수 상한 없이 따라가면 %s 길이 있으나, 가장 짧은 것(%d홉)은 이 장비를 지나갔다가 되돌아오는 "
                "길입니다 — 그런 길은 경로 목록에 싣지 않습니다(목록의 경로는 이 장비에 처음 닿는 데서 끝납니다). "
                "이 장비를 지나치지 않는 더 긴 길이 있는지는 여기서 찾지 않았습니다" % (kind, shortest),
                shortest, False, why)
    if why == LONGER_UNCHECKED:
        return (" · 홉 수 상한 없이 따라가면 %s 길이 있으나(가장 짧은 것 %d홉) 그 길은 경로 목록에 없습니다 — 같은 "
                "연결을 두 번 지나는 길인지 이 장비를 지나갔다가 되돌아오는 길인지는 탐색 한도에 걸려 가리지 "
                "못했습니다" % (kind, shortest), shortest, False, why)
    # 두 번 지나지 않는 **더 긴** 길은 여기서 찾지 않았다. 그런 길이 따로 있을 수 있으므로 '올려도 확인되지
    # 않는다' 고 하지 않는다 — 5홉짜리 재사용 길 옆에 7홉짜리 길이 있으면 7홉에서 '예' 다.
    return (" · 홉 수 상한 없이 따라가면 %s 길이 있으나, 가장 짧은 것(%d홉)은 같은 연결을 두 번 지나야 합니다 — "
            "그런 길은 경로 목록에 싣지 않습니다. 같은 연결을 두 번 지나지 않는 더 긴 길이 있는지는 여기서 찾지 "
            "않았습니다" % (kind, shortest)), shortest, False, why


def _beyond_the_list(topo: Topology, target_id: str, as_of_date, max_hops: int, entries: Sequence[str],
                     found: PathList) -> Tuple[str, str]:
    """홉 수 안의 경로는 0개인데 **끝까지 따라가면 닿는다** — 그 까닭(`CAUSE_*`)과 이유 문장.

    부르는 쪽이 보장한다: 열거는 잘리지 않았고 `_closure` 는 끝까지 갔고 `found.reach` 가 비어 있지 않다.
    문장은 **확인한 것만** 말한다 (ADR-052 O11 · F30 · F47):

    1. 가장 짧은 길이 홉 수 밖이면 그 홉 수로 열거해 본다. 실리면 '올리면 따라간다'(`beyond_max_hops`).
       그 열거가 한도에 걸리면 실리는 길인지 모른다(`search_cut`) — '두 번 지나야 한다' 고 하지 않는다.
    2. 실리지 않으면 가장 짧은 길은 같은 연결을 두 번 지나야 하는 길이다(여기는 능력을 요구하지 않고 본
       자리라 표적을 지나 되돌아오는 길은 가장 짧은 길이 될 수 없다). 그렇다고 '올려도 확인되지 않는다' 가
       되지는 않는다 — 두 번 지나지 않는 **더 긴** 길이 따로 있을 수 있다(F30). 그래서 찾아본다
       (`SIMPLE_ROUTE_HOPS` 홉 또는 엣지 수까지). 있으면 그 길의 홉 수를 말하고, 엣지 수까지 보고도 없을 때만
       '올려도 확인되지 않는다' 고 한다. 그 사이는 '몇 홉까지 찾아도 없다 — 더 긴 길은 찾지 않았다' 다.
    """
    shortest = found.shortest
    if shortest > max_hops:
        # '올리면 따라간다' 는 말은 확인하고 한다: 그 홉 수로 실제 열거되는 경로가 있는가.
        follows = _search(topo, target_id, as_of_date, shortest, entries, 1,
                          stop_on_first=True, closure=found._closure)
        if follows:
            return CAUSE_BEYOND_HOPS, (
                "%d홉 안에는 경로가 없지만 **더 긴 경로가 있습니다** (가장 짧은 것 %d홉) — "
                "경로가 없다는 뜻이 아닙니다. 정책의 max_hops 를 %d 이상으로 올리면 그 경로를 "
                "따라가 확인합니다" % (max_hops, shortest, shortest))
        if follows.truncated:
            return CAUSE_SEARCH_CUT, (
                "%d홉 안에는 경로가 없지만 **더 긴 길이 있습니다** (가장 짧은 것 %d홉) — 경로가 없다는 뜻이 "
                "아닙니다. 다만 그 길이 경로 목록에 실리는 길인지는 탐색 한도에 걸려 끝까지 보지 못했습니다"
                % (max_hops, shortest))
    head = ("같은 연결을 두 번 지나야 닿는 길이 있습니다 (%d홉) — 그런 길은 경로 목록에 싣지 "
            "않지만, 닿지 않는다는 뜻이 아닙니다" % shortest)
    searched = max(max_hops, shortest)      # 여기까지는 두 번 지나지 않는 길이 없다는 것을 열거가 봤다
    limit = min(len(topo.edges), max(SIMPLE_ROUTE_HOPS, searched))
    if limit > searched:
        simple = _search(topo, target_id, as_of_date, limit, entries, 1,
                         stop_on_first=True, closure=found._closure)
        if simple:
            hops = len(simple[0].hops)
            return CAUSE_BEYOND_HOPS, (
                "%d홉 안에는 경로가 없지만 **더 긴 경로가 있습니다** (찾은 것 %d홉 — 더 짧은 것이 있을 수 "
                "있습니다) — 경로가 없다는 뜻이 아닙니다. 정책의 max_hops 를 %d 이상으로 올리면 그 경로를 "
                "따라가 확인합니다. 더 짧은 길(%d홉)도 있으나 같은 연결을 두 번 지나야 해서 경로 목록에 싣지 "
                "않습니다" % (max_hops, hops, hops, shortest))
        if simple.truncated:
            return CAUSE_UNLISTED, (
                "%s. 같은 연결을 두 번 지나지 않는 더 긴 길이 있는지는 탐색 한도에 걸려 끝까지 보지 못했습니다" % head)
        searched = limit
    if searched >= len(topo.edges):
        # 같은 엣지를 두 번 지나지 않는 길은 엣지 수보다 길 수 없다 — 끝까지 본 것이다 (ADR-052 O11)
        return CAUSE_UNLISTED, (
            "%s. 같은 연결을 두 번 지나지 않는 길은 없습니다 — 정책의 max_hops 를 올려도 이 길은 확인되지 "
            "않습니다" % head)
    return CAUSE_UNLISTED, (
        "%s. 같은 연결을 두 번 지나지 않는 길은 %d홉까지 찾아도 없습니다 — 그보다 긴 길이 있는지는 찾지 "
        "않았습니다" % (head, searched))


def evaluate_reachability(
    topo: Optional[Topology],
    asset_id: str,
    as_of: Optional[str] = None,
    require_capability: Optional[str] = None,
    max_hops: int = MAX_HOPS,
) -> Reachability:
    """자산이 진입점에서 도달 가능한가.

    ADR-014 의 반환 규칙:
      모든 엣지 observed 경로 있음                 → TRUE
      **자산의 노드가 곧 진입점** (0홉 경로)         → TRUE   ← ADR-052 F21
      경로는 있으나 inferred/unknown 섞임          → UNKNOWN (막는 엣지 지목)
      그래프에 자산이 있고 어떤 경로도 없음          → FALSE
      그래프에 자산이 아예 없음                     → UNKNOWN  ← false safe 방지
      **진입점이 선언되지 않음**                    → UNKNOWN  ← false safe 방지
      **경로는 있으나 요구 능력의 근거가 없음**       → UNKNOWN  ← false safe 방지
      **홉 수 안에는 없으나 더 긴 길이 있음**         → UNKNOWN  ← false safe 방지 (ADR-052 F18)
      **탐색이 한도에 걸려 끝까지 보지 못함**         → UNKNOWN  ← false safe 방지 (ADR-052 F18)

    `FALSE` 는 **아무것도 끊지 않은 탐색**에서만 나온다: 홉 수 상한 없이 끝까지 따라가도
    (`_closure`) 어느 진입점에서도 닿지 않을 때다. 홉 수는 '어디까지 열거하나' 이지 '어디부터
    없다고 하나' 가 아니다. 그래서 정책의 `max_hops` 를 올리면 '모름' 이 '확인' 으로 바뀔 **수 있다** —
    늘 그런 것은 아니다: 목록에 싣지 않는 길(같은 연결을 두 번 지나는 길 · 표적을 지나갔다가 되돌아오는
    길)로만 닿으면 올려도 '모름' 이고, 올린 뒤의 경로에 추론 구간이 있으면 역시 '모름' 이다. 어느 쪽인지는
    이유 문장이 확인한 만큼 말한다 (ADR-052 O11 · O13 · F47).

    뒤의 두 줄이 ADR-045 에서 더해졌다. 셋째 줄(FALSE)이 그 둘을 함께 삼키고 있었다 —
    캡처에서 만든 토폴로지는 **진입점이 0개**이고(`capture.py` 는 그 값을 모른다),
    `grants` 는 선택 필드다. 둘 다 '모른다' 인데 '닿지 않는다' 로 접혔다.
    """
    if topo is None:
        return Reachability(Tri.UNKNOWN, (), (), (), "토폴로지가 로드되지 않음",
                            cause=CAUSE_NO_TOPOLOGY)

    node = topo.node_for_asset(asset_id)
    if node is None:
        return Reachability(
            Tri.UNKNOWN, (), (), (),
            "이 자산이 토폴로지에 없습니다 — 도달 불가로 단정하지 않습니다",
            cause=CAUSE_NOT_IN_TOPOLOGY,
        )

    # 진입점을 모르면 '닿지 않는다' 가 아니라 '모른다' 다. 캡처에서 만든 토폴로지는
    # 진입점이 0개이고(패킷에 없다), 사람이 채우기 전까지 이 상태로 있다 (ADR-039).
    if not topo.entry_points:
        return Reachability(
            Tri.UNKNOWN, (), (), (),
            "토폴로지에 진입점이 선언되지 않았습니다 — 도달 불가로 단정하지 않습니다",
            cause=CAUSE_NO_ENTRY_POINT,
        )

    found = find_paths(topo, node.node_id, as_of=as_of, max_hops=max_hops)
    unfiltered = len(found)
    paths = tuple(found)
    if require_capability:
        paths = tuple(p for p in paths if require_capability in p.caps)

    confirmed = tuple(p for p in paths if p.is_confirmed)
    others = tuple(p for p in paths if not p.is_confirmed)
    as_of_date = parse_ts(as_of) if as_of else None
    entries = _entry_ids(topo, None)
    #: 받는 쪽이 '다 본 것인가' 를 알 수 있게 모든 답에 싣는다
    cut = dict(truncated=found.truncated, closure_complete=found.closure_complete,
               reach=found.reach, max_hops=max_hops, capability=require_capability)

    # 열거가 잘렸으면 목록에 확인 경로가 없다고 해서 확인 경로가 없는 것이 아니다. 관측 엣지만으로
    # (요구 능력이 있으면 그 능력으로) 닿는 경로가 하나라도 있는지 따로 찾는다 — 있으면 TRUE 다.
    confirmed_searched = True
    if not confirmed and found.truncated:
        probe = _search(topo, node.node_id, as_of_date, max_hops, entries, 1,
                        observed_only=True, require_capability=require_capability,
                        stop_on_first=True)
        confirmed = tuple(probe)
        confirmed_searched = bool(probe) or (probe.closure_complete and not probe.truncated)

    if any(not p.hops for p in confirmed):
        # 이 자산의 노드가 곧 진입점이다 (ADR-052 F21). 다른 경로가 있어도 이 사실을 먼저 말한다.
        more = len(confirmed) - 1
        loops = sum(1 for p in confirmed if p.loops_back)
        return Reachability(
            Tri.TRUE, confirmed, others, (),
            "이 자산의 노드가 진입점으로 선언돼 있습니다 — 공격자가 지나야 할 연결이 없습니다 (0홉)%s%s"
            % (" · 그 밖에 관측 엣지만으로 이루어진 경로 %d개%s"
               % (more, " 이상" if found.truncated else "") if more else "",
               # 다른 진입점에서 오는 경로가 아닌 것은 그렇다고 말한다 (ADR-052 F47)
               " (그 가운데 %d개는 이 노드에서 나갔다가 되돌아오는 경로입니다)" % loops if loops else ""),
            cause=CAUSE_ENTRY_POINT, **cut)
    if confirmed:
        if found.truncated:
            return Reachability(
                Tri.TRUE, confirmed, others, (),
                "관측 엣지만으로 이루어진 경로 %d개 이상 — 경로가 많아 %d개에서 열거를 멈췄습니다"
                % (len(confirmed), unfiltered),
                cause=CAUSE_CONFIRMED, **cut)
        return Reachability(
            Tri.TRUE, confirmed, others, (),
            "관측 엣지만으로 이루어진 경로 %d개" % len(confirmed),
            cause=CAUSE_CONFIRMED, **cut)
    if others:
        blocking = []
        for p in others:
            for h in p.hops:
                if h.edge.status != OBSERVED and h.edge not in blocking:
                    blocking.append(h.edge)
        if not found.truncated:
            # 홉 수 밖에 관측 엣지만으로 된 더 긴 길이 있으면 그것을 말한다 (ADR-052 O13)
            more, longer, listable, why = _longer_route(topo, node.node_id, as_of_date, max_hops, entries,
                                                        True, require_capability)
            return Reachability(
                Tri.UNKNOWN, (), others, tuple(blocking),
                "경로 %d개가 있으나 모두 추론·미상 엣지를 포함합니다 (추론은 확정으로 승격하지 않습니다)%s"
                % (len(others), more),
                cause=CAUSE_UNCONFIRMED, longer_hops=longer, longer_listable=listable, longer_why=why, **cut)
        if confirmed_searched:
            return Reachability(
                Tri.UNKNOWN, (), others, tuple(blocking),
                "경로가 %d개 이상 있으나(많아서 열거를 멈췄습니다) 관측 엣지만으로 이루어진 경로는 "
                "없습니다 (추론은 확정으로 승격하지 않습니다)" % len(others),
                cause=CAUSE_UNCONFIRMED, **cut)
        return Reachability(
            Tri.UNKNOWN, (), others, tuple(blocking),
            "경로가 %d개 이상 있으나(많아서 열거를 멈췄습니다) 관측 엣지만으로 이루어진 경로가 "
            "있는지는 끝까지 보지 못했습니다" % len(others),
            cause=CAUSE_SEARCH_CUT, **cut)
    # 능력 필터가 비어 있지 않던 목록을 비웠다면, 경로는 **있다**. 없는 것은
    # 그 경로가 요구 능력을 준다는 근거다. 둘을 같은 문장으로 말하면 거짓이 된다.
    if require_capability and unfiltered:
        # 홉 수 밖에 그 능력을 주는 더 긴 길이 있으면 그것을 말한다 (ADR-052 O13). 열거가 잘렸으면
        # 이유가 이미 'N개 이상' 이라고 말한다 — 거기에 덧붙이지 않는다.
        more, longer, listable, why = (("", None, False, "") if found.truncated else
                                       _longer_route(topo, node.node_id, as_of_date, max_hops, entries,
                                                     False, require_capability))
        return Reachability(
            Tri.UNKNOWN, (), (), (),
            "경로 %d개%s 있으나 %s 능력을 얻는다는 근거가 없습니다 — 능력은 CVSS "
            "벡터에서만 도출하고, 없는 능력을 지어내지 않습니다 (R06)%s"
            % (unfiltered, " 이상이" if found.truncated else "가", require_capability, more),
            cause=CAUSE_NO_CAPABILITY, longer_hops=longer, longer_listable=listable, longer_why=why, **cut)

    # ── 여기부터는 홉 수 안에서 찾은 경로가 **0개**다. 0개가 '없음' 인지는 탐색이 끊겼는지에 달렸다 (F18).
    if found.truncated or not found.closure_complete:
        return Reachability(
            Tri.UNKNOWN, (), (), (),
            "경로 탐색이 한도에 걸려 끝까지 보지 못했습니다 — 경로가 없다고 단정하지 않습니다",
            cause=CAUSE_SEARCH_CUT, **cut)
    if found.reach:
        cause, reason = _beyond_the_list(topo, node.node_id, as_of_date, max_hops, entries, found)
        return Reachability(Tri.UNKNOWN, (), (), (), reason, cause=cause, **cut)
    # **캡처에서 나온 토폴로지에 없는 엣지는 '없는 엣지' 가 아니다** (ADR-039).
    # 캡처는 시간 창이고, 그 창에 안 쓰인 경로는 그냥 안 보였을 뿐이다. 여기서
    # FALSE 를 말하면 공장에 대해 '닿지 않는다' 고 단정하는 것이다 — 실제 공개
    # 캡처(4SICS 2015, 7시간)를 넣었을 때 바로 이 자리가 FALSE 를 냈다 (ADR-048).
    incomplete = _edges_may_be_incomplete(topo)
    if incomplete:
        return Reachability(
            Tri.UNKNOWN, (), (), (),
            "%s — 닿는 길을 보지 못했을 뿐이고 **경로가 없다는 뜻이 아닙니다.**"
            % incomplete,
            cause=CAUSE_EDGES_INCOMPLETE, **cut)
    # 홉 수 상한 없이 끝까지 따라가도 어느 진입점에서도 닿지 않는다 — 이때만 '없음' 이다.
    return Reachability(
        Tri.FALSE, (), (), (),
        "토폴로지상 진입점에서 도달하는 경로가 없습니다",
        cause=CAUSE_NO_PATH, **cut)


#: 엣지 부재를 '없음' 으로 읽을 수 **없는** 출처. 관측 창에서 나온 것들이다.
WINDOWED_SOURCES = ("pcap", "zeek", "flow")

#: 출처마다 사람이 쓰는 말이 다르다. pcap 은 '캡처' 지만 Zeek 은 '로그' 다 —
#: 로그를 캡처라고 부르면 현업자가 "우리는 캡처 안 떴는데" 로 읽는다.
WINDOW_WORDS = {"pcap": ("캡처", "캡처"), "zeek": ("Zeek 로그", "로그"),
                "flow": ("플로우 기록", "플로우")}


def _edges_may_be_incomplete(topo: Topology) -> Optional[str]:
    """엣지 목록이 **다 있다고 볼 수 없는가.** 그렇다면 이유를 돌려준다.

    엣지가 없다는 사실의 뜻이 출처마다 다르다 (ADR-048/050):

    | 출처 | 엣지 0개의 뜻 |
    |---|---|
    | 손으로 쓴 토폴로지 | 사람이 "여기 없는 연결은 없다" 를 책임졌다 → `FALSE` 가능 |
    | 캡처(pcap·zeek·flow) | **그 시간 창에 안 보였다** → 미상 |
    | 사이트 프로파일 골격 | 사람이 **아는 연결만** 적었다 → 미상 |

    세 번째를 빠뜨리면, 구역 간 연결을 모르는 채 골격을 만든 사람에게 도구가
    '닿지 않는다' 고 말한다 — 서식에 "비워 두면 격리된 것처럼 보이지만 격리됐다는
    뜻이 아닙니다" 라고 적어 둔 바로 그 오독이다. 실측에서 잡았다.
    """
    prov = topo.provenance or {}
    if prov.get("edges_may_be_incomplete"):
        return str(prov.get("incomplete_reason")
                   or "이 토폴로지의 연결 목록은 완전하다고 선언되지 않았습니다")
    src = str(prov.get("source") or "").lower()
    if src in WINDOWED_SOURCES:
        return "이 토폴로지는 %s에서 나왔고 %s는 **시간 창**입니다" % (
            WINDOW_WORDS.get(src, ("캡처", "캡처"))[0],
            WINDOW_WORDS.get(src, ("캡처", "캡처"))[1])
    # 구역 선언을 덧입혔어도 엣지는 여전히 캡처에서 온 것이다 (ADR-047)
    if "window" in prov and "packets" in prov:
        return "이 토폴로지는 캡처에서 나왔고 캡처는 **시간 창**입니다"
    return None


# --------------------------------------------------------------------------
# 가상 차단 (FR-PATH-003, ADR-017)
# --------------------------------------------------------------------------
@dataclass
class BlockingCandidate:
    edge: Edge
    paths_cut: int
    paths_remaining: int
    legitimate_flows_broken: int
    #: 경로 열거가 잘려서 두 수가 **'이상'** 이다 (ADR-052 F18)
    at_least: bool = False
    #: 홉 수 안의 경로는 0개가 되지만 **더 긴 길이 남는다** — '남는 경로 0' 이 '막혔다' 가 아니다
    longer_remains: bool = False

    @property
    def remaining_text(self) -> str:
        """'남는 경로' 칸에 쓸 말. 수만 쓰면 잘린 탐색의 0 이 '다 막혔다' 로 읽힌다."""
        if self.longer_remains:
            return "%d (더 긴 길이 남습니다)" % self.paths_remaining
        # 잘린 열거에서 0 이 나왔다면 그 엣지 없이 다시 찾아 본 뒤의 0 이다 — '이상' 을 붙이지 않는다
        if self.at_least and self.paths_remaining:
            return "%d개 이상" % self.paths_remaining
        return "%d" % self.paths_remaining

    def describe(self) -> str:
        text = "%s : 공격 경로 %d개%s 차단, 정상 통신 %d개 영향" % (
            self.edge.key, self.paths_cut, " 이상" if self.at_least else "",
            self.legitimate_flows_broken)
        if self.longer_remains:
            text += " — 이 홉 수 안의 경로는 모두 끊기지만 더 긴 길이 남습니다"
        return text


def blocking_candidates(
    topo: Topology,
    target_ids: Sequence[str],
    as_of: Optional[str] = None,
    top: int = 3,
    max_hops: int = MAX_HOPS,
) -> Tuple[BlockingCandidate, ...]:
    """엣지 하나를 끊었을 때 사라지는 공격 경로와 깨지는 정상 통신을 센다.

    **점수를 만들지 않는다** (설계 원칙 P6). 정수 두 개가 "왜 이 차단점인가"에
    직접 답한다 — 가중 합산 점수는 답하지 못한다.

    두 수는 `max_hops` 안의 경로를 센 것이다. 그래서 '남는 경로 0' 은 두 가지를 따로 말한다
    (ADR-052 F18): 열거가 잘렸으면 `at_least`(두 수 모두 '이상'), 홉 수 안에서는 0개지만 그 엣지
    없이도 더 긴 길로 닿으면 `longer_remains`. 둘 다 아닐 때만 '끊으면 닿지 않는다' 다.
    """
    baseline: Dict[str, PathList] = {
        t: find_paths(topo, t, as_of=as_of, max_hops=max_hops) for t in target_ids
    }
    total_before = sum(len(v) for v in baseline.values())
    if total_before == 0:
        return ()
    exact = not any(v.truncated for v in baseline.values())
    entries = _entry_ids(topo, None)

    # 후보는 실제로 어떤 공격 경로에 등장하는 엣지뿐이다. 엣지마다 그 엣지를 지나는 경로 수를 센다.
    used: Dict[str, Edge] = {}
    through: Dict[str, int] = {}
    for paths in baseline.values():
        for p in paths:
            for key in set(p.edge_keys):
                through[key] = through.get(key, 0) + 1
            for h in p.hops:
                used.setdefault(h.edge.key, h.edge)

    out: List[BlockingCandidate] = []
    for key, edge in used.items():
        # 엣지를 끊으면 사라지는 것은 **그 엣지를 지나는 경로**이고 새로 생기는 경로는 없다. 열거가
        # 빠짐없으면 다시 찾지 않아도 두 수가 정확하다. 잘렸으면 둘 다 '이상' 이다.
        cut = through[key]
        after = total_before - cut
        longer = False
        if after == 0:
            # '0개 남음' 은 끊긴 탐색에서 나오면 안 된다 (F18). 그 엣지 없이 다시 본다.
            for t in target_ids:
                if not exact:
                    again = _search(topo.without(key), t, None, max_hops, entries, 1,
                                    stop_on_first=True)
                    after += len(again)
                    if again:
                        continue
                    reach, complete = again.reach, again.closure_complete and not again.truncated
                else:
                    _, reach, complete = _closure(topo, t, entries, skip_key=key)
                if reach or not complete:
                    longer = True       # 홉 수 밖의 길(또는 다 보지 못한 길)이 남는다
        broken = 1 if edge.legitimate else 0
        out.append(
            BlockingCandidate(
                edge=edge,
                paths_cut=cut,
                paths_remaining=after,
                legitimate_flows_broken=broken,
                at_least=not exact,
                longer_remains=longer and after == 0,
            )
        )

    out.sort(key=lambda c: (-c.paths_cut, c.legitimate_flows_broken, c.edge.key))
    return tuple(out[:top])
