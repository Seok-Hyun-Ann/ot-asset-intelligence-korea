# -*- coding: utf-8 -*-
"""토폴로지 그래프 모델 (표 21 관계, 표 20 입력).

엣지 상태 3종 — SPEC 10.1 / 그림 5 의 표시 규칙과 1:1 대응한다:
  observed  실선   실제 관측(PCAP·방화벽 설정·직접 확인)
  inferred  점선   규칙·도면에서 추론
  unknown   회색   정보 부족

**ADR-014**: 도달성은 모든 엣지가 observed 인 경로에서만 확정된다.
추론 엣지가 섞이면 UNKNOWN 을 유지한다 — 추론을 확정으로 승격시키는 것이
경로판 거짓 확신(R06)이다.

토폴로지는 합성이다 (ADR-013). 픽스처의 `provenance` 블록이 그 사실과 근거를
함께 싣는다.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .safeio import InputError, bounded_json_load, json_bool, json_purdue_level

OBSERVED = "observed"
INFERRED = "inferred"
UNKNOWN = "unknown"

EDGE_STATUS_PHRASES = {
    OBSERVED: "확인됨",
    INFERRED: "규칙 추론",
    UNKNOWN: "정보 부족",
}

# 표 21 의 관계
EDGE_TYPES = ("can_reach", "administers", "trusts", "controls", "depends_on")


@dataclass(frozen=True)
class Node:
    node_id: str
    node_type: str                  # external | network | server | workstation | plc | cell
    #: 5.0 4.0 3.5 3.0 2.0 1.0 0.0 — **`None` 은 미상이다.**
    #: 0.0 으로 기본값을 주면 모르는 노드가 전부 물리 제어 계층이 되고,
    #: `critical_nodes()` 가 그것을 안전 핵심 표적으로 센다. 캡처에서 만든
    #: 노드는 레벨을 모르므로 이 구분이 없으면 그래프가 거짓말을 한다.
    purdue_level: Optional[float]
    zone: Optional[str]
    label: str
    asset_id: Optional[str] = None          # 자산 픽스처와의 연결
    safety_criticality: Optional[str] = None
    is_entry_point: bool = False
    #: 이 노드를 어떻게 알게 됐는가. `Edge` 와 같은 자리다 — 캡처에서 온 노드는
    #: 제조사 단서와 종류 **힌트**를 여기 싣는다. 힌트를 `node_type` 으로
    #: 올리지 않는다 (추측을 사실로 만들지 않는다).
    evidence: dict = field(default_factory=dict)
    vendor_hint: Optional[str] = None

    @property
    def is_critical(self) -> bool:
        return self.safety_criticality == "high"


@dataclass(frozen=True)
class Edge:
    src: str
    dst: str
    edge_type: str
    status: str                     # observed | inferred | unknown
    protocol: Optional[str] = None
    port: Optional[int] = None
    requires: Tuple[str, ...] = ()  # 지나려면 필요한 능력
    grants: Tuple[str, ...] = ()    # 지나면 얻는 능력
    controls: Tuple[str, ...] = ()  # ACL, MFA 등 통제
    legitimate: bool = False        # 정상 업무 통신인가 (차단 영향 계산용)
    evidence: dict = field(default_factory=dict)

    @property
    def key(self) -> str:
        return "%s->%s:%s" % (self.src, self.dst, self.edge_type)

    @property
    def label(self) -> str:
        base = self.edge_type
        if self.protocol:
            base += " %s" % self.protocol
            if self.port:
                base += "/%d" % self.port
        return base


@dataclass
class Topology:
    nodes: Dict[str, Node]
    edges: Tuple[Edge, ...]
    provenance: dict
    source_path: str = ""
    _out: Optional[Dict[str, Tuple[Edge, ...]]] = None
    _in: Optional[Dict[str, Tuple[Edge, ...]]] = None
    #: 내용의 지문을 한 번 계산해 둔 것. 생성자가 받지 않는다 — `dataclasses.replace` 로 만든 사본이
    #: 옛 지문을 물려받지 않게 한다.
    _sha256: Optional[str] = field(default=None, init=False, repr=False, compare=False)

    # ---- 내용의 지문 -----------------------------------------------------
    @property
    def sha256(self) -> str:
        """**읽은 내용**의 지문 — 우선순위 지문(`priority_input_hash`)에 들어간다 (ADR-052 F22).

        파일 이름(`source_path`)은 넣지 않는다. 이름만 적던 때에는 같은 이름으로 내용을 고친
        토폴로지가 같은 지문에 다른 등급을 냈다. 넣는 것은 엔진이 읽어 들인 것 전부다:

          · 노드마다 모든 칸 (id · 종류 · Purdue 레벨 · 구역 · 이름표 · 자산 · 안전 중요도 · 진입점 · 근거 · 제조사 단서)
          · 엣지마다 모든 칸 (양 끝 · 관계 · 상태 · 프로토콜 · 포트 · 요구/부여 능력 · 통제 · 정상 통신 · 근거)
          · 출처(`provenance`) 전부 — '연결 목록이 전부가 아니다' 같은 선언이 '아니오' 를 '모름' 으로 바꾼다

        파일의 바이트가 아니라 읽은 값으로 만든다. 그래서 노드 · 엣지를 적은 순서, 들여쓰기,
        읽을 때 버려지는 키(최상위의 `_설명` 등 — `load_topology` 가 싣지 않는 것)는 지문을 움직이지 않고,
        코드로 만든 토폴로지(`without()` 의 사본 포함)에도 지문이 있다. 엣지는 내용 순으로 정렬한다 — 같은
        엣지를 두 번 적으면 두 번 세고, 양 끝과 관계가 같은 엣지 둘은 적은 순서와 무관하다. 근거(`evidence`) ·
        출처(`provenance`)는 사전을 **통째로** 넣는다 — 엔진이 읽지 않는 키가 그 안에 있어도 지문이 움직인다.
        값은 JSON 으로 적을 수 있는 것이어야 한다(아니면 `TypeError` — 글자로 바꿔 넣지 않는다).

        한 번 계산해 기억한다. 이 객체의 노드 · 엣지는 만든 뒤에 바꾸지 않는다(`without()` 은 새 객체를
        만든다) — 바꾸는 코드를 넣으면 이 값도 다시 계산하게 해야 한다.
        """
        if self._sha256 is None:
            nodes = [{"node_id": n.node_id, "node_type": n.node_type, "purdue_level": n.purdue_level,
                      "zone": n.zone, "label": n.label, "asset_id": n.asset_id,
                      "safety_criticality": n.safety_criticality, "is_entry_point": n.is_entry_point,
                      "evidence": n.evidence, "vendor_hint": n.vendor_hint}
                     for _, n in sorted(self.nodes.items())]
            edges = sorted(
                json.dumps({"src": e.src, "dst": e.dst, "edge_type": e.edge_type, "status": e.status,
                            "protocol": e.protocol, "port": e.port, "requires": list(e.requires),
                            "grants": list(e.grants), "controls": list(e.controls),
                            "legitimate": e.legitimate, "evidence": e.evidence},
                           ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                for e in self.edges)
            # `default=str` 을 주지 않는다 — JSON 이 아닌 값(객체 · 날짜 · 집합)을 글자로 바꿔 지문을 만들면, 그 글자가
            # 실행마다 다른 값(메모리 주소 · 집합의 순서)일 때 같은 내용이 다른 지문을 받는다. 그런 값은 TypeError 로 멈춘다.
            blob = json.dumps({"nodes": nodes, "edges": edges, "provenance": self.provenance},
                              ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            self._sha256 = hashlib.sha256(blob.encode("utf-8")).hexdigest()
        return self._sha256

    # ---- 인덱스 ----------------------------------------------------------
    def _build_index(self):
        """인접 인덱스를 한 번만 만든다.

        엣지 전체를 선형 탐색하면 10만 엣지에서 경로 탐색이 사실상 멈춘다
        (scripts/bench_paths.py 가 이 문제를 잡았다). 엣지는 key 순으로
        정렬해 둬 탐색 순서가 결정적으로 유지되게 한다.
        """
        out: Dict[str, list] = {}
        inn: Dict[str, list] = {}
        for e in sorted(self.edges, key=lambda e: e.key):
            out.setdefault(e.src, []).append(e)
            inn.setdefault(e.dst, []).append(e)
        self._out = {k: tuple(v) for k, v in out.items()}
        self._in = {k: tuple(v) for k, v in inn.items()}

    def out_edges(self, node_id: str) -> Tuple[Edge, ...]:
        if self._out is None:
            self._build_index()
        return self._out.get(node_id, ())

    def in_edges(self, node_id: str) -> Tuple[Edge, ...]:
        if self._in is None:
            self._build_index()
        return self._in.get(node_id, ())

    @property
    def entry_points(self) -> Tuple[Node, ...]:
        return tuple(sorted((n for n in self.nodes.values() if n.is_entry_point),
                            key=lambda n: n.node_id))

    def node_for_asset(self, asset_id: str) -> Optional[Node]:
        for n in self.nodes.values():
            if n.asset_id == asset_id:
                return n
        return None

    def critical_nodes(self) -> Tuple[Node, ...]:
        """공정 영향의 종착점 — 안전 중요 자산 또는 물리 셀을 제어하는 노드."""
        out = set()
        for n in self.nodes.values():
            if n.is_critical:
                out.add(n.node_id)
        for e in self.edges:
            if e.edge_type == "controls" and e.dst in self.nodes:
                lvl = self.nodes[e.dst].purdue_level
                # 레벨 미상은 '제어 계층이 아니다' 도 '맞다' 도 아니다. 세지 않는다.
                # 세면 캡처에서 온 모든 노드가 안전 핵심 표적이 된다.
                if lvl is not None and lvl <= 0.0:
                    out.add(e.src)
        return tuple(sorted((self.nodes[i] for i in out), key=lambda n: n.node_id))

    def without(self, edge_key: str) -> "Topology":
        """가상 차단 — 엣지 하나를 제거한 사본 (FR-PATH-003)."""
        return Topology(
            nodes=self.nodes,
            edges=tuple(e for e in self.edges if e.key != edge_key),
            provenance=self.provenance,
            source_path=self.source_path,
        )


def unknown_level_nodes(topo: "Topology") -> Tuple[Node, ...]:
    """레벨 또는 구역을 모르는 노드. 화면이 '무엇을 물어야 하나' 로 쓴다."""
    return tuple(sorted((n for n in topo.nodes.values()
                         if n.purdue_level is None or not n.zone),
                        key=lambda n: n.node_id))


def _criticality(n: dict, source: str) -> Optional[str]:
    """노드의 안전 중요도. `safety_criticality` 가 정본이고, `is_critical` 은 그 다른 표기다 (ADR-052 F41).

    `Node.is_critical` 은 `safety_criticality == "high"` 에서 나온다. 그런데 구역 선언(`zonemap`)은
    한동안 노드에 `is_critical: true` 를 적었고 — 저장소의 4SICS 토폴로지가 그 모양이다 — 이 로더는
    그 키를 읽지 않았다: 사람이 '안전 중요' 라고 선언한 장비가 말없이 비중요가 되고 H02 가 꺼졌다.
    그래서 그 키도 읽는다: `true` 는 `"high"`, `false` 는 `"low"`. 두 칸이 서로 어긋나면
    어느 쪽이 맞는지 짐작하지 않고 돌려보낸다.
    """
    declared = n.get("safety_criticality")
    if "is_critical" not in n:
        return declared
    flag = json_bool(n, "is_critical", "노드 '%s'" % n["node_id"], source)
    if declared in (None, ""):
        return "high" if flag else "low"
    if flag != (declared == "high"):
        raise InputError(
            "노드 '%s' 의 is_critical(%s)과 safety_criticality(%r)이 어긋납니다 — 둘 중 하나만 적어 주세요 "
            "(is_critical: true 는 safety_criticality: \"high\" 와 같습니다) (%s)"
            % (n["node_id"], "true" if flag else "false", declared, source))
    return declared


def load_topology(path) -> Topology:
    path = Path(path)
    # **`safeio` 를 거친다** (ADR-039). 캡처에서 만든 토폴로지를 사용자가 손으로
    # 고쳐 되돌려주는 흐름이 생겼으므로, 이 파일은 더 이상 1차 자료가 아니다.
    data = bounded_json_load(path)

    nodes = {}
    for n in data.get("nodes", ()):
        nodes[n["node_id"]] = Node(
            node_id=n["node_id"],
            node_type=n.get("node_type", ""),
            purdue_level=json_purdue_level(n, "purdue_level", "노드 '%s'" % n["node_id"], path.name),
            zone=n.get("zone") or None,
            label=n.get("label", n["node_id"]),
            asset_id=n.get("asset_id"),
            safety_criticality=_criticality(n, path.name),
            is_entry_point=json_bool(n, "is_entry_point", "노드 '%s'" % n["node_id"],
                                     path.name),
            evidence=n.get("evidence") or {},
            vendor_hint=n.get("vendor_hint"),
        )

    edges = []
    for e in data.get("edges", ()):
        status = e.get("status", UNKNOWN)
        if status not in (OBSERVED, INFERRED, UNKNOWN):
            # 입력이 틀린 것이다 — 프로그램의 결함이 아니다. 한 줄로 파일과 값을 말한다 (ADR-052 O9b)
            raise InputError(
                "알 수 없는 엣지 상태: %r (엣지 %s → %s) — 쓸 수 있는 값: %s. 모르면 status 를 "
                "지워 주세요 (%s 으로 다룹니다) (%s)"
                % (status, e.get("src"), e.get("dst"), " · ".join((OBSERVED, INFERRED, UNKNOWN)),
                   UNKNOWN, path.name))
        edges.append(
            Edge(
                src=e["src"],
                dst=e["dst"],
                edge_type=e.get("edge_type", "can_reach"),
                status=status,
                protocol=e.get("protocol"),
                port=e.get("port"),
                requires=tuple(e.get("requires") or ()),
                grants=tuple(e.get("grants") or ()),
                controls=tuple(e.get("controls") or ()),
                legitimate=json_bool(e, "legitimate",
                                     "엣지 %s → %s" % (e["src"], e["dst"]), path.name),
                evidence=e.get("evidence") or {},
            )
        )

    missing = {e.src for e in edges} | {e.dst for e in edges}
    missing -= set(nodes)
    if missing:
        raise InputError("엣지가 참조하는 노드가 없습니다: %s — nodes 에 그 노드를 적거나 엣지를 "
                         "고쳐 주세요 (%s)" % (", ".join(sorted(map(str, missing))), path.name))

    return Topology(
        nodes=nodes,
        edges=tuple(edges),
        provenance=data.get("provenance", {}),
        source_path=path.name,
    )
