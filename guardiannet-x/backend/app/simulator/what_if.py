"""
GuardianNet X — What-If Blast Radius Simulator
BFS from compromised_node_id; classifies every node as
ENTRY | COMPROMISED | AT_RISK | CONTAINED.
"""
import logging
from collections import deque
from typing import Dict, List, Optional, Set

import networkx as nx

from app.schemas.api_schemas import NodeState, WhatIfRequest, WhatIfResponse

log = logging.getLogger(__name__)

_HIGH_CVSS_THRESHOLD = 7.0


def run_what_if(
    G:            nx.DiGraph,
    request:      WhatIfRequest,
    node_hostnames: Dict[str, str],     # node_id → hostname
    node_roles:    Dict[str, str],      # node_id → role
    node_max_cvss: Dict[str, float],    # node_id → max_cvss
) -> WhatIfResponse:
    """
    Pure NetworkX simulation — no I/O.
    blocked_edge_ids: list of "source_id->target_id" strings to remove.
    """
    compromised_id  = request.compromised_node_id
    blocked_edge_ids= set(request.blocked_edge_ids)

    if compromised_id not in G.nodes:
        log.warning("Compromised node %s not in graph", compromised_id)
        return WhatIfResponse(
            node_states=[],
            blast_radius_pct=0.0,
            exposed_crown_jewels=[],
            simulated_paths=[],
        )

    # Build a copy with blocked edges removed
    H = G.copy()
    for blocked in blocked_edge_ids:
        parts = blocked.split("->")
        if len(parts) == 2:
            src, dst = parts
            if H.has_edge(src, dst):
                H.remove_edge(src, dst)

    all_node_ids = set(H.nodes)
    states: Dict[str, str] = {compromised_id: "ENTRY"}
    visited: Set[str] = {compromised_id}

    # BFS
    queue = deque([(compromised_id, 0)])
    simulated_paths: List[str] = []

    while queue:
        current, depth = queue.popleft()

        for _, neighbor, edata in H.out_edges(current, data=True):
            if neighbor in visited:
                continue

            edge_type = edata.get("edge_type", "NETWORK_ROUTE")
            max_cvss  = node_max_cvss.get(neighbor, 0.0)

            is_exploitable = (
                edge_type == "APP_TRUST_LINK"
                or max_cvss >= _HIGH_CVSS_THRESHOLD
            )
            if not is_exploitable:
                continue

            visited.add(neighbor)

            if depth == 0 and (edge_type == "APP_TRUST_LINK" or max_cvss >= _HIGH_CVSS_THRESHOLD):
                states[neighbor] = "COMPROMISED"
            else:
                states[neighbor] = "AT_RISK"

            simulated_paths.append(f"{current}->{neighbor}")
            queue.append((neighbor, depth + 1))

    # Mark unreached nodes
    for nid in all_node_ids:
        if nid not in states:
            states[nid] = "CONTAINED"

    # Blast radius
    affected = sum(1 for s in states.values() if s in ("ENTRY", "COMPROMISED", "AT_RISK"))
    total    = max(1, len(all_node_ids))
    blast_pct = round((affected / total) * 100.0, 1)

    # Crown jewels exposed
    crown_jewels: List[str] = []
    for nid, state in states.items():
        if state in ("COMPROMISED", "AT_RISK") and node_roles.get(nid) == "CRITICAL_ASSET":
            crown_jewels.append(node_hostnames.get(nid, nid))

    node_states = [
        NodeState(
            node_id=nid,
            hostname=node_hostnames.get(nid, nid),
            state=s,  # type: ignore[arg-type]
        )
        for nid, s in states.items()
    ]

    log.info(
        "What-If: compromised=%s  blast_radius=%.1f%%  crown_jewels=%s",
        compromised_id, blast_pct, crown_jewels,
    )
    return WhatIfResponse(
        node_states=node_states,
        blast_radius_pct=blast_pct,
        exposed_crown_jewels=crown_jewels,
        simulated_paths=simulated_paths,
    )
