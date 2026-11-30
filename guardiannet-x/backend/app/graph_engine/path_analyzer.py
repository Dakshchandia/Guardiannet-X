"""
GuardianNet X — Attack Path Analyzer (Stage: PREDICT)
Enumerates all simple attack paths from ENTRY_POINT → CRITICAL_ASSET nodes,
scores each with compute_path_risk, ranks them, and returns AttackPath records.
"""
import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

import networkx as nx

from app.graph_engine.risk_scorer import compute_path_risk
from app.models.db_models import Asset, AttackPath

log = logging.getLogger(__name__)


def _entry_nodes(G: nx.DiGraph) -> List[str]:
    return [
        n for n, d in G.nodes(data=True)
        if d.get("role") in ("ENTRY_POINT", "COMPROMISED_IDENTITY") or d.get("internet_exposed")
    ]


def _target_nodes(G: nx.DiGraph) -> List[str]:
    return [
        n for n, d in G.nodes(data=True)
        if d.get("role") == "CRITICAL_ASSET" or d.get("criticality", 0) >= 9
    ]


def _path_node_dicts(G: nx.DiGraph, path: List[str]) -> List[Dict[str, Any]]:
    return [dict(G.nodes[n]) for n in path]


def _path_edge_dicts(G: nx.DiGraph, path: List[str]) -> List[Dict[str, Any]]:
    edges = []
    for i in range(len(path) - 1):
        src, dst = path[i], path[i + 1]
        edata = G.get_edge_data(src, dst, default={})
        edges.append({
            "source":    src,
            "target":    dst,
            "edge_type": edata.get("edge_type", "NETWORK_ROUTE"),
            "ports":     edata.get("ports", []),
            "reason":    edata.get("reason", ""),
        })
    return edges


def compute_attack_paths(
    G:              nx.DiGraph,
    scan_id:        str,
    asset_id_map:   Dict[str, Asset],   # node_id (str uuid) → Asset ORM obj
) -> List[AttackPath]:
    """
    Returns a list of AttackPath ORM objects (not yet committed to DB).
    Caller is responsible for db.add() + db.flush().
    """
    entries = _entry_nodes(G)
    targets = _target_nodes(G)

    log.info("Path analysis: %d entry nodes → %d target nodes", len(entries), len(targets))

    all_paths: List[Tuple[List[str], List[Dict], List[Dict], float]] = []

    for entry in entries:
        for target in targets:
            if entry == target:
                continue
            try:
                simple_paths = list(
                    nx.all_simple_paths(G, source=entry, target=target, cutoff=6)
                )
            except (nx.NetworkXNoPath, nx.NodeNotFound):
                continue

            for path_nodes in simple_paths:
                node_dicts = _path_node_dicts(G, path_nodes)
                edge_dicts = _path_edge_dicts(G, path_nodes)
                score      = compute_path_risk(node_dicts, edge_dicts)
                all_paths.append((path_nodes, node_dicts, edge_dicts, score))

    # Deduplicate by node sequence
    seen:   set                                              = set()
    unique: List[Tuple[List[str], List[Dict], List[Dict], float]] = []
    for item in all_paths:
        key = tuple(item[0])
        if key not in seen:
            seen.add(key)
            unique.append(item)

    # Sort descending by risk score
    unique.sort(key=lambda x: x[3], reverse=True)

    records: List[AttackPath] = []
    for rank, (path_nodes, node_dicts, edge_dicts, score) in enumerate(unique, start=1):
        entry_id  = path_nodes[0]
        target_id = path_nodes[-1]
        hostnames = [nd.get("hostname", nid) for nid, nd in zip(path_nodes, node_dicts)]

        # Map FK entry_asset_id safely if entry node is a synthetic identity node
        real_entry_id = path_nodes[1] if str(entry_id).startswith("emp-") and len(path_nodes) > 1 else entry_id
        real_target_id = path_nodes[-2] if str(target_id).startswith("emp-") and len(path_nodes) > 1 else target_id

        ap = AttackPath(
            id=str(uuid.uuid4()),
            scan_id=scan_id,
            rank=rank,
            entry_asset_id=real_entry_id,
            target_asset_id=real_target_id,
            hop_asset_ids=path_nodes,
            hop_hostnames=hostnames,
            edge_details=edge_dicts,
            risk_score=score,
            status="REACHABLE",
        )
        records.append(ap)

    log.info("Found %d unique attack paths; top risk=%.1f",
             len(records), records[0].risk_score if records else 0)
    return records
