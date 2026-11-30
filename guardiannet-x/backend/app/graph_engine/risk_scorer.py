"""
GuardianNet X — Risk Scorer
Deterministic quantitative risk functions per spec formulas.
"""
from typing import Any, Dict, List

try:
    import networkx as nx
    _NX_AVAILABLE = True
except ImportError:
    _NX_AVAILABLE = False


def compute_node_risk(
    max_cvss:           float,
    criticality:        int,
    internet_exposed:   bool,
    critical_vuln_count: int,
) -> float:
    """
    raw = (max_cvss * 4.5) + (criticality * 3.0)
          + (25.0 if internet_exposed else 0.0)
          + min(15.0, critical_vuln_count * 3.0)
    return min(100.0, raw)
    """
    raw = (
        (max_cvss * 4.5)
        + (criticality * 3.0)
        + (25.0 if internet_exposed else 0.0)
        + min(15.0, critical_vuln_count * 3.0)
    )
    return round(min(100.0, raw), 1)


def compute_node_risk_scores(G: Any) -> Dict[str, float]:
    """
    Annotate every node in the NetworkX DiGraph G with a 'risk_score'
    attribute computed from its stored metadata.
    Returns mapping {node_id: risk_score}.
    """
    scores: Dict[str, float] = {}
    for node_id, attrs in G.nodes(data=True):
        score = compute_node_risk(
            max_cvss=float(attrs.get("max_cvss", 0.0) or 0.0),
            criticality=int(attrs.get("criticality", 5) or 5),
            internet_exposed=bool(attrs.get("internet_exposed", False)),
            critical_vuln_count=int(attrs.get("critical_vuln_count", 0) or 0),
        )
        G.nodes[node_id]["risk_score"] = score
        scores[node_id] = score
    return scores


def compute_path_risk(
    path_nodes: List[Dict[str, Any]],
    path_edges: List[Dict[str, Any]],
) -> float:
    """
    avg_cvss     = mean(node["max_cvss"] for node in path_nodes)
    hop_factor   = 10.0 / max(1, len(path_nodes) - 1)
    target_crit  = path_nodes[-1]["criticality"] * 10.0
    trust_bonus  = 12.0 if any edge is APP_TRUST_LINK else 0.0
    raw          = (avg_cvss * 4.0) + (hop_factor * 2.0)
                   + (target_crit * 0.30) + trust_bonus
    return min(100.0, raw)
    """
    if not path_nodes:
        return 0.0
    avg_cvss   = sum(n.get("max_cvss", 0.0) for n in path_nodes) / len(path_nodes)
    hop_factor = 10.0 / max(1, len(path_nodes) - 1)
    target_crit= path_nodes[-1].get("criticality", 5) * 10.0
    trust_bonus= 12.0 if any(e.get("edge_type") == "APP_TRUST_LINK" for e in path_edges) else 0.0
    raw = (avg_cvss * 4.0) + (hop_factor * 2.0) + (target_crit * 0.30) + trust_bonus
    return round(min(100.0, raw), 1)
