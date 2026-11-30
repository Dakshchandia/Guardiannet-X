"""
GuardianNet X — Graph Builder (Stage: CORRELATE)
Builds a directed NetworkX DiGraph from Asset/Vulnerability ORM objects
and mirrors it to Neo4j using MERGE Cypher queries.
"""
import logging
from typing import Any, Dict, List, Optional, Tuple

import networkx as nx
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_neo4j
from app.core.events import EventBroadcaster
from app.graph_engine.risk_scorer import compute_node_risk
from app.models.db_models import Asset, Vulnerability

log = logging.getLogger(__name__)


# ── Node attribute builder ────────────────────────────────

def _node_attrs(asset: Asset, vulns: List[Vulnerability]) -> Dict[str, Any]:
    max_cvss   = max((v.cvss_score or 0.0 for v in vulns), default=0.0)
    crit_count = sum(1 for v in vulns if v.severity == "CRITICAL")
    risk       = compute_node_risk(
        max_cvss=max_cvss,
        criticality=asset.criticality,
        internet_exposed=asset.internet_exposed,
        critical_vuln_count=crit_count,
    )
    return {
        "hostname":         asset.hostname or asset.container_name or asset.id,
        "ip_addresses":     asset.ip_addresses or [],
        "network_zones":    asset.network_zones or [],
        "role":             asset.role,
        "criticality":      asset.criticality,
        "internet_exposed": asset.internet_exposed,
        "trust_targets":    asset.trust_targets or [],
        "max_cvss":         max_cvss,
        "vuln_count":       len(vulns),
        "critical_vuln_count": crit_count,
        "risk_score":       risk,
    }


# ── DAST finding helper ────────────────────────────────────

def _has_ssrf_to(asset_u: Asset, hostname_v: str, vulns_u: List[Vulnerability]) -> bool:
    """True if asset_u has a DAST-SSRF-PIVOT vuln whose description mentions hostname_v."""
    for v in vulns_u:
        if v.vuln_id == "DAST-SSRF-PIVOT" and hostname_v in (v.description or ""):
            return True
    return False


# ── Graph construction ────────────────────────────────────

def build_graph(
    assets: List[Asset],
    asset_vulns: Dict[str, List[Vulnerability]],   # asset_id → vulns
    compromised_employees: Optional[List[Any]] = None,
) -> nx.DiGraph:
    """
    Build a directed DiGraph and return it.
    Nodes: str(asset.id) | f"emp-{emp.id}"
    Edge types: NETWORK_ROUTE | APP_TRUST_LINK | CREDENTIAL_COMPROMISE

    IMPORTANT: asset.ports MUST be eagerly loaded (selectinload) before
    calling this sync function, otherwise SQLAlchemy raises MissingGreenlet
    in async contexts. Callers in routes.py and verifier.py do this.
    """
    G = nx.DiGraph()

    # Add infrastructure asset nodes
    for asset in assets:
        vulns = asset_vulns.get(asset.id, [])
        G.add_node(str(asset.id), **_node_attrs(asset, vulns))

    # Add synthetic compromised identity nodes (Engine 3: Cross-Layer Credential Graph)
    if compromised_employees:
        for emp in compromised_employees:
            emp_node_id = f"emp-{emp.id}"
            target_name = emp.linked_infra_target or (
                "internal-app" if (getattr(emp, "department", "") or "").lower() in ("engineering", "security")
                or (getattr(emp, "role", "") or "").upper() in ("ADMIN", "MANAGER")
                else "exposed-web"
            )
            # Find matching target asset in scan
            matching_target_id = None
            for a in assets:
                h = (a.hostname or a.container_name or "").lower()
                if target_name in h:
                    matching_target_id = str(a.id)
                    break
            if not matching_target_id and assets:
                matching_target_id = str(assets[0].id)

            G.add_node(
                emp_node_id,
                hostname=f"{emp.full_name} (@{emp.username})",
                ip_addresses=[f"identity:{emp.username}"],
                network_zones=["IDENTITY_PERIMETER"],
                role="COMPROMISED_IDENTITY",
                criticality=9,
                internet_exposed=True,
                trust_targets=[target_name],
                max_cvss=9.5,
                vuln_count=1,
                critical_vuln_count=1,
                risk_score=float(getattr(emp, "risk_score", 90.0) or 90.0),
                matched_rule=getattr(emp, "matched_attack_rule", "Weak Credential"),
            )

            if matching_target_id:
                G.add_edge(
                    emp_node_id,
                    matching_target_id,
                    edge_type="CREDENTIAL_COMPROMISE",
                    reason=f"Compromised credential ({getattr(emp, 'matched_attack_rule', 'Weak Credential')}) enables direct authenticated pivot to {target_name}",
                    weight=0.5,
                    ports=[22, 80, 443, 5000],
                    shared_zone="IDENTITY_PERIMETER",
                )

    # Pre-extract port lists once (fail fast if not loaded)
    # Using a try/except to give a clear error message
    try:
        port_lists = {str(a.id): [p.port for p in (a.ports or [])] for a in assets}
    except Exception as exc:
        raise RuntimeError(
            "asset.ports not eagerly loaded — call build_graph only after "
            f"selectinload(Asset.ports). Original error: {exc}"
        ) from exc

    # Add edges for every ordered pair
    asset_list = list(assets)
    for i, u in enumerate(asset_list):
        for j, v in enumerate(asset_list):
            if i == j:
                continue

            u_zones = set(u.network_zones or [])
            v_zones = set(v.network_zones or [])
            shared  = u_zones & v_zones

            if not shared:
                continue

            # Destination must have open ports (pre-extracted, no lazy load)
            v_ports = port_lists.get(str(v.id), [])
            if not v_ports:
                continue

            shared_zone = next(iter(shared))
            ports_str   = ",".join(str(p) for p in sorted(v_ports))

            v_hostname = v.hostname or v.container_name or ""
            is_trust   = (
                v_hostname in (u.trust_targets or [])
                or _has_ssrf_to(u, v_hostname, asset_vulns.get(u.id, []))
            )

            u_data = G.nodes[str(u.id)]
            v_data = G.nodes[str(v.id)]

            if is_trust:
                edge_type = "APP_TRUST_LINK"
                reason    = (
                    f"Shared subnet ({shared_zone}) + active application/credential "
                    f"trust to {v_hostname}:{ports_str}"
                )
                weight = max(0.5, 10.1 - v_data["max_cvss"] - 2.0)
            else:
                edge_type = "NETWORK_ROUTE"
                reason    = (
                    f"Layer-3 reachability on {shared_zone} to open ports {ports_str}"
                )
                weight = max(0.5, 10.1 - v_data["max_cvss"])

            G.add_edge(
                str(u.id), str(v.id),
                edge_type=edge_type,
                reason=reason,
                weight=weight,
                ports=sorted(v_ports),
                shared_zone=shared_zone,
            )

    log.info("Graph built: %d nodes, %d edges", G.number_of_nodes(), G.number_of_edges())
    return G


# ── Neo4j sync ────────────────────────────────────────────

async def sync_to_neo4j(G: nx.DiGraph) -> None:
    driver = await get_neo4j()
    if driver is None:
        log.debug("Neo4j unavailable — skipping graph sync")
        return
    try:
        async with driver.session() as session:
            for node_id, attrs in G.nodes(data=True):
                await session.run(
                    """
                    MERGE (a:Asset {id: $id})
                    SET a += $props
                    """,
                    id=node_id,
                    props={k: (v if not isinstance(v, list) else str(v))
                           for k, v in attrs.items()},
                )
            for src, dst, edata in G.edges(data=True):
                edge_type = edata.get("edge_type", "CONNECTED")
                await session.run(
                    f"""
                    MATCH (a:Asset {{id: $src}}), (b:Asset {{id: $dst}})
                    MERGE (a)-[r:{edge_type}]->(b)
                    SET r.weight = $weight, r.reason = $reason
                    """,
                    src=src, dst=dst,
                    weight=edata.get("weight", 1.0),
                    reason=edata.get("reason", ""),
                )
        log.info("Neo4j sync complete")
    except Exception as exc:
        log.warning("Neo4j sync failed (non-fatal): %s", exc)


# ── Graph → React Flow payload ────────────────────────────

_TIER_X: Dict[str, float] = {
    "COMPROMISED_IDENTITY": 60.0,
    "ENTRY_POINT":          420.0,
    "PIVOT_SERVER":         780.0,
    "CRITICAL_ASSET":       1140.0,
    "STANDARD":             780.0,
}

def graph_to_react_flow(
    G: nx.DiGraph,
    blocked_edges: Optional[set] = None,
    sim_states:    Optional[Dict[str, str]] = None,
) -> Dict:
    """Serialise graph to {nodes, edges} for the React Flow canvas with centered tier alignment."""
    blocked_edges = blocked_edges or set()
    sim_states    = sim_states    or {}

    # Group nodes by role to dynamically compute clean vertical centering per tier
    role_order = ["COMPROMISED_IDENTITY", "ENTRY_POINT", "PIVOT_SERVER", "CRITICAL_ASSET", "STANDARD"]
    role_nodes: Dict[str, List] = {r: [] for r in role_order}
    for node_id, attrs in G.nodes(data=True):
        role = attrs.get("role", "STANDARD")
        if role not in role_nodes:
            role_nodes[role] = []
        role_nodes[role].append((node_id, attrs))

    # Calculate spine height & center line
    row_height = 200.0
    max_k = max((len(nl) for nl in role_nodes.values() if nl), default=1)
    mid_y = 140.0 + ((max_k - 1) * row_height) / 2.0

    nodes = []
    for role, nlist in role_nodes.items():
        if not nlist:
            continue
        k = len(nlist)
        x = _TIER_X.get(role, 780.0)
        start_y = mid_y - ((k - 1) * row_height) / 2.0

        for idx, (node_id, attrs) in enumerate(nlist):
            y = round(start_y + idx * row_height, 1)
            nodes.append({
                "id":       node_id,
                "type":     "securityAsset",
                "position": {"x": x, "y": y},
                "data": {
                    "label":            attrs.get("hostname", node_id),
                    "hostname":         attrs.get("hostname", ""),
                    "ip_addresses":     attrs.get("ip_addresses", []),
                    "network_zones":    attrs.get("network_zones", []),
                    "role":             role,
                    "criticality":      attrs.get("criticality", 5),
                    "internet_exposed": attrs.get("internet_exposed", False),
                    "risk_score":       attrs.get("risk_score", 0.0),
                    "cve_count":        attrs.get("vuln_count", 0),
                    "critical_cve_count": attrs.get("critical_vuln_count", 0),
                    "simulation_state": sim_states.get(node_id),
                },
            })

    edges = []
    for src, dst, edata in G.edges(data=True):
        eid = f"{src}->{dst}"
        edges.append({
            "id":       eid,
            "source":   src,
            "target":   dst,
            "type":     "attackPath",
            "animated": edata.get("edge_type") in ("APP_TRUST_LINK", "CREDENTIAL_COMPROMISE") and eid not in blocked_edges,
            "data": {
                "edge_type":  edata.get("edge_type", "NETWORK_ROUTE"),
                "reason":     edata.get("reason", ""),
                "weight":     edata.get("weight", 1.0),
                "ports":      edata.get("ports", []),
                "blocked":    eid in blocked_edges,
            },
        })

    return {"nodes": nodes, "edges": edges}
