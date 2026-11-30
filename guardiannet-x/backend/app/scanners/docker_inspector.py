"""
GuardianNet X — Docker Inspector
Discovers containers labelled guardiannet.managed=true via httpx UDS.

Key design rules:
  - One ContainerMeta per container_id (not per IP).
  - ip_to_meta maps EVERY IP of a container to the SAME ContainerMeta.
  - network_zones are cleaned to short labels: "DMZ", "INTERNAL", etc.
  - Only managed lab containers are returned; backend/gateway IPs
    are excluded so nmap results are filtered to exactly 3 targets.
"""
import logging
import os
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import httpx

log = logging.getLogger(__name__)

DOCKER_SOCK   = "/var/run/docker.sock"
MANAGED_LABEL = "guardiannet.managed"


# ── Low-level httpx UDS helpers ───────────────────────────

def _docker_get(path: str) -> Any:
    """GET request to Docker daemon via Unix socket."""
    transport = httpx.HTTPTransport(uds=DOCKER_SOCK)
    with httpx.Client(transport=transport, timeout=10.0) as client:
        resp = client.get(f"http://localhost{path}")
        resp.raise_for_status()
        return resp.json()


def _docker_post(path: str, json: Optional[Dict] = None) -> Any:
    """POST request to Docker daemon via Unix socket."""
    transport = httpx.HTTPTransport(uds=DOCKER_SOCK)
    with httpx.Client(transport=transport, timeout=30.0) as client:
        resp = client.post(f"http://localhost{path}", json=json or {})
        resp.raise_for_status()
        return resp.text


# ── Zone label normalisation ──────────────────────────────

def _zone_label(net_name: str) -> str:
    """
    Map Docker network name to a short, clean zone label.
    E.g. "guardiannet-x_dmz_net" → "DMZ"
         "guardiannet-x_internal_net" → "INTERNAL"
         "guardiannet-x_mgmt_net" → "MGMT"
    """
    n = net_name.lower()
    if "dmz" in n:
        return "DMZ"
    if "internal" in n:
        return "INTERNAL"
    if "mgmt" in n or "management" in n:
        return "MGMT"
    # Strip project prefix and "_net" suffix for anything else
    # e.g. "guardiannet-x_foo_net" → "FOO"
    parts = n.split("_")
    meaningful = [p for p in parts if p not in ("guardiannet", "x", "net", "")]
    return "_".join(meaningful).upper() if meaningful else net_name.upper()


# ── Data class ────────────────────────────────────────────

@dataclass
class ContainerMeta:
    container_id:    str                     # short 12-char ID — dedup key
    container_name:  str
    image_name:      str                     # full image tag for Trivy
    image_id:        str                     # full image SHA (Trivy fallback)
    hostname:        str
    # Raw net_name → ipv4
    network_ips:     Dict[str, str]          = field(default_factory=dict)
    # Clean zone labels: ["DMZ", "INTERNAL"]
    network_zones:   List[str]               = field(default_factory=list)
    # All IPv4 addresses (all networks)
    ip_addresses:    List[str]               = field(default_factory=list)
    role:            str                     = "STANDARD"
    criticality:     int                     = 5
    zone:            str                     = ""
    trust_targets:   List[str]               = field(default_factory=list)
    internet_exposed: bool                   = False


# ── Main inspection ────────────────────────────────────────

def inspect_lab_containers() -> List[ContainerMeta]:
    """
    Returns one ContainerMeta per container_id for every running container
    with label guardiannet.managed=true.

    Multi-homed containers (like exposed-web on both dmz_net and internal_net)
    are returned as a SINGLE entry with all IPs merged.
    """
    if not os.path.exists(DOCKER_SOCK):
        raise RuntimeError(
            f"Docker socket not found at {DOCKER_SOCK}. "
            "Add 'volumes: - /var/run/docker.sock:/var/run/docker.sock' to the backend service."
        )

    try:
        containers_raw = _docker_get(
            "/containers/json?filters="
            + urllib.parse.quote(
                f'{{"label":["{MANAGED_LABEL}=true"],"status":["running"]}}'
            )
        )
    except Exception as exc:
        raise RuntimeError(f"Cannot list Docker containers via socket: {exc}") from exc

    results: List[ContainerMeta] = []

    for c in containers_raw:
        full_id = c.get("Id", "")
        cid     = full_id[:12]
        cname   = (c.get("Names", [""])[0] or "").lstrip("/")

        # Fetch full inspect for network + config details
        try:
            details = _docker_get(f"/containers/{full_id}/json")
        except Exception as exc:
            log.warning("Cannot inspect container %s: %s", cname, exc)
            continue

        hostname   = details.get("Config", {}).get("Hostname", cname)
        labels     = details.get("Config", {}).get("Labels", {}) or {}
        net_config = details.get("NetworkSettings", {}).get("Networks", {})

        # --- Image name + ID for Trivy ---
        # Prefer RepoTags[0], fall back to full image ID
        image_detail = details.get("Image", "")  # this is the full sha256
        image_name_raw = c.get("Image", "unknown")
        # For Trivy: use the short image name (repo:tag) if available,
        # otherwise use the sha256 ID directly
        image_name = image_name_raw

        # --- Network info (merge all networks into one entry) ---
        network_ips:   Dict[str, str] = {}
        network_zones: List[str]      = []
        all_ips:       List[str]      = []

        for net_name, net_data in net_config.items():
            ipv4 = net_data.get("IPAddress", "")
            zone = _zone_label(net_name)
            network_zones.append(zone)
            if ipv4:
                network_ips[zone] = ipv4   # keyed by clean zone label
                all_ips.append(ipv4)

        # --- Labels ---
        role        = labels.get("guardiannet.role", "STANDARD")
        criticality = int(labels.get("guardiannet.criticality", "5"))
        zone_label  = labels.get("guardiannet.zone", "")
        raw_trust   = labels.get("guardiannet.trust_targets", "")
        trust_targets = [t.strip() for t in raw_trust.split(",") if t.strip()]
        internet_exposed = "DMZ" in network_zones

        meta = ContainerMeta(
            container_id=cid,
            container_name=cname,
            image_name=image_name,
            image_id=image_detail,          # sha256 for Trivy fallback
            hostname=hostname,
            network_ips=network_ips,
            network_zones=network_zones,
            ip_addresses=all_ips,
            role=role,
            criticality=criticality,
            zone=zone_label,
            trust_targets=trust_targets,
            internet_exposed=internet_exposed,
        )
        results.append(meta)
        log.info(
            "Inspected: %-20s  IPs=%-35s  zones=%-20s  role=%s",
            cname, str(all_ips), str(network_zones), role,
        )

    log.info("Docker inspector: %d managed containers", len(results))
    return results


def build_ip_to_meta(containers: List[ContainerMeta]) -> Dict[str, ContainerMeta]:
    """
    Map every IP of every container to its ContainerMeta.
    Multi-homed containers map BOTH IPs to the same object.
    """
    mapping: Dict[str, ContainerMeta] = {}
    for cm in containers:
        for ip in cm.ip_addresses:
            mapping[ip] = cm
    return mapping
