"""
GuardianNet X — Nmap Scanner (Stage: DISCOVER)
Runs real `nmap -sV -Pn --open` and returns exactly one NmapHost
per managed lab container (deduplicated by container_id).

Filtering rules:
  1. Only keep nmap hosts whose IP appears in ip_to_meta (managed containers).
     This excludes Docker bridge gateways (*.1) and the backend scanner.
  2. Multi-homed containers (exposed-web on 172.28.1.10 AND 172.28.2.10)
     are merged into ONE NmapHost using the ContainerMeta as the dedup key
     (by container_id).  Ports from both IPs are combined and deduplicated.
  3. The canonical hostname is taken from ContainerMeta.container_name,
     not from nmap's reverse-DNS (which may resolve unreliably inside Docker).
"""
import asyncio
import logging
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from app.core.config import settings
from app.core.events import EventBroadcaster
from app.scanners.docker_inspector import ContainerMeta, build_ip_to_meta

log = logging.getLogger(__name__)


@dataclass
class NmapPort:
    port:         int
    protocol:     str = "tcp"
    state:        str = "open"
    service_name: str = ""
    product:      str = ""
    version:      str = ""
    cpe:          str = ""


@dataclass
class NmapHost:
    ip:              str                       # primary IP (first seen)
    hostname:        str               = ""    # from ContainerMeta.container_name
    os_fingerprint:  str               = ""
    ports:           List[NmapPort]    = field(default_factory=list)
    container_meta:  Optional[ContainerMeta] = None


def _assert_subnets_safe(subnets: List[str]) -> None:
    for s in subnets:
        if not s.strip().startswith("172.28."):
            raise ValueError(
                f"SECURITY: Subnet {s!r} is outside the allowed lab range 172.28.0.0/16."
            )


def _parse_xml(xml_data: str, ip_to_meta: Dict[str, ContainerMeta]) -> List[NmapHost]:
    """
    Parse nmap XML and return one NmapHost per managed container.

    Multi-homed containers: when two nmap hosts map to the same container_id,
    they are merged — ports from both IPs are combined and deduplicated.
    Hosts with no matching ContainerMeta (gateways, backend self) are dropped.
    """
    # container_id → NmapHost (dedup accumulator)
    merged: Dict[str, NmapHost] = {}

    try:
        root = ET.fromstring(xml_data)
    except ET.ParseError as exc:
        log.error("Failed to parse Nmap XML: %s", exc)
        return []

    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        if status_el is None or status_el.get("state") != "up":
            continue

        ip = ""
        for addr in host_el.findall("address"):
            if addr.get("addrtype") == "ipv4":
                ip = addr.get("addr", "")
                break
        if not ip:
            continue

        # === FILTER: only keep IPs that belong to a managed container ===
        cm = ip_to_meta.get(ip)
        if cm is None:
            log.debug("Skipping non-managed IP: %s (gateway/backend/unknown)", ip)
            continue

        # === DEDUP: merge by container_id ===
        dedup_key = cm.container_id

        # Parse ports from this nmap host record
        ports: List[NmapPort] = []
        for port_el in host_el.findall("ports/port"):
            st = port_el.find("state")
            if st is None or st.get("state") != "open":
                continue
            svc = port_el.find("service")
            cpe_texts = [
                c.text or ""
                for c in (port_el.findall("service/cpe") if svc is not None else [])
            ]
            ports.append(NmapPort(
                port=int(port_el.get("portid", 0)),
                protocol=port_el.get("protocol", "tcp"),
                state="open",
                service_name=svc.get("name", "")    if svc is not None else "",
                product=svc.get("product", "")       if svc is not None else "",
                version=svc.get("version", "")       if svc is not None else "",
                cpe=" | ".join(cpe_texts),
            ))

        # OS fingerprint (usually empty inside containers)
        os_fp = ""
        osmatch = host_el.find("os/osmatch")
        if osmatch is not None:
            os_fp = osmatch.get("name", "")

        if dedup_key in merged:
            # Merge: add any new ports not already seen
            existing_ports = {(p.port, p.protocol) for p in merged[dedup_key].ports}
            for p in ports:
                if (p.port, p.protocol) not in existing_ports:
                    merged[dedup_key].ports.append(p)
                    existing_ports.add((p.port, p.protocol))
            log.debug(
                "Merged duplicate nmap host %s into container %s (%s)",
                ip, cm.container_name, dedup_key,
            )
        else:
            # First time we see this container — use container_name as hostname
            host = NmapHost(
                ip=ip,
                hostname=cm.container_name,    # authoritative name from Docker
                os_fingerprint=os_fp,
                ports=ports,
                container_meta=cm,
            )
            merged[dedup_key] = host
            log.info(
                "nmap host: %-20s  ip=%-15s  ports=%s",
                cm.container_name, ip, [p.port for p in ports],
            )

    return list(merged.values())


async def run_nmap_scan(
    subnets: List[str],
    ip_to_meta: Dict[str, ContainerMeta],
    broadcaster: EventBroadcaster,
) -> List[NmapHost]:
    """
    Execute real nmap and return one NmapHost per managed container.
    Gateways and non-managed hosts are silently filtered out.
    """
    _assert_subnets_safe(subnets)

    cmd = [
        "nmap",
        "-sV", "--version-intensity", "5",
        "-Pn", "--open",
        "-T4",
        "--host-timeout", "30s",
        "-oX", "-",
    ] + subnets

    await broadcaster.emit("DISCOVER", 5, f"Running: {' '.join(cmd)}")

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except FileNotFoundError:
        raise RuntimeError("nmap binary not found in backend container.")

    stdout_chunks: List[bytes] = []
    stderr_lines:  List[str]   = []

    async def _drain_stderr() -> None:
        assert proc.stderr
        async for line in proc.stderr:
            decoded = line.decode("utf-8", errors="replace").rstrip()
            stderr_lines.append(decoded)
            if decoded:
                await broadcaster.emit("DISCOVER", 10, f"nmap: {decoded[:120]}")

    async def _drain_stdout() -> None:
        assert proc.stdout
        while True:
            chunk = await proc.stdout.read(65536)
            if not chunk:
                break
            stdout_chunks.append(chunk)

    try:
        await asyncio.wait_for(
            asyncio.gather(_drain_stderr(), _drain_stdout()),
            timeout=300,
        )
        await proc.wait()
    except asyncio.TimeoutError:
        proc.kill()
        raise RuntimeError("nmap scan timed out after 300 seconds")

    if proc.returncode not in (0, 1):
        err = "\n".join(stderr_lines[-5:])
        raise RuntimeError(f"nmap exited {proc.returncode}: {err[:400]}")

    xml_data = b"".join(stdout_chunks).decode("utf-8", errors="replace")
    hosts    = _parse_xml(xml_data, ip_to_meta)

    managed_names = [h.hostname for h in hosts]
    await broadcaster.emit(
        "DISCOVER", 20,
        f"Nmap: {len(hosts)} managed containers discovered "
        f"({', '.join(managed_names)}) — "
        f"{sum(len(h.ports) for h in hosts)} open ports",
    )
    return hosts
