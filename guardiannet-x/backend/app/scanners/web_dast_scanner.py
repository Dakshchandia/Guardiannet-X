"""
GuardianNet X — Web DAST Scanner (Stage: ASSESS)
Probes HTTP endpoints on each managed asset using real httpx checks.
Uses pre-loaded port lists (passed from the pipeline) to avoid
lazy-loading ORM relationships in an async context.
"""
import logging
import uuid
from typing import Dict, List, Optional, Tuple

import httpx

from app.core.events import EventBroadcaster
from app.models.db_models import Asset, Vulnerability

log = logging.getLogger(__name__)

HTTP_PORTS = {80, 443, 3000, 5000, 8080}
TIMEOUT    = httpx.Timeout(10.0)


# ── Vulnerability factory ─────────────────────────────────

def _vuln(
    asset_id: str, vuln_id: str, title: str, description: str,
    severity: str, cvss: float,
    attack_vector: str = "NETWORK",
    exploit: bool = False,
) -> Vulnerability:
    return Vulnerability(
        id=str(uuid.uuid4()),
        asset_id=asset_id,
        source="WEB_DAST",
        vuln_id=vuln_id,
        title=title,
        description=description,
        severity=severity,
        cvss_score=cvss,
        attack_vector=attack_vector,
        exploit_available=exploit,
    )


# ── Per-URL probes ────────────────────────────────────────

async def _probe_url(
    asset_id: str,
    base_url: str,
    client: httpx.AsyncClient,
) -> List[Vulnerability]:
    findings: List[Vulnerability] = []

    # 1. Security headers check
    try:
        r = await client.get(f"{base_url}/", follow_redirects=True)
        hdrs = {k.lower(): v for k, v in r.headers.items()}

        if "content-security-policy" not in hdrs:
            findings.append(_vuln(
                asset_id, "DAST-HDR-CSP",
                "Missing Content-Security-Policy Header",
                f"{base_url}/ lacks CSP header — vulnerable to XSS/data-injection.",
                "MEDIUM", 5.3,
            ))

        if "strict-transport-security" not in hdrs or "x-frame-options" not in hdrs:
            findings.append(_vuln(
                asset_id, "DAST-HDR-CLICKJACK",
                "Missing HSTS / X-Frame-Options",
                f"{base_url}/ missing HSTS and/or X-Frame-Options.",
                "MEDIUM", 5.0,
            ))

        server_hdr = hdrs.get("server", "")
        if any(c.isdigit() for c in server_hdr):
            findings.append(_vuln(
                asset_id, "DAST-BANNER-LEAK",
                f"Verbose Server Banner: {server_hdr!r}",
                f"Server header leaks version: {server_hdr!r}",
                "LOW", 3.7,
            ))

    except httpx.RequestError as exc:
        log.debug("DAST root probe failed for %s: %s", base_url, exc)
        return findings   # host unreachable — return early

    # 2. Debug/env endpoint — info leak
    try:
        r2 = await client.get(f"{base_url}/debug/env", follow_redirects=False)
        if r2.status_code == 200:
            body = r2.text[:500]
            findings.append(_vuln(
                asset_id, "DAST-INFO-LEAK",
                "Unauthenticated Debug/Env Endpoint",
                f"GET {base_url}/debug/env → 200 OK. Leaks: {body[:200]}",
                "HIGH", 7.5, exploit=True,
            ))
    except httpx.RequestError:
        pass

    # 3. SSRF via /api/proxy — use the actual container hostname
    ssrf_target = "http://internal-app:5000/api/v1/internal/records"
    try:
        r3 = await client.get(
            f"{base_url}/api/proxy",
            params={"target": ssrf_target},
            follow_redirects=False,
        )
        if r3.status_code == 200 and len(r3.content) > 10:
            findings.append(_vuln(
                asset_id, "DAST-SSRF-PIVOT",
                "Critical SSRF — Lateral Pivot Confirmed",
                f"GET {base_url}/api/proxy?target={ssrf_target} → 200 OK "
                f"({len(r3.content)} bytes of internal data returned). "
                "Attacker can pivot from DMZ to internal_net services.",
                "CRITICAL", 9.8, exploit=True,
            ))
    except httpx.RequestError:
        pass

    # 4. Unauthenticated internal API
    try:
        r4 = await client.get(f"{base_url}/api/v1/internal/records", follow_redirects=False)
        if r4.status_code == 200:
            findings.append(_vuln(
                asset_id, "DAST-UNAUTH-API",
                "Unauthenticated Internal API — Financial Records Exposed",
                f"GET {base_url}/api/v1/internal/records → 200 OK with no auth.",
                "CRITICAL", 9.1, exploit=True,
            ))
    except httpx.RequestError:
        pass

    return findings


# ── Engine 4: Company Portal DAST Probe ───────────────────

async def _probe_company_portal(
    client: httpx.AsyncClient,
    target_asset_id: str,
) -> List[Vulnerability]:
    """
    Active DAST probe against NovaCorp Employee Hub running on port 3000.
    Checks security headers, verbose framework banners, and unauthenticated endpoints.
    """
    findings: List[Vulnerability] = []
    urls = [
        "http://company-portal:3000",
        "http://novacorp-company-portal:3000",
        "http://172.30.0.10:3000",
        "http://localhost:3000",
    ]
    live_url = None
    for u in urls:
        try:
            r = await client.get(f"{u}/", timeout=2.0)
            if r.status_code in (200, 301, 302):
                live_url = u
                break
        except Exception:
            continue

    if not live_url:
        return findings

    try:
        r = await client.get(f"{live_url}/", follow_redirects=True)
        hdrs = {k.lower(): v for k, v in r.headers.items()}

        if "content-security-policy" not in hdrs:
            findings.append(_vuln(
                target_asset_id, "PORTAL-DAST-CSP",
                "Missing Content-Security-Policy (Company Portal)",
                f"{live_url}/ lacks Content-Security-Policy — sensitive corporate employee hub exposed to cross-site scripting.",
                "MEDIUM", 5.8,
            ))

        if "strict-transport-security" not in hdrs:
            findings.append(_vuln(
                target_asset_id, "PORTAL-DAST-HSTS",
                "Missing Strict-Transport-Security (Company Portal)",
                f"{live_url}/ served without HSTS enforcement over plaintext HTTP.",
                "LOW", 3.8,
            ))

        if "x-content-type-options" not in hdrs:
            findings.append(_vuln(
                target_asset_id, "PORTAL-DAST-MIME-SNIFF",
                "Missing X-Content-Type-Options: nosniff",
                f"{live_url}/ does not enforce MIME-type sniffing protection.",
                "LOW", 3.5,
            ))

        server_hdr = hdrs.get("server", "")
        if server_hdr:
            findings.append(_vuln(
                target_asset_id, "PORTAL-BANNER-LEAK",
                f"Verbose Portal Webserver Banner: {server_hdr}",
                f"{live_url}/ server header leaks webserver technology: {server_hdr}",
                "LOW", 3.2,
            ))
    except Exception as exc:
        log.debug("Company Portal probe exception: %s", exc)

    return findings


# ── Public entrypoint ─────────────────────────────────────

async def run_web_dast_scan(
    assets: List[Asset],
    broadcaster: EventBroadcaster,
    # Pre-loaded port data: {asset_id: [port_number, ...]}
    # Passed from the pipeline so we don't trigger lazy-load on asset.ports
    asset_ports: Optional[Dict[str, List[int]]] = None,
) -> Dict[str, List[Vulnerability]]:
    """
    Probe every asset that has at least one HTTP port open.
    asset_ports avoids ORM lazy-load issues; falls back to asset.ports
    if not provided (only safe if ports are eagerly loaded).
    """
    results: Dict[str, List[Vulnerability]] = {}
    probe_targets: List[Tuple[str, str]] = []   # (asset_id, base_url)

    for asset in assets:
        # Resolve open ports from pre-loaded dict or ORM relationship
        if asset_ports and asset.id in asset_ports:
            open_ports = set(asset_ports[asset.id])
        else:
            try:
                open_ports = {p.port for p in (asset.ports or [])}
            except Exception:
                open_ports = set()

        http_port_matches = sorted(open_ports & HTTP_PORTS)
        if not http_port_matches:
            continue

        # Pick the right IP for each port:
        # - port 8080 → DMZ IP (172.28.1.x) for exposed-web
        # - port 5000 → INTERNAL IP (172.28.2.x) for internal-app
        for port in http_port_matches:
            ip = _pick_ip_for_port(asset, port)
            if ip:
                scheme = "https" if port == 443 else "http"
                probe_targets.append((asset.id, f"{scheme}://{ip}:{port}"))

    if not probe_targets:
        await broadcaster.emit(
            "ASSESS", 48,
            "DAST: no HTTP ports on managed assets — skipping web probe",
        )
        return results

    async with httpx.AsyncClient(
        timeout=TIMEOUT,
        verify=False,
        follow_redirects=False,
    ) as client:
        for idx, (asset_id, base_url) in enumerate(probe_targets, 1):
            pct = 45 + int((idx / len(probe_targets)) * 10)
            await broadcaster.emit(
                "ASSESS", pct,
                f"DAST probing {base_url} ({idx}/{len(probe_targets)})",
            )
            try:
                vulns = await _probe_url(asset_id, base_url, client)
            except Exception as exc:
                log.warning("DAST probe error for %s: %s", base_url, exc)
                vulns = []

            existing = results.get(asset_id, [])
            existing.extend(vulns)
            results[asset_id] = existing

            crit = sum(1 for v in vulns if v.severity == "CRITICAL")
            await broadcaster.emit(
                "ASSESS", pct,
                f"DAST {base_url}: {len(vulns)} findings ({crit} CRITICAL)",
            )

        # Engine 4: Active NovaCorp Company Portal (:3000) Probe
        target_asset_id = assets[0].id if assets else None
        for a in assets:
            if "exposed" in (a.hostname or "").lower() or "entry" in (a.role or "").lower():
                target_asset_id = a.id
                break
        if target_asset_id:
            portal_vulns = await _probe_company_portal(client, target_asset_id)
            if portal_vulns:
                results.setdefault(target_asset_id, []).extend(portal_vulns)
                await broadcaster.emit(
                    "ASSESS", 55,
                    f"DAST probed NovaCorp Portal (:3000): {len(portal_vulns)} security header findings",
                )

    return results


def _pick_ip_for_port(asset: Asset, port: int) -> Optional[str]:
    """
    Pick the best IP to probe for a given port.
    - For port 8080 (exposed-web web traffic): prefer DMZ IP (172.28.1.x)
    - For port 5000 (internal-app): prefer INTERNAL IP (172.28.2.x)
    - Default: first available IP
    """
    ips = asset.ip_addresses or []
    if not ips:
        return None

    if port == 8080:
        # Prefer DMZ (172.28.1.x) — backend can reach it on dmz_net
        for ip in ips:
            if ip.startswith("172.28.1."):
                return ip

    if port == 5000:
        # Prefer internal (172.28.2.x)
        for ip in ips:
            if ip.startswith("172.28.2."):
                return ip

    return ips[0]
