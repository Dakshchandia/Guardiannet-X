"""
GuardianNet X — Trivy Scanner (Stage: ASSESS)
Runs `trivy image --format json --scanners vuln,misconfig` per unique
container image and maps results to Vulnerability ORM objects.
"""
import asyncio
import json
import logging
import uuid
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from app.core.events import EventBroadcaster
from app.models.db_models import Vulnerability

log = logging.getLogger(__name__)

_SEV_MAP = {
    "CRITICAL": "CRITICAL",
    "HIGH":     "HIGH",
    "MEDIUM":   "MEDIUM",
    "LOW":      "LOW",
    "UNKNOWN":  "LOW",
    "NEGLIGIBLE": "LOW",
}

def _normalise_sev(s: str) -> str:
    return _SEV_MAP.get(s.upper(), "MEDIUM")


async def _run_trivy(image_ref: str) -> Optional[Dict]:
    """
    Run trivy image on `image_ref`.
    image_ref can be a repo:tag name OR a sha256 ID — trivy handles both.
    """
    cmd = [
        "trivy", "image",
        "--format", "json",
        "--scanners", "vuln,misconfig",
        "--severity", "CRITICAL,HIGH,MEDIUM,LOW",
        "--quiet",
        "--timeout", "5m",
        image_ref,
    ]
    log.info("trivy: %s", " ".join(cmd))
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=360)
    except asyncio.TimeoutError:
        log.error("trivy timed out for image: %s", image_ref)
        return None
    except FileNotFoundError:
        raise RuntimeError("trivy binary not found — ensure Trivy is installed in the backend image")

    if proc.returncode not in (0, 1):
        log.error("trivy exit %d for %s: %s", proc.returncode, image_ref,
                  stderr.decode("utf-8", errors="replace")[:300])
        return None

    raw = stdout.decode("utf-8", errors="replace").strip()
    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        log.error("trivy JSON parse error for %s: %s", image_ref, exc)
        return None


def _has_exploit(vuln_dict: Dict) -> bool:
    """
    Return True only if Trivy reports an actual exploit reference —
    either an exploit-db/metasploit URL in References, or a known
    exploit marker in the VendorSeverity / Vulnerabilities data.
    Previously this was incorrectly True whenever an NVD CVSS entry existed.
    """
    for ref in (vuln_dict.get("References") or []):
        ref_lower = ref.lower()
        if any(x in ref_lower for x in ("exploit-db", "exploitdb", "metasploit",
                                         "packetstorm", "0day", "poc")):
            return True
    # Trivy >= 0.44 surfaces ExploitabilityScore separately
    for src_data in (vuln_dict.get("CVSS") or {}).values():
        es = src_data.get("ExploitabilityScore") or src_data.get("exploitabilityScore") or 0
        try:
            if float(es) >= 3.9:   # CVSS v3: 3.9 = "Proof-of-concept" threshold
                return True
        except (TypeError, ValueError):
            pass
    return False


def _extract_vulns(trivy_json: Dict, asset_id: str) -> List[Vulnerability]:
    vulns: List[Vulnerability] = []
    seen: set = set()

    for result in trivy_json.get("Results", []):
        # ── Package CVEs ──────────────────────────────────
        for v in result.get("Vulnerabilities") or []:
            cve_id = v.get("VulnerabilityID", "")
            pkg    = v.get("PkgName", "")
            key    = (cve_id, pkg)
            if not cve_id or key in seen:
                continue
            seen.add(key)

            sev  = _normalise_sev(v.get("Severity", "UNKNOWN"))
            cvss = 0.0
            cvss_vector = None
            attack_vector = "UNKNOWN"

            for src in ("nvd", "redhat", "ghsa"):
                src_data = v.get("CVSS", {}).get(src, {})
                v3score  = src_data.get("V3Score") or src_data.get("v3Score")
                v3vec    = src_data.get("V3Vector") or src_data.get("v3Vector")
                if v3score is not None:
                    cvss        = float(v3score)
                    cvss_vector = v3vec
                    if v3vec:
                        if "AV:N" in v3vec:  attack_vector = "NETWORK"
                        elif "AV:A" in v3vec: attack_vector = "ADJACENT"
                        elif "AV:L" in v3vec: attack_vector = "LOCAL"
                    break

            vuln = Vulnerability(
                id=str(uuid.uuid4()),
                asset_id=asset_id,
                source="TRIVY_CVE",
                vuln_id=cve_id,
                title=v.get("Title") or cve_id,
                description=(v.get("Description") or "")[:2000],
                severity=sev,
                cvss_score=cvss,
                cvss_vector=cvss_vector,
                attack_vector=attack_vector,
                package_name=pkg,
                installed_version=v.get("InstalledVersion"),
                fixed_version=v.get("FixedVersion"),
                exploit_available=_has_exploit(v),
            )
            vulns.append(vuln)

        # ── Misconfigurations ─────────────────────────────
        for m in result.get("Misconfigurations") or []:
            mid = m.get("ID") or m.get("id") or f"MISC-{uuid.uuid4().hex[:8]}"
            if mid in seen:
                continue
            seen.add(mid)
            sev  = _normalise_sev(m.get("Severity", "MEDIUM"))
            cvss = {"CRITICAL": 9.0, "HIGH": 7.5, "MEDIUM": 5.0, "LOW": 2.5}.get(sev, 5.0)
            vuln = Vulnerability(
                id=str(uuid.uuid4()),
                asset_id=asset_id,
                source="TRIVY_MISCONFIG",
                vuln_id=mid,
                title=m.get("Title") or mid,
                description=(m.get("Description") or m.get("Message") or "")[:2000],
                severity=sev,
                cvss_score=cvss,
                attack_vector="LOCAL",
                exploit_available=False,
            )
            vulns.append(vuln)

    return vulns


async def run_trivy_scan(
    # {asset_id: (image_name, image_id)}  — image_id is sha256 fallback
    asset_images: Dict[str, tuple],
    broadcaster: EventBroadcaster,
) -> Dict[str, List[Vulnerability]]:
    """
    Scan each unique image once; map results back to asset IDs.
    Tries image_name first; if that returns no results, falls back to image_id.
    Returns {asset_id: [Vulnerability, ...]}.
    """
    # Deduplicate by image_name (or image_id if name is unknown)
    image_to_assets: Dict[str, List[str]] = {}
    for asset_id, (img_name, img_id) in asset_images.items():
        # Use image_name as primary key; fall back to image_id
        key = img_name if img_name and img_name != "unknown" else img_id
        image_to_assets.setdefault(key, []).append(asset_id)

    results: Dict[str, List[Vulnerability]] = {aid: [] for aid in asset_images}
    total = len(image_to_assets)

    for idx, (image_ref, asset_ids) in enumerate(image_to_assets.items(), 1):
        pct = 25 + int((idx / total) * 20)
        await broadcaster.emit("ASSESS", pct, f"Trivy scanning {image_ref} ({idx}/{total})")

        trivy_data = await _run_trivy(image_ref)

        # If image_name scan returned no results, try with the sha256 ID
        if trivy_data is None or not trivy_data.get("Results"):
            # Find an image_id fallback
            fallback = None
            for aid in asset_ids:
                _, img_id = asset_images[aid]
                if img_id and img_id != image_ref:
                    fallback = img_id
                    break
            if fallback:
                log.info("Trivy: retrying %s with image ID %s", image_ref, fallback[:20])
                trivy_data = await _run_trivy(fallback)

        if trivy_data is None:
            await broadcaster.emit("ASSESS", pct, f"Trivy returned no data for {image_ref}")
            continue

        primary_id = asset_ids[0]
        vulns      = _extract_vulns(trivy_data, primary_id)

        for asset_id in asset_ids:
            if asset_id == primary_id:
                results[asset_id] = vulns
            else:
                cloned = [
                    Vulnerability(
                        id=str(uuid.uuid4()),
                        asset_id=asset_id,
                        source=v.source,
                        vuln_id=v.vuln_id,
                        title=v.title,
                        description=v.description,
                        severity=v.severity,
                        cvss_score=v.cvss_score,
                        cvss_vector=v.cvss_vector,
                        attack_vector=v.attack_vector,
                        package_name=v.package_name,
                        installed_version=v.installed_version,
                        fixed_version=v.fixed_version,
                        exploit_available=v.exploit_available,
                    )
                    for v in vulns
                ]
                results[asset_id] = cloned

        crit_count = sum(1 for v in vulns if v.severity == "CRITICAL")
        await broadcaster.emit(
            "ASSESS", pct,
            f"Trivy {image_ref}: {len(vulns)} findings ({crit_count} CRITICAL)",
        )

    return results
