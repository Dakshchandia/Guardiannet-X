"""
GuardianNet X — NVD CVE 2.0 API Client (Stage: ASSESS enrichment)
Fetches CVSS v3.1 data for real CVE-* IDs, caches in PostgreSQL,
respects rate limits with exponential backoff on 429.
"""
import asyncio
import logging
from datetime import datetime, timezone
from typing import Dict, List, Optional

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.events import EventBroadcaster
from app.models.db_models import NvdCache, Vulnerability

log = logging.getLogger(__name__)

MAX_ENRICH   = 25     # top N CVEs to enrich per scan
CACHE_TTL_H  = 72     # hours before re-fetching from NVD


async def _load_cache(db: AsyncSession, cve_id: str) -> Optional[NvdCache]:
    result = await db.execute(select(NvdCache).where(NvdCache.cve_id == cve_id))
    cached = result.scalar_one_or_none()
    if cached is None:
        return None
    age_hours = (datetime.now(timezone.utc) - cached.fetched_at).total_seconds() / 3600
    return cached if age_hours < CACHE_TTL_H else None


async def _fetch_nvd(cve_id: str) -> Optional[Dict]:
    headers: Dict[str, str] = {"Accept": "application/json"}
    if settings.NVD_API_KEY:
        headers["apiKey"] = settings.NVD_API_KEY

    for attempt in range(5):
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                resp = await client.get(
                    settings.NVD_BASE_URL,
                    params={"cveId": cve_id},
                    headers=headers,
                )
            if resp.status_code == 200:
                return resp.json()
            elif resp.status_code == 429:
                wait = min(60.0, settings.NVD_RATE_DELAY * (2 ** attempt))
                log.warning("NVD 429 for %s — waiting %.1fs (attempt %d/5)",
                            cve_id, wait, attempt + 1)
                await asyncio.sleep(wait)
            elif resp.status_code == 404:
                log.debug("CVE %s not in NVD", cve_id)
                return None
            else:
                log.warning("NVD HTTP %d for %s", resp.status_code, cve_id)
                return None
        except httpx.RequestError as exc:
            log.warning("NVD request error (%s): %s", cve_id, exc)
            await asyncio.sleep(2.0 * (attempt + 1))
    return None


def _extract_nvd_fields(nvd_json: Dict) -> Optional[Dict]:
    items = nvd_json.get("vulnerabilities", [])
    if not items:
        return None
    cve_obj = items[0].get("cve", {})

    # Description
    desc = ""
    for d in cve_obj.get("descriptions", []):
        if d.get("lang") == "en":
            desc = d.get("value", "")
            break

    # CWE
    cwe = ""
    for w in cve_obj.get("weaknesses", []):
        for wd in w.get("description", []):
            if wd.get("lang") == "en" and "CWE-" in wd.get("value", ""):
                cwe = wd["value"]
                break

    # CVSS v3.1
    cvss_score    = 0.0
    cvss_vector   = None
    attack_vector = "UNKNOWN"
    metrics = cve_obj.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30"):
        ml = metrics.get(key, [])
        if ml:
            cd = ml[0].get("cvssData", {})
            cvss_score    = float(cd.get("baseScore", 0.0))
            cvss_vector   = cd.get("vectorString")
            av_raw        = cd.get("attackVector", "")
            attack_vector = av_raw if av_raw else "UNKNOWN"
            break

    return {
        "cvss_score":    cvss_score,
        "cvss_vector":   cvss_vector,
        "attack_vector": attack_vector,
        "description":   desc[:2000],
    }


async def enrich_with_nvd(
    db: AsyncSession,
    vulnerabilities: List[Vulnerability],
    broadcaster: EventBroadcaster,
) -> int:
    """
    Enrich the top MAX_ENRICH real CVE-* findings with NVD data.
    Returns count of enriched records.
    """
    real_cves = [v for v in vulnerabilities if v.vuln_id.upper().startswith("CVE-")]
    real_cves.sort(key=lambda v: v.cvss_score or 0, reverse=True)
    targets = real_cves[:MAX_ENRICH]

    seen:  Dict[str, Dict] = {}
    count = 0

    for idx, vuln in enumerate(targets):
        cve_id = vuln.vuln_id.upper()
        pct    = 55 + int((idx / max(len(targets), 1)) * 10)

        if cve_id in seen:
            enriched = seen[cve_id]
        else:
            cached = await _load_cache(db, cve_id)
            if cached:
                enriched = {
                    "cvss_score":    cached.cvss_score,
                    "cvss_vector":   cached.cvss_vector,
                    "attack_vector": cached.attack_vector,
                    "description":   cached.description,
                }
                log.debug("NVD cache hit: %s", cve_id)
            else:
                delay = 0.2 if settings.NVD_API_KEY else settings.NVD_RATE_DELAY
                await asyncio.sleep(delay)
                nvd_data = await _fetch_nvd(cve_id)
                if nvd_data is None:
                    continue
                enriched = _extract_nvd_fields(nvd_data)
                if enriched is None:
                    continue
                # Upsert cache
                result = await db.execute(select(NvdCache).where(NvdCache.cve_id == cve_id))
                existing = result.scalar_one_or_none()
                if existing:
                    existing.cvss_score    = enriched["cvss_score"]
                    existing.cvss_vector   = enriched["cvss_vector"]
                    existing.attack_vector = enriched["attack_vector"]
                    existing.description   = enriched["description"]
                    existing.fetched_at    = datetime.now(timezone.utc)
                else:
                    db.add(NvdCache(
                        cve_id=cve_id,
                        cvss_score=enriched["cvss_score"],
                        cvss_vector=enriched["cvss_vector"],
                        attack_vector=enriched["attack_vector"],
                        description=enriched["description"],
                        fetched_at=datetime.now(timezone.utc),
                    ))
                await db.flush()
                await broadcaster.emit("ASSESS", pct,
                                       f"NVD enriched {cve_id} — CVSS {enriched['cvss_score']}")
            seen[cve_id] = enriched

        # Apply to Vulnerability row
        if enriched["cvss_score"]:
            vuln.cvss_score    = enriched["cvss_score"]
        if enriched["cvss_vector"]:
            vuln.cvss_vector   = enriched["cvss_vector"]
        if enriched["attack_vector"] != "UNKNOWN":
            vuln.attack_vector = enriched["attack_vector"]
        if enriched["description"] and not vuln.description:
            vuln.description   = enriched["description"]
        count += 1

    await db.flush()
    await broadcaster.emit("ASSESS", 65,
                           f"NVD enrichment complete: {count}/{len(targets)} CVEs enriched")
    return count
