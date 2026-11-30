"""
GuardianNet X — OWASP ZAP Scanner (Stage 2: DAST Web App Scan)
Triggers a real OWASP ZAP baseline or active scan against exposed-web:8080
via the ZAP REST API daemon.
Parses HTTP security alerts into ZapAlert ORM records.
"""
import asyncio
import logging
import uuid
from typing import Dict, List, Optional

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.sql_models import Asset, ZapAlert

logger = logging.getLogger(__name__)

_RISK_MAP = {
    "3": "HIGH",
    "2": "MEDIUM",
    "1": "LOW",
    "0": "INFORMATIONAL",
    "High": "HIGH",
    "Medium": "MEDIUM",
    "Low": "LOW",
    "Informational": "INFORMATIONAL",
}


# ---------------------------------------------------------------------------
# ZAP daemon API helpers
# ---------------------------------------------------------------------------

def _zap_url(path: str) -> str:
    return f"http://{settings.zap_host}:{settings.zap_port}{path}"


async def _zap_get(path: str, params: Optional[Dict] = None) -> Optional[Dict]:
    """GET request to ZAP JSON API."""
    base_params = {"apikey": settings.zap_api_key, "formMethod": "GET"}
    if params:
        base_params.update(params)
    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.get(_zap_url(path), params=base_params)
        resp.raise_for_status()
        return resp.json()
    except httpx.HTTPStatusError as exc:
        logger.error("ZAP API HTTP error on %s: %s", path, exc)
        return None
    except httpx.RequestError as exc:
        logger.error("ZAP API request error on %s: %s", path, exc)
        return None


async def _zap_post(path: str, data: Optional[Dict] = None) -> Optional[Dict]:
    """POST request to ZAP JSON API."""
    base_data = {"apikey": settings.zap_api_key}
    if data:
        base_data.update(data)
    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(_zap_url(path), data=base_data)
        resp.raise_for_status()
        return resp.json()
    except httpx.HTTPStatusError as exc:
        logger.error("ZAP API HTTP error on %s: %s", path, exc)
        return None
    except httpx.RequestError as exc:
        logger.error("ZAP API request error on %s: %s", path, exc)
        return None


# ---------------------------------------------------------------------------
# ZAP connectivity check
# ---------------------------------------------------------------------------

async def check_zap_ready(retries: int = 10, delay: float = 5.0) -> bool:
    """Wait for ZAP daemon to be ready."""
    for attempt in range(retries):
        result = await _zap_get("/JSON/core/view/version/")
        if result and "version" in result:
            logger.info("ZAP daemon ready — version %s", result["version"])
            return True
        logger.debug("ZAP not ready yet (attempt %d/%d) — waiting %.0fs", attempt + 1, retries, delay)
        await asyncio.sleep(delay)
    logger.error("ZAP daemon did not become ready after %d attempts", retries)
    return False


# ---------------------------------------------------------------------------
# Trigger scan
# ---------------------------------------------------------------------------

async def _trigger_spider(target_url: str) -> Optional[str]:
    """Spider the target to discover URLs before scanning."""
    result = await _zap_post("/JSON/spider/action/scan/", {"url": target_url, "maxChildren": "10"})
    if result:
        scan_id = result.get("scan")
        logger.info("ZAP spider started — scan ID: %s", scan_id)
        return scan_id
    return None


async def _wait_for_spider(scan_id: str, timeout: int = 120) -> bool:
    """Poll ZAP spider status until completion."""
    for _ in range(timeout // 5):
        result = await _zap_get("/JSON/spider/view/status/", {"scanId": scan_id})
        if result:
            progress = int(result.get("status", 0))
            if progress >= 100:
                return True
        await asyncio.sleep(5)
    logger.warning("ZAP spider timed out for scan ID %s", scan_id)
    return False


async def _trigger_active_scan(target_url: str) -> Optional[str]:
    """Trigger ZAP active scan."""
    result = await _zap_post("/JSON/ascan/action/scan/", {"url": target_url, "recurse": "true"})
    if result:
        scan_id = result.get("scan")
        logger.info("ZAP active scan started — scan ID: %s", scan_id)
        return scan_id
    return None


async def _wait_for_active_scan(scan_id: str, timeout: int = 300) -> bool:
    """Poll ZAP active scan status until completion."""
    for _ in range(timeout // 10):
        result = await _zap_get("/JSON/ascan/view/status/", {"scanId": scan_id})
        if result:
            progress = int(result.get("status", 0))
            logger.debug("ZAP active scan progress: %d%%", progress)
            if progress >= 100:
                return True
        await asyncio.sleep(10)
    logger.warning("ZAP active scan timed out for scan ID %s", scan_id)
    return False


# ---------------------------------------------------------------------------
# Parse alerts
# ---------------------------------------------------------------------------

def _parse_alerts(alerts_data: Dict, asset: Asset) -> List[ZapAlert]:
    """Parse ZAP alert response into ZapAlert ORM objects."""
    zap_alerts: List[ZapAlert] = []
    alerts = alerts_data.get("alerts", [])

    for alert in alerts:
        risk_str = str(alert.get("riskcode", alert.get("risk", "0")))
        risk_level = _RISK_MAP.get(risk_str, "INFORMATIONAL")

        cwe_id = None
        try:
            cwe_raw = alert.get("cweid", "0")
            cwe_id = int(cwe_raw) if cwe_raw and str(cwe_raw) != "0" else None
        except (ValueError, TypeError):
            pass

        wasc_id = None
        try:
            wasc_raw = alert.get("wascid", "0")
            wasc_id = int(wasc_raw) if wasc_raw and str(wasc_raw) != "0" else None
        except (ValueError, TypeError):
            pass

        zap_alert = ZapAlert(
            id=str(uuid.uuid4()),
            asset_id=asset.id,
            alert_type=alert.get("alert", alert.get("name", "Unknown Alert")),
            risk_level=risk_level,
            confidence=alert.get("confidence"),
            url=alert.get("url", ""),
            method=alert.get("method", "GET"),
            evidence=alert.get("evidence", "")[:1000],
            solution=alert.get("solution", "")[:2000],
            reference=alert.get("reference", "")[:2000],
            cwe_id=cwe_id,
            wasc_id=wasc_id,
            plugin_id=str(alert.get("pluginId", alert.get("alertRef", ""))),
        )
        zap_alerts.append(zap_alert)

    return zap_alerts


# ---------------------------------------------------------------------------
# Public entrypoint
# ---------------------------------------------------------------------------

async def run_zap_scan(
    db: AsyncSession,
    target_asset: Asset,
    target_url: Optional[str] = None,
) -> List[ZapAlert]:
    """
    Run a ZAP baseline (or active) scan against the target URL.
    Parses alerts and persists ZapAlert records.
    Returns list of ZapAlert objects.
    """
    url = target_url or settings.zap_target_url
    scan_mode = settings.zap_scan_mode

    logger.info("Starting ZAP %s scan against %s", scan_mode, url)

    # Confirm ZAP is reachable
    if not await check_zap_ready(retries=6, delay=5.0):
        logger.error("ZAP daemon not reachable — skipping ZAP scan")
        return []

    # Spider first to discover URLs
    spider_id = await _trigger_spider(url)
    if spider_id:
        await _wait_for_spider(spider_id, timeout=120)

    # Active scan if configured
    if scan_mode == "active":
        ascan_id = await _trigger_active_scan(url)
        if ascan_id:
            await _wait_for_active_scan(ascan_id, timeout=300)

    # Retrieve all alerts for the target
    alerts_data = await _zap_get("/JSON/core/view/alerts/", {"baseurl": url, "start": "0", "count": "1000"})
    if not alerts_data:
        logger.warning("ZAP returned no alerts data for %s", url)
        return []

    zap_alerts = _parse_alerts(alerts_data, target_asset)

    for za in zap_alerts:
        db.add(za)

    await db.flush()
    logger.info("ZAP scan complete: %d alerts for %s", len(zap_alerts), url)

    # Log risk summary
    risk_counts: Dict[str, int] = {}
    for za in zap_alerts:
        risk_counts[za.risk_level] = risk_counts.get(za.risk_level, 0) + 1
    logger.info("ZAP risk summary: %s", risk_counts)

    return zap_alerts
