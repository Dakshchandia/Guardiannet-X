"""
GuardianNet X — Controlled Data-Leakage Proof Engine

Safely probes whether an attacker entering from an ENTRY_POINT can
actually reach and exfiltrate sensitive records/secrets on downstream
assets.  All returned evidence is MASKED/REDACTED — no raw PII is ever
stored in the scan database or returned to the frontend.

Returned structure per exposure:
  {
    "asset_hostname": str,
    "leak_vector":    str,          # HOW the data is reachable
    "data_class":     str,          # PII | FINANCIAL | CREDENTIALS | CONFIG
    "record_count":   int,          # -1 = unknown
    "redacted_proof": str,          # masked sample evidence
    "severity":       str,          # CRITICAL | HIGH | MEDIUM
    "reachable":      bool,
  }
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

import httpx

log = logging.getLogger(__name__)

TIMEOUT = httpx.Timeout(8.0)


# ── Redaction helpers ─────────────────────────────────────

def _mask_iban(s: str) -> str:
    if len(s) < 8:
        return "****"
    return s[:4] + "****" + s[-4:]


def _mask_key(s: str) -> str:
    if len(s) < 12:
        return "sk_****"
    return s[:6] + "..." + s[-4:]


def _mask_email(s: str) -> str:
    if "@" not in s:
        return "****@****.***"
    user, domain = s.split("@", 1)
    return user[:2] + "****@" + domain


def _mask_balance(b) -> str:
    try:
        v = float(b)
        # Only show magnitude, not exact amount
        if v >= 1_000_000:
            return "$X,XXX,XXX.XX"
        elif v >= 100_000:
            return "$XXX,XXX.XX"
        elif v >= 10_000:
            return "$XX,XXX.XX"
        return "$X,XXX.XX"
    except (TypeError, ValueError):
        return "$XX,XXX.XX"


# ── Probe: customer_financials via SSRF chain ─────────────

async def _probe_financial_records(
    ssrf_base: str,
    client: httpx.AsyncClient,
) -> Optional[Dict[str, Any]]:
    """
    Attempt to reach internal-app's /api/v1/internal/records via SSRF.
    Returns masked evidence if successful.
    """
    ssrf_url = f"{ssrf_base}/api/proxy"
    target   = "http://internal-app:5000/api/v1/internal/records"

    try:
        r = await client.get(ssrf_url, params={"target": target}, timeout=TIMEOUT)
        if r.status_code != 200 or len(r.content) < 10:
            return None

        data     = r.json()
        records  = data.get("records", [])
        count    = len(records)

        # Build masked proof from first 2 records
        proof_lines = []
        for rec in records[:2]:
            name   = str(rec.get("name", ""))
            iban   = _mask_iban(str(rec.get("iban", "")))
            bal    = _mask_balance(rec.get("balance_usd", 0))
            proof_lines.append(
                f"  Customer: {name[:8]}***  IBAN: {iban}  Balance: {bal}"
            )

        return {
            "asset_hostname": "internal-app",
            "leak_vector":    f"SSRF via {ssrf_base}/api/proxy → internal-app:5000/api/v1/internal/records",
            "data_class":     "FINANCIAL / PII",
            "record_count":   count,
            "redacted_proof": f"Table: customer_financials ({count} rows exposed)\n" + "\n".join(proof_lines),
            "severity":       "CRITICAL",
            "reachable":      True,
        }
    except (httpx.RequestError, ValueError):
        return None


# ── Probe: api_master_keys via SSRF chain ─────────────────

async def _probe_api_keys(
    ssrf_base: str,
    client: httpx.AsyncClient,
) -> Optional[Dict[str, Any]]:
    """Probe for API master key exposure via SSRF → internal-app → DB."""
    ssrf_url = f"{ssrf_base}/api/proxy"
    target   = "http://internal-app:5000/api/v1/internal/keys"

    try:
        r = await client.get(ssrf_url, params={"target": target}, timeout=TIMEOUT)
        if r.status_code != 200:
            return None

        data    = r.json()
        records = data.get("records", [])
        count   = len(records)

        proof_lines = []
        for rec in records[:3]:
            svc = rec.get("service", "unknown")
            key = _mask_key(str(rec.get("key", "")))
            proof_lines.append(f"  Service: {svc}  Key: {key}")

        return {
            "asset_hostname": "critical-db",
            "leak_vector":    "SSRF → internal-app:5000/api/v1/internal/keys → enterprise_vault.api_master_keys",
            "data_class":     "CREDENTIALS / API_KEYS",
            "record_count":   count,
            "redacted_proof": f"Table: api_master_keys ({count} keys exposed)\n" + "\n".join(proof_lines),
            "severity":       "CRITICAL",
            "reachable":      True,
        }
    except (httpx.RequestError, ValueError):
        return None


# ── Probe: environment variable / config leak ─────────────

async def _probe_env_leak(
    base_url: str,
    client: httpx.AsyncClient,
) -> Optional[Dict[str, Any]]:
    """Probe /debug/env for sensitive environment variable exposure."""
    try:
        r = await client.get(f"{base_url}/debug/env", timeout=TIMEOUT)
        if r.status_code != 200:
            return None

        data        = r.json()
        leaked_keys = []
        sensitive   = ["DATABASE_URL", "SECRET", "PASSWORD", "API_KEY", "TOKEN",
                       "JWT", "STRIPE", "INTERNAL", "CREDENTIAL"]

        for k, v in data.items():
            if any(s in k.upper() for s in sensitive):
                # Mask the value
                val_str = str(v)
                if len(val_str) > 8:
                    masked = val_str[:4] + "****" + val_str[-4:]
                else:
                    masked = "****"
                leaked_keys.append(f"  {k}={masked}")

        if not leaked_keys:
            return None

        return {
            "asset_hostname": "exposed-web",
            "leak_vector":    f"Unauthenticated GET {base_url}/debug/env returns environment config",
            "data_class":     "CONFIG / CREDENTIALS",
            "record_count":   len(leaked_keys),
            "redacted_proof": f"Env Leak: {len(leaked_keys)} sensitive keys exposed\n" + "\n".join(leaked_keys[:5]),
            "severity":       "HIGH",
            "reachable":      True,
        }
    except (httpx.RequestError, ValueError):
        return None


# ── Probe: direct unauthenticated API ─────────────────────

async def _probe_unauth_api(
    base_url: str,
    client: httpx.AsyncClient,
) -> Optional[Dict[str, Any]]:
    """Probe internal-app's unauthenticated /records endpoint directly."""
    try:
        r = await client.get(f"{base_url}/api/v1/internal/records", timeout=TIMEOUT)
        if r.status_code != 200:
            return None

        data    = r.json()
        records = data.get("records", [])
        count   = len(records)

        proof_lines = []
        for rec in records[:2]:
            name  = str(rec.get("name", ""))
            email = _mask_email(str(rec.get("email", "") or rec.get("iban", "")))
            proof_lines.append(f"  Record: {name[:8]}***  Contact: {email}")

        return {
            "asset_hostname": "internal-app",
            "leak_vector":    f"Unauthenticated GET {base_url}/api/v1/internal/records (no auth required)",
            "data_class":     "PII / FINANCIAL",
            "record_count":   count,
            "redacted_proof": f"Direct API leak: {count} records accessible\n" + "\n".join(proof_lines),
            "severity":       "CRITICAL",
            "reachable":      True,
        }
    except (httpx.RequestError, ValueError):
        return None


# ── Probe: .env / secrets file leak (API_KEY_LEAK profile) ─

async def _probe_dotenv_file(
    base_url: str,
    client: httpx.AsyncClient,
) -> Optional[Dict[str, Any]]:
    """Check if a .env or secrets file is served publicly."""
    for path in ["/.env", "/.env_secrets", "/config/.env", "/app/.env"]:
        try:
            r = await client.get(f"{base_url}{path}", timeout=TIMEOUT)
            if r.status_code == 200 and ("=" in r.text or "SECRET" in r.text.upper()):
                lines = [l for l in r.text.splitlines() if "=" in l and l.strip()]
                masked = []
                for line in lines[:5]:
                    k, _, v = line.partition("=")
                    masked_v = v[:3] + "****" + v[-3:] if len(v) > 8 else "****"
                    masked.append(f"  {k.strip()}={masked_v}")
                return {
                    "asset_hostname": "exposed-web",
                    "leak_vector":    f"Public {path} file accessible without auth",
                    "data_class":     "CREDENTIALS / CONFIG",
                    "record_count":   len(masked),
                    "redacted_proof": f"Dotenv file exposed ({len(masked)} keys):\n" + "\n".join(masked),
                    "severity":       "CRITICAL",
                    "reachable":      True,
                }
        except httpx.RequestError:
            pass
    return None


# ── Public entrypoint ─────────────────────────────────────

async def run_data_leak_probe(
    entry_ips:    List[str],   # IPs of ENTRY_POINT asset (exposed-web)
    internal_ips: List[str],   # IPs of PIVOT_SERVER asset (internal-app)
    profile_id:   str = "FINTECH_3TIER",
) -> List[Dict[str, Any]]:
    """
    Run all data-leakage probes relevant to the active profile.
    Returns list of ExposedDataAsset dicts (masked evidence only).
    All sensitive values are redacted before being returned.
    """
    exposures: List[Dict[str, Any]] = []

    # Build base URLs to probe
    entry_urls: List[str] = []
    for ip in entry_ips:
        for port in (8080, 80):
            entry_urls.append(f"http://{ip}:{port}")

    internal_urls: List[str] = []
    for ip in internal_ips:
        internal_urls.append(f"http://{ip}:5000")

    async with httpx.AsyncClient(
        timeout=TIMEOUT,
        verify=False,
        follow_redirects=False,
    ) as client:

        if profile_id in ("FINTECH_3TIER", "API_KEY_LEAK_MICROSERVICE"):
            for base in entry_urls:
                # Env/config leak
                r = await _probe_env_leak(base, client)
                if r:
                    exposures.append(r)

                # .env file leak (API_KEY_LEAK profile)
                if profile_id == "API_KEY_LEAK_MICROSERVICE":
                    r2 = await _probe_dotenv_file(base, client)
                    if r2:
                        exposures.append(r2)

                # SSRF → financial records
                r3 = await _probe_financial_records(base, client)
                if r3:
                    exposures.append(r3)

                # SSRF → API keys
                r4 = await _probe_api_keys(base, client)
                if r4:
                    exposures.append(r4)

        # Direct unauthenticated internal API
        for base in internal_urls:
            r5 = await _probe_unauth_api(base, client)
            if r5:
                exposures.append(r5)

        if profile_id == "ZERO_TRUST_HARDENED":
            # All probes should return nothing — if they do, that's a misconfiguration
            log.info("ZERO_TRUST_HARDENED: running probes to verify no leakage")
            for base in entry_urls:
                r = await _probe_env_leak(base, client)
                if r:
                    r["severity"] = "CRITICAL"
                    r["leak_vector"] = "[HARDENED PROFILE BUG] " + r["leak_vector"]
                    exposures.append(r)

    log.info(
        "Data-leak probe (%s): %d exposure(s) found", profile_id, len(exposures)
    )
    return exposures


def build_safe_exposure_summary(exposures: List[Dict]) -> Dict:
    """Return a summary dict safe for the API response."""
    if not exposures:
        return {
            "total_exposures": 0,
            "data_classes":    [],
            "summary":         "No sensitive data reachable from entry point.",
            "severity":        "SAFE",
        }

    classes = list({e["data_class"] for e in exposures})
    has_critical = any(e["severity"] == "CRITICAL" for e in exposures)

    return {
        "total_exposures": len(exposures),
        "data_classes":    classes,
        "summary": (
            f"{len(exposures)} data-leakage vector(s) confirmed: "
            + ", ".join(f"{e['data_class']} via {e['asset_hostname']}" for e in exposures[:3])
        ),
        "severity": "CRITICAL" if has_critical else "HIGH",
        "exposures": exposures,
    }
