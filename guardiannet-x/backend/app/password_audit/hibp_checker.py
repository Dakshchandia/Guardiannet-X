"""
GuardianNet X — Privacy-Preserving HIBP k-Anonymity Breach Checker
Uses HaveIBeenPwned Range API with SHA-1 prefixing and Add-Padding.
Never transmits complete password or full hash.
"""
import hashlib
import logging
import httpx

log = logging.getLogger(__name__)

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"


async def check_pwned_password_async(password: str) -> int:
    """
    Check if a password has appeared in known public data breaches using
    the HIBP k-Anonymity Range API.

    Returns:
        int: Number of times seen in breaches (0 if not found or on network error).
    """
    if not password:
        return 0

    try:
        sha1_hex = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
        prefix = sha1_hex[:5]
        suffix = sha1_hex[5:]

        headers = {
            "User-Agent": "GuardianNet-X-Defensive-Audit/2.0",
            "Add-Padding": "true",  # Resists traffic analysis side-channels
        }

        async with httpx.AsyncClient(timeout=4.0) as client:
            resp = await client.get(
                HIBP_RANGE_URL.format(prefix=prefix),
                headers=headers,
            )

            if resp.status_code != 200:
                log.warning("HIBP Range API returned HTTP %s for prefix %s", resp.status_code, prefix)
                return 0

            # Response is CRLF or LF separated lines: "SUFFIX:COUNT"
            for line in resp.text.splitlines():
                line = line.strip()
                if not line or ":" not in line:
                    continue
                h_suffix, count_str = line.split(":", 1)
                if h_suffix.strip().upper() == suffix:
                    return int(count_str.strip())

            return 0
    except Exception as exc:
        log.warning("HIBP k-Anonymity check skipped (non-fatal): %s", exc)
        return 0


def check_pwned_password_sync(password: str) -> int:
    """
    Synchronous fallback wrapper using httpx.Client.
    """
    if not password:
        return 0
    try:
        sha1_hex = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
        prefix = sha1_hex[:5]
        suffix = sha1_hex[5:]

        headers = {
            "User-Agent": "GuardianNet-X-Defensive-Audit/2.0",
            "Add-Padding": "true",
        }

        with httpx.Client(timeout=3.5) as client:
            resp = client.get(
                HIBP_RANGE_URL.format(prefix=prefix),
                headers=headers,
            )
            if resp.status_code == 200:
                for line in resp.text.splitlines():
                    line = line.strip()
                    if not line or ":" not in line:
                        continue
                    h_suffix, count_str = line.split(":", 1)
                    if h_suffix.strip().upper() == suffix:
                        return int(count_str.strip())
            return 0
    except Exception as exc:
        log.warning("HIBP sync check skipped: %s", exc)
        return 0
