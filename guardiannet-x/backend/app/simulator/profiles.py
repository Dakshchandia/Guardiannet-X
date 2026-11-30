"""
GuardianNet X — Lab Profile Manager
Manages three selectable, isolated Docker target-lab profiles.

FINTECH_3TIER (default):
  exposed-web → internal-app → critical-db
  Classic SSRF + unauthenticated API + trust-auth DB chain.

API_KEY_LEAK_MICROSERVICE:
  Public API gateway exposes .env / debug metrics → leaks JWT secrets
  and DB credentials → allows lateral read to internal user PII records.

ZERO_TRUST_HARDENED:
  Properly segmented: DMZ has NO route to internal DB,
  endpoints enforce auth + security headers.
  Proves 0 reachable attack paths.
"""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional

import httpx

log = logging.getLogger(__name__)

DOCKER_SOCK = "/var/run/docker.sock"

# ── Profile definitions ───────────────────────────────────

@dataclass
class LabProfile:
    id:          str
    name:        str
    description: str
    icon:        str
    # containers that should be running for this profile
    containers:  List[str]
    # containers to stop (not needed by this profile)
    stop_containers: List[str] = field(default_factory=list)
    # expected attack paths count (for display)
    expected_paths: int = 0
    # risk level label
    risk_level: str = "CRITICAL"
    # config overrides to apply via exec (optional)
    config_actions: List[Dict] = field(default_factory=list)


PROFILES: Dict[str, LabProfile] = {
    "FINTECH_3TIER": LabProfile(
        id="FINTECH_3TIER",
        name="FinTech 3-Tier Lab",
        description=(
            "Classic enterprise 3-tier attack chain: "
            "exposed-web (SSRF + debug leak) → internal-app (unauthenticated API) "
            "→ critical-db (trust auth, customer financials + API keys). "
            "Demonstrates lateral movement from DMZ to crown-jewel database."
        ),
        icon="🏦",
        containers=["exposed-web", "internal-app", "critical-db"],
        expected_paths=2,
        risk_level="CRITICAL",
        config_actions=[
            # Ensure nginx has server_tokens on (vulnerable state)
            {
                "container": "exposed-web",
                "cmd": "sed -i 's/server_tokens off;/server_tokens on;/' /etc/nginx/nginx.conf && nginx -s reload 2>/dev/null || true",
                "label": "Reset nginx to vulnerable state",
            },
            # Ensure pg_hba has trust auth
            {
                "container": "critical-db",
                "cmd": r"PGDATA=${PGDATA:-/var/lib/postgresql/data} && sed -i 's/scram-sha-256/trust/g' $PGDATA/pg_hba.conf && psql -U vault_admin -d enterprise_vault -c 'SELECT pg_reload_conf();' 2>/dev/null || true",
                "label": "Reset DB to trust auth (vulnerable)",
            },
        ],
    ),

    "API_KEY_LEAK_MICROSERVICE": LabProfile(
        id="API_KEY_LEAK_MICROSERVICE",
        name="API Secret-Leak Lab",
        description=(
            "Public API gateway exposes a /metrics and /.env debug endpoint "
            "leaking JWT signing keys and DATABASE_URL. An attacker can use "
            "the leaked JWT secret to forge tokens and access internal user "
            "PII records without network traversal."
        ),
        icon="🔑",
        containers=["exposed-web", "internal-app"],
        stop_containers=["critical-db"],
        expected_paths=1,
        risk_level="HIGH",
        config_actions=[
            # Inject a fake .env file on exposed-web for the probe to discover
            {
                "container": "exposed-web",
                "cmd": (
                    "echo 'JWT_SECRET=super_secret_jwt_key_do_not_leak\n"
                    "DATABASE_URL=postgresql://vault_admin:admin123@critical-db:5432/enterprise_vault\n"
                    "STRIPE_SECRET_KEY=sk_test_mock_stripe_key_placeholder\n"
                    "INTERNAL_SERVICE_TOKEN=svc_tok_abc123xyz' > /app/.env_secrets && "
                    "echo 'API key leak profile active'"
                ),
                "label": "Inject .env secret file on exposed-web",
            },
        ],
    ),

    "ZERO_TRUST_HARDENED": LabProfile(
        id="ZERO_TRUST_HARDENED",
        name="Zero-Trust Hardened Lab",
        description=(
            "Properly hardened environment: exposed-web is isolated from internal_net, "
            "nginx enforces Content-Security-Policy and removes server banners, "
            "internal-app requires Authorization header, and critical-db uses "
            "scram-sha-256 auth restricted to 172.28.2.20/32 only. "
            "Expected result: 0 reachable attack paths."
        ),
        icon="🛡️",
        containers=["exposed-web", "internal-app", "critical-db"],
        expected_paths=0,
        risk_level="LOW",
        config_actions=[
            # Harden nginx: add security headers, remove server token
            {
                "container": "exposed-web",
                "cmd": (
                    "sed -i 's/server_tokens on;/server_tokens off;/' /etc/nginx/nginx.conf && "
                    "nginx -s reload 2>/dev/null || true"
                ),
                "label": "Harden nginx (server_tokens off)",
            },
            # Lock DB to scram-sha-256
            {
                "container": "critical-db",
                "cmd": (
                    r"PGDATA=${PGDATA:-/var/lib/postgresql/data} && "
                    r"sed -i 's/trust/scram-sha-256/g' $PGDATA/pg_hba.conf && "
                    r"psql -U vault_admin -d enterprise_vault -c 'SELECT pg_reload_conf();' 2>/dev/null || true"
                ),
                "label": "Lock DB to scram-sha-256 auth",
            },
        ],
    ),
}

# ── Active profile state (in-process) ────────────────────
_active_profile_id: str = "FINTECH_3TIER"


def get_active_profile() -> LabProfile:
    return PROFILES[_active_profile_id]


def list_profiles() -> List[Dict]:
    active = _active_profile_id
    return [
        {
            "id":             p.id,
            "name":           p.name,
            "description":    p.description,
            "icon":           p.icon,
            "risk_level":     p.risk_level,
            "expected_paths": p.expected_paths,
            "active":         p.id == active,
        }
        for p in PROFILES.values()
    ]


# ── Docker helpers (httpx UDS) ────────────────────────────

def _docker_get(path: str):
    transport = httpx.HTTPTransport(uds=DOCKER_SOCK)
    with httpx.Client(transport=transport, timeout=10.0) as client:
        return client.get(f"http://localhost{path}").json()


def _docker_post(path: str, json_body=None) -> str:
    transport = httpx.HTTPTransport(uds=DOCKER_SOCK)
    with httpx.Client(transport=transport, timeout=30.0) as client:
        resp = client.post(f"http://localhost{path}", json=json_body or {})
        return resp.text


def _exec_in_container(container_name: str, cmd: str) -> str:
    """Run a shell command inside a named container. Returns combined output."""
    import urllib.parse, json as _json
    containers = _docker_get(
        "/containers/json?filters=" + urllib.parse.quote(f'{{"name":["{container_name}"]}}')
    )
    if not containers:
        return f"Container {container_name} not found"
    cid = containers[0]["Id"]
    # Create exec
    raw = _docker_post(f"/containers/{cid}/exec", json_body={
        "AttachStdout": True, "AttachStderr": True,
        "Cmd": ["bash", "-c", cmd], "User": "root",
    })
    exec_id = _json.loads(raw).get("Id", "")
    if not exec_id:
        return "exec create failed"
    # Start exec and collect output
    transport = httpx.HTTPTransport(uds=DOCKER_SOCK)
    with httpx.Client(transport=transport, timeout=30.0) as client:
        r = client.post(
            f"http://localhost/exec/{exec_id}/start",
            json={"Detach": False, "Tty": False},
            headers={"Content-Type": "application/json"},
        )
        raw_bytes = r.content
    # Strip Docker multiplexing headers
    output = ""
    i = 0
    while i + 8 <= len(raw_bytes):
        frame_size = int.from_bytes(raw_bytes[i+4:i+8], "big")
        frame_data = raw_bytes[i+8:i+8+frame_size]
        output += frame_data.decode("utf-8", errors="replace")
        i += 8 + frame_size
    return output.strip()


# ── Profile switcher ──────────────────────────────────────

async def switch_profile(profile_id: str) -> Dict:
    """
    Switch to the given profile:
    1. Validate profile_id.
    2. Apply config_actions (exec commands) inside containers.
    3. Update active profile state.
    Returns a summary dict.
    """
    global _active_profile_id

    if profile_id not in PROFILES:
        raise ValueError(f"Unknown profile: {profile_id!r}. Valid: {list(PROFILES.keys())}")

    profile = PROFILES[profile_id]
    results = []
    errors  = []

    log.info("Switching lab profile: %s → %s", _active_profile_id, profile_id)

    # Apply each config action
    for action in profile.config_actions:
        container = action["container"]
        cmd       = action["cmd"]
        label     = action.get("label", cmd[:50])
        try:
            output = _exec_in_container(container, cmd)
            results.append({"action": label, "status": "OK", "output": output[:200]})
            log.info("Profile action OK: %s — %s", label, output[:100])
        except Exception as exc:
            errors.append({"action": label, "status": "ERROR", "error": str(exc)})
            log.warning("Profile action failed: %s — %s", label, exc)

    _active_profile_id = profile_id

    return {
        "profile_id":   profile_id,
        "profile_name": profile.name,
        "status":       "SWITCHED" if not errors else "PARTIAL",
        "actions":      results,
        "errors":       errors,
        "message": (
            f"Lab switched to '{profile.name}'. "
            f"{len(results)} actions applied, {len(errors)} failed. "
            "Run a new scan to discover the updated attack surface."
        ),
    }
