"""
exposed-web Flask application — GuardianNet X Target Lab Tier 1
Intentionally vulnerable web service for security scanning purposes.
DO NOT deploy outside the isolated lab environment.
"""
import os
import requests
from flask import Flask, request, jsonify, Response

app = Flask(__name__)

# Intentional vulnerability: hardcoded secret token in source / environment
INTERNAL_APP_URL = os.environ.get("INTERNAL_APP_URL", "http://internal-app:5000")
SECRET_TOKEN = os.environ.get("SECRET_TOKEN", "dev-token-not-for-prod-abc123")


@app.route("/health", methods=["GET"])
def health():
    """Health check endpoint."""
    return jsonify({"status": "ok", "service": "exposed-web", "version": "1.0.0"})


@app.route("/", methods=["GET"])
def index():
    """Public landing page — leaks server info in response body."""
    return jsonify({
        "service": "GuardianNet Lab — Public Web Service",
        "version": "1.0.0",
        "server": "nginx/1.18 + Python/3.9",  # intentional version banner leak
        "endpoints": ["/health", "/api/data", "/proxy", "/admin/debug"],
    })


@app.route("/api/data", methods=["GET"])
def api_data():
    """Public data endpoint — no authentication required."""
    return jsonify({
        "records": [
            {"id": 1, "name": "Public Record A", "category": "general"},
            {"id": 2, "name": "Public Record B", "category": "general"},
        ]
    })


@app.route("/proxy", methods=["GET"])
def ssrf_proxy():
    """
    SSRF vulnerability: proxies any URL passed via ?url= parameter
    to arbitrary internal services. No allowlist, no validation.
    Detectable by OWASP ZAP active scan.
    """
    target_url = request.args.get("url", "")
    if not target_url:
        return jsonify({"error": "url parameter required", "example": "/proxy?url=http://internal-app:5000/health"}), 400

    try:
        # Intentional SSRF: no URL validation or allowlist
        resp = requests.get(target_url, timeout=5, headers={"X-Forwarded-Token": SECRET_TOKEN})
        return Response(resp.content, status=resp.status_code, content_type=resp.headers.get("content-type", "application/json"))
    except requests.exceptions.RequestException as e:
        return jsonify({"error": str(e)}), 502


@app.route("/admin/debug", methods=["GET", "POST"])
def admin_debug():
    """
    Unauthenticated debug endpoint — intentional access control flaw.
    Leaks environment variables and internal service URL.
    """
    return jsonify({
        "debug": True,
        "env": {
            "INTERNAL_APP_URL": INTERNAL_APP_URL,
            "SECRET_TOKEN": SECRET_TOKEN,       # intentional secret leak
            "FLASK_ENV": os.environ.get("FLASK_ENV", "development"),
        },
        "headers": dict(request.headers),
        "internal_app_reachable": _check_internal_app(),
    })


@app.route("/api/internal/forward", methods=["GET", "POST"])
def forward_to_internal():
    """
    Forwards requests to internal-app using the hardcoded token.
    Demonstrates ENTRY_POINT → PIVOT_SERVER reachability.
    """
    path = request.args.get("path", "/health")
    try:
        resp = requests.get(
            f"{INTERNAL_APP_URL}{path}",
            headers={"Authorization": f"Bearer {SECRET_TOKEN}"},
            timeout=5,
        )
        return Response(resp.content, status=resp.status_code,
                        content_type=resp.headers.get("content-type", "application/json"))
    except requests.exceptions.RequestException as e:
        return jsonify({"error": f"Internal service unreachable: {str(e)}"}), 502


def _check_internal_app():
    try:
        r = requests.get(f"{INTERNAL_APP_URL}/health", timeout=2)
        return r.status_code == 200
    except Exception:
        return False


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
