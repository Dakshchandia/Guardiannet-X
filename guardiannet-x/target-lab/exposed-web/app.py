"""
exposed-web — GuardianNet X Target Lab Tier 1
Intentionally vulnerable Flask application.
DO NOT deploy outside the isolated lab.
"""
import os
import requests
from flask import Flask, request, jsonify, Response

app = Flask(__name__)

INTERNAL_API_URL = os.environ.get("INTERNAL_API_URL", "http://internal-app:5000")


@app.route("/", methods=["GET"])
def index():
    return jsonify({
        "service": "GuardianNet Lab — Public Web Portal",
        "version": "1.0.0",
        "status": "online",
    })


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "service": "exposed-web"})


@app.route("/debug/env", methods=["GET"])
def debug_env():
    """
    Intentional information-disclosure endpoint.
    Leaks INTERNAL_API_URL and runtime metadata.
    DAST check: HTTP 200 -> DAST-INFO-LEAK finding (HIGH, CVSS 7.5).
    """
    return jsonify({
        "INTERNAL_API_URL": INTERNAL_API_URL,
        "FLASK_ENV": os.environ.get("FLASK_ENV", "production"),
        "PYTHON_VERSION": os.environ.get("PYTHON_VERSION", "3.9"),
        "HOSTNAME": os.environ.get("HOSTNAME", "exposed-web"),
        "architecture": "3-tier-enterprise",
        "internal_services": ["internal-app:5000", "critical-db:5432"],
    })


@app.route("/api/proxy", methods=["GET"])
def ssrf_proxy():
    """
    Intentional SSRF vulnerability — no URL validation or allowlist.
    DAST check: fetching http://internal-app:5000/api/v1/internal/records
                returns HTTP 200 -> DAST-SSRF-PIVOT (CRITICAL, CVSS 9.8).
    """
    target = request.args.get("target", "")
    if not target:
        return jsonify({
            "error": "target parameter required",
            "example": "/api/proxy?target=http://internal-app:5000/health",
        }), 400

    try:
        resp = requests.get(target, timeout=5, allow_redirects=True)
        return Response(
            resp.content,
            status=resp.status_code,
            content_type=resp.headers.get("Content-Type", "application/json"),
        )
    except requests.exceptions.RequestException as exc:
        return jsonify({"error": str(exc)}), 502


@app.route("/api/status", methods=["GET"])
def api_status():
    """Public status endpoint, no auth required."""
    return jsonify({
        "api": "v1",
        "endpoints": ["/", "/health", "/debug/env", "/api/proxy", "/api/status"],
    })


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8001, debug=True)
