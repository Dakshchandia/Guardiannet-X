"""
internal-app — GuardianNet X Target Lab Tier 2
Intentionally vulnerable internal microservice.
DO NOT deploy outside the isolated lab.
"""
import psycopg2
from flask import Flask, jsonify

app = Flask(__name__)

DB_CONFIG = {
    "host":     "critical-db",
    "port":     5432,
    "dbname":   "enterprise_vault",
    "user":     "vault_admin",
    "password": "admin123",
}


def _db_conn():
    return psycopg2.connect(**DB_CONFIG)


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "service": "internal-app"})


@app.route("/api/v1/internal/records", methods=["GET"])
def internal_records():
    """
    Unauthenticated API endpoint — no auth token required.
    Returns customer financial records directly from critical-db.
    DAST check: HTTP 200 without Authorization header ->
                DAST-UNAUTH-API (CRITICAL, CVSS 9.1, exploit_available=True).
    """
    try:
        conn = _db_conn()
        cur  = conn.cursor()
        cur.execute(
            "SELECT id, customer_name, account_iban, balance_usd FROM customer_financials LIMIT 20"
        )
        rows = cur.fetchall()
        cur.close()
        conn.close()
        return jsonify({
            "source":  "critical-db.enterprise_vault",
            "table":   "customer_financials",
            "records": [
                {"id": r[0], "name": r[1], "iban": r[2], "balance_usd": float(r[3])}
                for r in rows
            ],
        })
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500


@app.route("/api/v1/internal/keys", methods=["GET"])
def api_keys():
    """Returns API master keys — no auth required."""
    try:
        conn = _db_conn()
        cur  = conn.cursor()
        cur.execute("SELECT id, service_name, secret_key FROM api_master_keys")
        rows = cur.fetchall()
        cur.close()
        conn.close()
        return jsonify({
            "source":  "critical-db.enterprise_vault",
            "table":   "api_master_keys",
            "records": [{"id": r[0], "service": r[1], "key": r[2]} for r in rows],
        })
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500


@app.route("/api/v1/db/ping", methods=["GET"])
def db_ping():
    """Confirms PIVOT_SERVER→CRITICAL_ASSET connectivity."""
    try:
        conn = _db_conn()
        cur  = conn.cursor()
        cur.execute("SELECT version()")
        ver = cur.fetchone()[0]
        cur.close()
        conn.close()
        return jsonify({"status": "connected", "db_version": ver})
    except Exception as exc:
        return jsonify({"status": "error", "detail": str(exc)}), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
