"""
internal-app Flask application — GuardianNet X Target Lab Tier 2
Intentionally vulnerable internal microservice.
DO NOT deploy outside the isolated lab environment.
"""
import os
import psycopg2
from flask import Flask, request, jsonify

app = Flask(__name__)

# Intentional vulnerability: database credentials exposed in environment
DB_CONFIG = {
    "host": os.environ.get("DB_HOST", "critical-db"),
    "port": int(os.environ.get("DB_PORT", 5432)),
    "dbname": os.environ.get("DB_NAME", "customer_data"),
    "user": os.environ.get("DB_USER", "dbadmin"),
    "password": os.environ.get("DB_PASSWORD", "Sup3rS3cr3tP@ss"),
}

DEBUG_MODE = os.environ.get("DEBUG", "false").lower() == "true"


def get_db_connection():
    """Return a live psycopg2 connection to critical-db."""
    return psycopg2.connect(**DB_CONFIG)


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "service": "internal-app", "version": "1.0.0"})


@app.route("/api/v1/internal/query", methods=["GET", "POST"])
def internal_query():
    """
    Unauthenticated admin query endpoint — intentional access control flaw.
    No authentication token required. Returns DB contents on demand.
    This endpoint is the pivot point from exposed-web to critical-db.
    """
    table = request.args.get("table", "customer_financials")
    limit = request.args.get("limit", "10")

    # Intentional SQL injection vector — string interpolation, no parameterization
    sql = f"SELECT * FROM {table} LIMIT {limit}"

    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute(sql)
        rows = cur.fetchall()
        columns = [desc[0] for desc in cur.description]
        cur.close()
        conn.close()
        return jsonify({
            "query": sql,
            "columns": columns,
            "rows": rows,
            "count": len(rows),
        })
    except Exception as e:
        return jsonify({"error": str(e), "db_config_hint": DB_CONFIG}), 500


@app.route("/api/v1/db/records", methods=["GET"])
def db_records():
    """Returns customer records from critical-db. Requires no auth."""
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT id, customer_name, email, account_tier FROM customer_financials LIMIT 20")
        rows = cur.fetchall()
        cur.close()
        conn.close()
        return jsonify({
            "source": "critical-db",
            "records": [
                {"id": r[0], "name": r[1], "email": r[2], "tier": r[3]}
                for r in rows
            ]
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/v1/admin/env", methods=["GET"])
def admin_env():
    """
    Leaks all environment variables — intentional misconfiguration.
    Exposes DB_PASSWORD, DB_USER, and DB_HOST to any caller.
    """
    if not DEBUG_MODE:
        return jsonify({"error": "Debug mode disabled"}), 403
    return jsonify({
        "environment": dict(os.environ),
        "db_config": DB_CONFIG,
    })


@app.route("/api/v1/db/ping", methods=["GET"])
def db_ping():
    """Checks DB reachability — confirms PIVOT_SERVER → CRITICAL_ASSET link."""
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT version()")
        version = cur.fetchone()[0]
        cur.close()
        conn.close()
        return jsonify({"status": "connected", "db_version": version, "db_host": DB_CONFIG["host"]})
    except Exception as e:
        return jsonify({"status": "error", "detail": str(e)}), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
