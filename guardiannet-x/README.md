# GuardianNet X

> **"Don't Wait for an Attack. Predict It. Simulate It. Stop It."**

An AI-powered predictive cybersecurity platform that connects infrastructure assets, vulnerabilities, threat intelligence, and attack paths — from real-time discovery to cryptographically verified remediation — against an isolated 3-tier Docker target lab.

**Zero mock data. Every CVE, port, graph edge, blast radius, and before/after diff comes from live tool execution.**

---

## Architecture Overview

```
┌───────────────────────────────────────────────────────────────────┐
│                   SOC Dashboard  :5173                             │
│  React 18 · TypeScript · Vite · Tailwind CSS · @xyflow/react       │
│                                                                    │
│  TopCommandBar ─ 7-Stage Pipeline Stepper                         │
│  PostureKpiBar ─ 5 Live KPI Telemetry Cards                       │
│  AttackGraphCanvas ─ Interactive Topology + What-If Sim           │
│  AiRemediationDrawer ─ Gemini Kill Chain + Fix Playbooks          │
│  VerificationDiffModal ─ Before/After Scanner Proof               │
│  LiveScannerConsole ─ Real-time SSE log stream                    │
└──────────────────────────────┬────────────────────────────────────┘
                               │  REST / SSE
┌──────────────────────────────▼────────────────────────────────────┐
│              Backend  :8000  (Python 3.11 · FastAPI)               │
│                                                                    │
│  STAGE 1 ── DISCOVER   docker_inspector + nmap_scanner            │
│  STAGE 2 ── ASSESS     trivy_scanner + web_dast_scanner           │
│                        + nvd_client  (NVD CVE 2.0 API)            │
│  STAGE 3 ── CORRELATE  graph_builder (NetworkX + Neo4j)           │
│  STAGE 4 ── PREDICT    path_analyzer + risk_scorer + Gemini AI    │
│                                                                    │
│  SIMULATE ─ what_if.py     BFS blast-radius simulation            │
│  REMEDIATE─ verifier.py    Docker SDK mutations                   │
│  VERIFY   ─ verifier.py    re-scan + nx.has_path proof            │
│                                                                    │
│  Persistence: PostgreSQL (async SQLAlchemy) + Neo4j               │
└──────────────────────────────┬────────────────────────────────────┘
                               │ Docker socket + network API
┌──────────────────────────────▼────────────────────────────────────┐
│              Isolated 3-Tier Target Lab                            │
│                                                                    │
│  mgmt_net  172.28.0.0/24   (platform services)                    │
│  dmz_net   172.28.1.0/24   (internet-facing zone)                 │
│  internal_net 172.28.2.0/24 internal:true (crown-jewel zone)      │
│                                                                    │
│  ┌──────────────────────────────────────────────────────────┐     │
│  │  exposed-web  172.28.1.10 / 172.28.2.10  :18080          │     │
│  │  python:3.9-slim-bullseye  Flask 1.1.2  Werkzeug 1.0.1   │     │
│  │  Vulnerabilities: outdated deps, missing headers,         │     │
│  │  SSRF /api/proxy, info-leak /debug/env                   │     │
│  └────────────────────────┬─────────────────────────────────┘     │
│                           │ APP_TRUST_LINK (internal_net)         │
│  ┌────────────────────────▼─────────────────────────────────┐     │
│  │  internal-app  172.28.2.20  :5000  (NO host port)         │     │
│  │  Flask 1.1.2  PyJWT 1.7.1  psycopg2-binary 2.8.6         │     │
│  │  Vulnerabilities: unauthenticated /api/v1/internal/records│     │
│  └────────────────────────┬─────────────────────────────────┘     │
│                           │ APP_TRUST_LINK (internal_net)         │
│  ┌────────────────────────▼─────────────────────────────────┐     │
│  │  critical-db  172.28.2.30  :5432  (NO host port)          │     │
│  │  postgres:13-alpine  enterprise_vault DB                  │     │
│  │  customer_financials (20 records) + api_master_keys (5)   │     │
│  │  Misconfiguration: pg_hba trust auth for internal_net     │     │
│  └──────────────────────────────────────────────────────────┘     │
└───────────────────────────────────────────────────────────────────┘
```

**7-Stage Pipeline:**
```
DISCOVER → ASSESS → CORRELATE → PREDICT → SIMULATE → REMEDIATE → VERIFY
```

---

## Prerequisites

| Requirement | Version |
|-------------|---------|
| Docker Engine | 24+ |
| Docker Compose | v2.20+ |
| RAM | 8 GB (16 GB recommended) |
| Disk free | 12 GB |
| OS | Linux / macOS / Windows (WSL2) |

> **Note on local development (non-Docker):** The frontend requires **Node.js 20 LTS** (not Node 24) for local `npm run build` due to a postcss/Tailwind compatibility issue on Node 24. When running via `docker-compose up --build` the build happens inside a `node:20-alpine` container so this does not apply.

**API Keys required:**

| Key | Where to get | Required? |
|-----|-------------|-----------|
| `GEMINI_API_KEY` | [aistudio.google.com/app/apikey](https://aistudio.google.com/app/apikey) | Yes — for AI kill-chain analysis |
| `NVD_API_KEY` | [nvd.nist.gov/developers/request-an-api-key](https://nvd.nist.gov/developers/request-an-api-key) | Optional (raises rate limit 5→50 req/30s) |

---

## Quick Start

```bash
# 1. Clone
git clone <repo-url> guardiannet-x
cd guardiannet-x

# 2. Configure
cp .env.example .env
# Edit .env — set GEMINI_API_KEY (required) and optionally NVD_API_KEY

# 3. Launch everything
docker-compose up --build

# Or use the Makefile shortcut:
make up
```

First build takes 8–12 minutes (Trivy binary download + Docker layer builds).

Watch for healthy signals:
```
guardiannet-postgres  | database system is ready to accept connections
guardiannet-neo4j     | Started.
guardiannet-backend   | GuardianNet X ready on port 8000
guardiannet-frontend  | INFO: Accepting connections on port 5173
```

**Access:**

| Service | URL |
|---------|-----|
| SOC Dashboard | http://localhost:5173 |
| Backend API + Swagger | http://localhost:8000/docs |
| Neo4j Browser | http://localhost:7474 |
| Target Lab (exposed-web) | http://localhost:18080 |

---

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `GEMINI_API_KEY` | _(required)_ | Google Gemini API key |
| `NVD_API_KEY` | _(empty)_ | NVD API key (optional) |
| `POSTGRES_USER` | `guardian` | Platform DB user |
| `POSTGRES_PASSWORD` | `guardian_secret` | Platform DB password — **change this** |
| `POSTGRES_DB` | `guardiannet` | Platform DB name |
| `NEO4J_PASSWORD` | `guardian_neo4j` | Neo4j password — **change this** |
| `TARGET_SUBNETS` | `172.28.1.0/24,172.28.2.0/24` | Subnets to scan (must be within 172.28.0.0/16) |
| `VITE_API_BASE_URL` | `http://localhost:8000` | Frontend API base |

---

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/v1/scans/start` | Trigger full 4-stage pipeline |
| `GET` | `/api/v1/scans/{id}/stream` | **SSE** live pipeline progress |
| `GET` | `/api/v1/scans/latest` | Full dashboard state |
| `POST` | `/api/v1/simulate/what-if` | BFS blast-radius simulation |
| `POST` | `/api/v1/remediate/verify` | Execute Docker fix + re-scan |
| `GET` | `/api/v1/verifications` | List all verification reports |
| `POST` | `/api/v1/lab/reset` | Reset target lab containers |

---

## End-to-End Verification Walkthrough

### Step 1 — Confirm lab containers are running

```bash
docker-compose ps
# Should show: exposed-web, internal-app, critical-db all "Up"
```

### Step 2 — Trigger scan from UI

1. Open http://localhost:5173
2. Click **"Run Live Scan"**
3. Watch the **Live Telemetry** console at the bottom:

```
DISCOVER  2%  — Docker inspector: 3 managed containers
DISCOVER  5%  — Running: nmap -sV --version-intensity 5 -Pn --open ...
DISCOVER 20%  — Nmap complete — 3 hosts discovered, 3 open ports
ASSESS   25%  — Trivy scanning guardiannet-x-exposed-web (1/2)
ASSESS   48%  — DAST probing http://172.28.1.10:8080 (1/2)
ASSESS   50%  — DAST http://172.28.1.10:8080: 4 findings (2 CRITICAL)
ASSESS   62%  — NVD enriched CVE-2022-29361 — CVSS 9.8
CORRELATE 70% — Graph: 3 nodes, 4 edges
PREDICT  78%  — 3 attack paths ranked
PREDICT  86%  — Calling Gemini AI analyst...
PREDICT  88%  — Gemini analysis complete
COMPLETED 100%— ✅ Pipeline complete
```

### Step 3 — Verify real Nmap discovery

The **Asset & Vuln Explorer** tab (bottom panel) shows 3 assets:
- `exposed-web` — 172.28.1.10 / 172.28.2.10 — ENTRY_POINT — port 8080/tcp
- `internal-app` — 172.28.2.20 — PIVOT_SERVER — port 5000/tcp
- `critical-db` — 172.28.2.30 — CRITICAL_ASSET — port 5432/tcp

### Step 4 — Verify real Trivy CVE extraction

Switch to the **CVEs / DAST** tab. You should see:
- Real `CVE-*` IDs from outdated Flask, Werkzeug, PyJWT, urllib3, psycopg2
- `DAST-SSRF-PIVOT` CRITICAL — confirmed SSRF to internal-app
- `DAST-UNAUTH-API` CRITICAL — unauthenticated /api/v1/internal/records
- `DAST-INFO-LEAK` HIGH — /debug/env returns internal service config
- `DAST-HDR-CSP` MEDIUM — missing Content-Security-Policy header
- NVD-enriched CVEs show CVSS v3.1 scores from the official NVD database

### Step 5 — Attack path rendered in graph

The **React Flow canvas** shows the live attack path:
```
exposed-web ──[APP_TRUST_LINK, animated red]──► internal-app ──[APP_TRUST_LINK]──► critical-db
```
Top path risk score displayed in the banner (typically 75–95/100).

### Step 6 — Gemini AI Kill Chain (right panel)

The **AI Analysis** drawer shows (content grounded in real scan data):
- Executive summary naming actual CVEs and DAST findings
- Kill chain steps: SSRF → pivot → unauthenticated DB query
- 3 ranked remediation playbooks with exact shell commands

### Step 7 — What-If Blast Radius Simulation

1. Click the `exposed-web` node on the graph
2. The **What-If Simulator** panel appears
3. Click **"Run Blast-Radius Simulation"**
4. Result: `internal-app = COMPROMISED`, `critical-db = AT_RISK`, `blast_radius = 100%`

### Step 8 — Apply Fix & Verify

In the AI drawer, click **"Apply in Lab & Verify"** on the `ISOLATE_DMZ_TO_INTERNAL` playbook.

The backend:
1. Calls `docker.networks.get("guardiannet-x_internal_net")`
2. Calls `internal_net.disconnect(exposed-web, force=True)`
3. Re-runs nmap + docker_inspector + web_dast_scanner
4. Calls `nx.has_path(G_after, exposed-web, critical-db)` → **False**

The **Verification Proof** modal appears showing:

```
┌──────────────────────────────┬──────────────────────────────┐
│         BEFORE FIX           │      AFTER VERIFICATION      │
├──────────────────────────────┼──────────────────────────────┤
│ Finding:    OPEN             │ Finding:    VERIFIED         │
│ Path:       REACHABLE        │ Path:       BLOCKED          │
│ Risk Score: 91.4/100         │ Risk Score: 15.5/100 (-83%)  │
│ Open Ports: 8080, 5000, 5432 │ Open Ports: (isolated)       │
│ Findings:   12               │ Findings:   10               │
└──────────────────────────────┴──────────────────────────────┘
```

Expand **"Raw Scanner Proof Logs"** to see the actual Docker SDK output and NetworkX path check result.

---

## Makefile Commands

```bash
make up           # docker-compose up --build -d
make down         # docker-compose down
make logs         # Follow backend + frontend logs
make reset        # POST /api/v1/lab/reset (reconnects lab containers)
make shell-backend  # bash into guardiannet-backend
make ps           # docker-compose ps
make clean        # down -v + image prune
```

---

## Project Structure

```
guardiannet-x/
├── docker-compose.yml          3-network orchestration (mgmt/dmz/internal)
├── .env.example                Environment variable template
├── Makefile                    Dev shortcuts
├── README.md
│
├── target-lab/
│   ├── exposed-web/            Tier 1: ENTRY_POINT (172.28.1.10 / 172.28.2.10)
│   │   ├── Dockerfile          python:3.9-slim-bullseye + nginx + outdated Flask
│   │   ├── nginx.conf          server_tokens on, no security headers
│   │   ├── requirements.txt    Flask==1.1.2, Werkzeug==1.0.1, ...
│   │   └── app.py              /debug/env + /api/proxy (SSRF)
│   ├── internal-app/           Tier 2: PIVOT_SERVER (172.28.2.20)
│   │   ├── Dockerfile          python:3.9-slim-bullseye + outdated deps
│   │   ├── requirements.txt    Flask==1.1.2, PyJWT==1.7.1, psycopg2==2.8.6
│   │   └── app.py              /api/v1/internal/records (no auth)
│   └── critical-db/            Tier 3: CRITICAL_ASSET (172.28.2.30)
│       ├── Dockerfile          postgres:13-alpine
│       ├── pg_hba.conf         trust auth for 172.28.2.0/24 (intentional flaw)
│       └── init.sql            customer_financials + api_master_keys
│
├── backend/
│   ├── Dockerfile              python:3.11-slim-bookworm + nmap + trivy + docker.io
│   ├── requirements.txt
│   └── app/
│       ├── main.py             FastAPI app + lifespan + CORS
│       ├── core/
│       │   ├── config.py       Pydantic v2 BaseSettings + subnet validator
│       │   ├── database.py     Async SQLAlchemy + Neo4j graceful fallback
│       │   └── events.py       SSE EventBroadcaster (asyncio.Queue per scan)
│       ├── models/db_models.py 7 ORM tables (ScanRun, Asset, AssetPort,
│       │                         Vulnerability, AttackPath, VerificationReport, NvdCache)
│       ├── schemas/api_schemas.py  Pydantic v2 DTOs for all endpoints
│       ├── scanners/
│       │   ├── docker_inspector.py  guardiannet.managed label discovery
│       │   ├── nmap_scanner.py      asyncio subprocess + XML parse
│       │   ├── trivy_scanner.py     trivy image JSON + CVE/misconfig parse
│       │   ├── web_dast_scanner.py  6 httpx DAST probes
│       │   └── nvd_client.py        NVD 2.0 API + PostgreSQL write-through cache
│       ├── graph_engine/
│       │   ├── graph_builder.py     NetworkX DiGraph + Neo4j MERGE sync
│       │   ├── path_analyzer.py     all_simple_paths + risk ranking
│       │   └── risk_scorer.py       compute_node_risk + compute_path_risk
│       ├── ai_analyst/
│       │   └── gemini_service.py    google-genai asyncio.to_thread + structured JSON
│       ├── simulator/
│       │   ├── what_if.py           BFS blast-radius + SimState classification
│       │   └── verifier.py          Docker SDK mutations + re-scan + VerificationReport
│       └── api/routes.py            8 REST + SSE endpoints + pipeline background task
│
└── frontend/
    ├── Dockerfile
    ├── package.json             @xyflow/react 12, lucide-react, axios
    ├── tailwind.config.js       SOC dark palette
    └── src/
        ├── types/api.ts         TS mirrors of all Pydantic schemas
        ├── api/client.ts        Typed axios client
        ├── hooks/useScanStream.ts  SSE EventSource hook
        └── components/
            ├── TopCommandBar.tsx
            ├── PipelineStepper.tsx
            ├── PostureKpiBar.tsx
            ├── AttackGraphCanvas.tsx
            ├── nodes/SecurityAssetNode.tsx
            ├── edges/AttackPathEdge.tsx
            ├── WhatIfSimulatorPanel.tsx
            ├── AiRemediationDrawer.tsx
            ├── VerificationDiffModal.tsx
            ├── AssetVulnExplorer.tsx
            └── LiveScannerConsole.tsx
```

---

## Security Notes

- Scanning is enforced to `172.28.0.0/16` only via code-level allowlist in `config.py`; any attempt to scan outside the lab raises a `ValueError` before nmap is invoked.
- The Docker socket is mounted into the backend container only; it is never accessible from the frontend.
- All secrets are environment variables — never logged, never returned to the frontend.
- NVD API key is never embedded in API responses.
- The target lab containers are **intentionally vulnerable** — never expose ports 18080, 5000, or 5432 to the internet.

---

## Troubleshooting

| Symptom | Fix |
|---------|-----|
| `nmap not found` | Rebuild backend image: `make build` |
| `trivy: no data` | First run downloads the Trivy DB (~200 MB). Allow extra time and ensure internet access from the backend container. |
| `Gemini unavailable` | Set `GEMINI_API_KEY` in `.env` and restart: `docker-compose restart backend` |
| `NVD 429 rate limit` | Set `NVD_API_KEY` in `.env` for 50 req/30s, or wait — the client retries with exponential backoff automatically. |
| `Neo4j connection failed` | Non-fatal. Backend falls back to NetworkX-only mode. Check `docker-compose ps guardiannet-neo4j`. |
| `exposed-web not on internal_net after reset` | Run `make reset` or `POST /api/v1/lab/reset` to reconnect the container. |
| Frontend blank / no data | Confirm backend is healthy: `curl http://localhost:8000/health` |
| `postcss ./at-rule` error on local npm build | Use `docker-compose up --build` (builds inside Node 20 container). For local dev, use Node 20 LTS not Node 24. |

---

*GuardianNet X — Phase 1 MVP · Team Hash*
