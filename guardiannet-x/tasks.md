# GuardianNet X — Implementation Task List

> All tasks are discrete, testable, and ordered by dependency.

---

## PHASE 0: Repository Scaffolding

### T-00.1 — Create Monorepo Directory Structure ✅
- Create `guardiannet-x/` root with subdirectories per architecture spec.
- **Test:** `tree guardiannet-x/` shows all required directories.

### T-00.2 — Root `docker-compose.yml` ✅
- Define all 6 services: `postgres`, `neo4j`, `backend`, `frontend`, `exposed-web`, `internal-app`, `critical-db`.
- Configure `dmz_net` and `internal_net` networks.
- **Test:** `docker-compose config` exits 0 with no warnings.

### T-00.3 — `.env.example` ✅
- Document all required environment variables with placeholder values.
- **Test:** Copy to `.env`, fill values → `docker-compose up` reads all vars correctly.

---

## PHASE 1: Target Lab

### T-01.1 — `exposed-web` Container ✅
- Dockerfile: Python 3.11-slim base + outdated Nginx + Flask app.
- Flask app: serves on :8080, missing security headers, SSRF proxy endpoint, hardcoded `INTERNAL_APP_URL` env var.
- **Test:** `curl http://localhost:8080/health` returns 200; `trivy image exposed-web` finds ≥1 CVE.

### T-01.2 — `internal-app` Container ✅
- Dockerfile: Python 3.11-slim + Flask + outdated `requests`, `pyjwt`, `urllib3`.
- Endpoints: `/health`, `/api/v1/internal/query` (unauthenticated admin), `/api/v1/db/records`.
- Env: `DB_HOST`, `DB_PASSWORD` hardcoded as environment variables.
- **Test:** `curl http://internal-app:5000/api/v1/internal/query` returns data without auth token.

### T-01.3 — `critical-db` Container ✅
- PostgreSQL 13 with `pg_hba.conf` trust auth for `internal_net`.
- Init SQL: create `customer_financials` table, seed 100 mock records.
- **Test:** `psql -h critical-db -U guardian` connects without password from `internal-app`.

---

## PHASE 2: Backend Core

### T-02.1 — `backend/Dockerfile` ✅
- Base: `python:3.11-slim`
- Install: `nmap`, `curl`, `docker-cli`; install Trivy via release download script.
- Mount Docker socket: `/var/run/docker.sock`.
- **Test:** `docker exec backend nmap --version` and `docker exec backend trivy --version` succeed.

### T-02.2 — `backend/requirements.txt` ✅
- FastAPI, uvicorn, sqlalchemy[asyncio], asyncpg, neo4j, networkx, python-nmap, docker, google-genai, httpx, pydantic-settings, python-dotenv.
- **Test:** `pip install -r requirements.txt` exits 0.

### T-02.3 — `core/config.py` ✅
- Pydantic `BaseSettings` loading all env vars with types and defaults.
- **Test:** `from app.core.config import settings; settings.gemini_api_key` reads env.

### T-02.4 — `core/database.py` ✅
- Async SQLAlchemy engine + session factory for PostgreSQL.
- Neo4j `AsyncDriver` initialization with connection test.
- **Test:** `pytest -k test_db_connection` passes.

### T-02.5 — `models/sql_models.py` ✅
- SQLAlchemy ORM models: `ScanRun`, `Asset`, `Port`, `Vulnerability`, `ZapAlert`, `AttackPath`, `RemediationAction`, `VerificationReport`.
- **Test:** `alembic upgrade head` creates all tables without error.

### T-02.6 — `schemas/api_schemas.py` ✅
- Pydantic v2 models mirroring all SQL models for API I/O.
- **Test:** Schema imports cleanly; `ScanRunResponse.model_validate(...)` works.

---

## PHASE 3: Scanners

### T-03.1 — `nmap_scanner.py` ✅
- Async subprocess execution of `nmap -sV --version-intensity 5 -Pn --open -oX -`.
- XML → `Asset` + `Port` Pydantic model parsing.
- Subnet allowlist validation (172.28.0.0/16 only).
- **Test:** Against lab, discovers ≥3 hosts with ≥1 open port each.

### T-03.2 — `trivy_scanner.py` ✅
- Run `trivy image --format json --scanners vuln,misconfig <image>` per discovered container.
- Parse CVE IDs, pkg, severity, installed version, fixed version.
- **Test:** Returns ≥1 CVE for `exposed-web` image.

### T-03.3 — `nvd_client.py` ✅
- Async HTTPX client hitting `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=`.
- PostgreSQL cache check before each request; write-through on cache miss.
- Exponential backoff on 429 responses.
- **Test:** First call hits NVD API; second call returns from cache.

### T-03.4 — `zap_scanner.py` ✅
- Trigger ZAP baseline scan via ZAP Docker runner or ZAP daemon API.
- Parse JSON alerts: alertType, riskLevel, url, evidence, solution.
- **Test:** Finds ≥1 alert (missing CSP/HSTS) on `http://exposed-web:8080`.

---

## PHASE 4: Graph Engine

### T-04.1 — `graph_builder.py` ✅
- Build `nx.DiGraph` from `Asset` and `Port` records.
- Infer `NETWORK_REACHABLE` edges from shared network zones + open ports.
- Infer `TRUST_OR_CREDENTIAL_LINK` from discovered env/credential relationships.
- Mirror to Neo4j with `MERGE` Cypher queries.
- **Test:** Graph has 3 nodes; `exposed-web → internal-app → critical-db` path exists.

### T-04.2 — `path_analyzer.py` ✅
- `nx.all_simple_paths` from ENTRY_POINT nodes to CRITICAL_ASSET nodes.
- Dijkstra shortest path weighted by `10.1 - max_cvss`.
- Return `AttackPath` records with ordered node list.
- **Test:** At least 1 path found from `exposed-web` to `critical-db`.

### T-04.3 — `risk_scorer.py` ✅
- `PathRiskScore = (MaxCVSS×0.40 + Reachability×0.30 + Criticality×0.30) × Multiplier`
- `Reachability`: 10.0 for internet_exposed; `10.0 / hop_count` for internal hops.
- `ExploitChainMultiplier`: 1.0 + 0.1 per additional exploitable hop.
- **Test:** `exposed-web → internal-app → critical-db` scores ≥ 70/100.

---

## PHASE 5: AI Analyst

### T-05.1 — `gemini_service.py` ✅
- Build structured prompt from attack path subgraph + CVEs + ZAP findings.
- Call `google-genai` SDK with `response_schema` for JSON output.
- Return `GeminiAnalysis`: executive_summary, kill_chain steps, prioritized_remediations.
- **Test:** Returns valid JSON with all three fields populated; no hallucinated CVE IDs.

---

## PHASE 6: Simulator

### T-06.1 — `what_if.py` ✅
- BFS from `compromised_node_id` over edges where `max_cvss >= 4.0` or credential link.
- Classify nodes: ENTRY, COMPROMISED, AT_RISK, CONTAINED.
- Support `block_edge_ids` to remove edges before traversal.
- **Test:** Compromising `exposed-web` marks `internal-app` COMPROMISED, `critical-db` AT_RISK.

### T-06.2 — `verifier.py` ✅
- Record BEFORE state: ports, path status, risk score.
- Execute Docker SDK action: network disconnect / exec config patch.
- Re-run nmap + trivy + NetworkX path traversal.
- Build `VerificationReport` with Before/After diff and evidence.
- **Test:** After `ISOLATE_INTERNAL_ROUTE`, path `exposed-web → critical-db` status = `BLOCKED`.

---

## PHASE 7: API Layer

### T-07.1 — `routes.py` ✅
- Implement all 10 REST endpoints per API contract.
- SSE endpoint `/api/v1/scan/progress` emits pipeline stage events.
- Input validation: subnet allowlist, known action_type enum.
- **Test:** `pytest tests/test_routes.py` all pass; Swagger UI renders at `/docs`.

### T-07.2 — `main.py` ✅
- FastAPI app with lifespan startup (DB init, table create, Neo4j ping).
- CORS middleware for frontend origin.
- Mount router; configure logging.
- **Test:** `uvicorn app.main:app` starts without errors; `/health` returns `{"status":"ok"}`.

---

## PHASE 8: Frontend

### T-08.1 — Project Bootstrap ✅
- Vite + React 18 + TypeScript template.
- Install: `@xyflow/react`, `tailwindcss`, `lucide-react`, `axios`.
- Configure Tailwind dark mode + custom SOC color palette.
- **Test:** `npm run dev` starts; blank dark page loads.

### T-08.2 — `types/api.ts` ✅
- TypeScript interfaces mirroring all backend Pydantic schemas.
- **Test:** TypeScript compiler finds no type errors.

### T-08.3 — `api/client.ts` ✅
- Typed Axios instance with base URL from env.
- Functions for all 10 API endpoints.
- SSE client using `EventSource` for scan progress.
- **Test:** `getScanStatus()` returns typed `ScanRunResponse`.

### T-08.4 — `TopCommandBar.tsx` ✅
- 7-stage pipeline stepper with active/completed/pending states.
- "Run Full Discovery & Scan" button, subnet selector, live stage highlight.
- **Test:** Clicking scan button POSTs to `/api/v1/scan/run`; stages advance via SSE.

### T-08.5 — `PostureKpiBar.tsx` ✅
- 5 KPI cards: Assets, Vulns (C/H/M/L), Critical Exposed, Attack Paths, Verified Fixes.
- Auto-refreshes every 10 seconds.
- **Test:** After scan completes, all 5 counters show non-zero values.

### T-08.6 — `AttackGraphCanvas.tsx` ✅
- `@xyflow/react` canvas with custom `AssetNode` component.
- Animated `AttackEdge` (pulsing red) and `BlockedEdge` (dashed green) custom edges.
- Node click handler triggers What-If panel.
- **Test:** 3-node graph renders after scan; attack path animated.

### T-08.7 — `WhatIfSimulatorPanel.tsx` ✅
- Overlay panel showing blast radius from selected node.
- Node color updates: ENTRY=cyan, COMPROMISED=red, AT_RISK=amber, CONTAINED=green.
- **Test:** Selecting `exposed-web` marks `internal-app` red, `critical-db` amber.

### T-08.8 — `AiRemediationDrawer.tsx` ✅
- Right-side slide drawer with Gemini executive summary, kill chain steps, fix cards.
- Each fix card: description, risk score delta preview, "Apply in Lab & Verify" button.
- **Test:** Drawer opens with AI content after Gemini call; fix button triggers remediation endpoint.

### T-08.9 — `VerificationDiffModal.tsx` ✅
- Side-by-side Before/After panels with status badges and risk score diff.
- Expandable raw evidence section (nmap/trivy output).
- **Test:** Modal shows BEFORE risk ≥70, AFTER risk ≤30, path BLOCKED.

### T-08.10 — `AssetVulnTable.tsx` ✅
- Tabbed table: Assets tab (IP, hostname, role, ports) + Vulnerabilities tab (CVE, CVSS, severity).
- Search input + severity filter buttons.
- **Test:** All 3 lab containers appear; CVE filter for CRITICAL shows only high-severity rows.

### T-08.11 — `App.tsx` Main Layout ✅
- Full-screen dark layout assembling all components.
- Global state management via React Context / `useState`.
- **Test:** Full page loads; all components render without console errors.

---

## PHASE 9: Integration & Documentation

### T-09.1 — End-to-End Integration Test ✅
- `docker-compose up --build` → all services healthy.
- Click "Run Full Discovery & Scan" → pipeline completes → graph rendered.
- Click "Apply in Lab & Verify" → `REACHABLE` → `BLOCKED`.
- **Test:** All acceptance criteria from spec met.

### T-09.2 — `README.md` ✅
- Architecture diagram, prerequisites, setup steps, env var guide, hackathon demo script.
- **Test:** A team member follows README and runs the demo in <10 minutes.
