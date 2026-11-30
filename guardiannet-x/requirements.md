# GuardianNet X — Requirements Document

---

## 1. Functional Requirements

### FR-01: Isolated Docker Target Lab
- **FR-01.1** The system MUST provision an isolated Docker environment with two bridge networks: `dmz_net` (172.28.1.0/24) and `internal_net` (172.28.2.0/24, internal=true).
- **FR-01.2** `exposed-web` MUST run on `dmz_net` AND `internal_net`, serve HTTP on port 8080, and contain scannable CVEs in its base image and Python dependencies.
- **FR-01.3** `internal-app` MUST be reachable ONLY via `internal_net` on port 5000, expose an unauthenticated debug endpoint at `/api/v1/internal/query`, and hold database credentials as environment variables.
- **FR-01.4** `critical-db` MUST run PostgreSQL on port 5432, be reachable ONLY from `internal-app` via `internal_net`, and contain a seeded `customer_financials` table with mock sensitive records.
- **FR-01.5** The backend scanner MUST have access to both networks to perform authorized scanning of all three tiers.

### FR-02: Asset Discovery (Stage 1)
- **FR-02.1** The system MUST execute a real `nmap -sV --version-intensity 5 -Pn --open` scan against configured target subnets.
- **FR-02.2** Discovered assets MUST be stored with: IP, hostname, MAC, open ports, protocol, service name, product, version string, and inferred CPEs.
- **FR-02.3** Assets on `dmz_net` MUST be automatically tagged `internet_exposed = True`.
- **FR-02.4** Each asset MUST receive an assigned `role`: `ENTRY_POINT`, `PIVOT_SERVER`, or `CRITICAL_ASSET`.

### FR-03: Vulnerability Assessment (Stage 2)
- **FR-03.1** The system MUST run `trivy image --format json --scanners vuln,misconfig` against each discovered container image.
- **FR-03.2** The system MUST trigger an OWASP ZAP baseline scan against `http://exposed-web:8080` and parse HTTP security alerts.
- **FR-03.3** For each discovered CVE, the system MUST query the NVD CVE 2.0 REST API to retrieve official CVSS v3.1 scores, attack vector, exploitability subscore, and CWE classification.
- **FR-03.4** NVD API responses MUST be cached in PostgreSQL to prevent redundant requests and respect the 50 req/30s rate limit.

### FR-04: Graph Correlation (Stage 3)
- **FR-04.1** The system MUST build a directed `networkx.DiGraph` from discovered assets and their network relationships.
- **FR-04.2** The graph MUST be mirrored to Neo4j using Cypher `MERGE` queries (with graceful fallback if Neo4j is unavailable).
- **FR-04.3** The graph MUST include edge types: `NETWORK_REACHABLE`, `HAS_VULNERABILITY`, `TRUST_OR_CREDENTIAL_LINK`, `EXPOSES_SERVICE`.
- **FR-04.4** The system MUST compute all simple attack paths from every `ENTRY_POINT` to every `CRITICAL_ASSET` using `nx.all_simple_paths`.
- **FR-04.5** A `PathRiskScore` (0–100) MUST be computed: `(MaxCVSS×0.40 + Reachability×0.30 + Criticality×0.30) × ExploitChainMultiplier`.

### FR-05: AI Predictive Analysis (Stage 4)
- **FR-05.1** The system MUST send attack path context to the Google Gemini API using the `google-genai` SDK.
- **FR-05.2** Gemini MUST return structured JSON containing: `executive_summary`, `step_by_step_kill_chain` (hop-by-hop), and `prioritized_remediations` (ranked list with exact fix actions).
- **FR-05.3** The Gemini prompt MUST include exact Nmap service versions, Trivy CVE IDs, ZAP findings, and graph path data — no hallucinated vulnerabilities permitted.

### FR-06: What-If Simulation (Stage 5)
- **FR-06.1** Given a `compromised_node_id`, the system MUST traverse the graph via BFS to identify all downstream reachable nodes.
- **FR-06.2** Each node MUST be classified as `ENTRY`, `COMPROMISED`, `AT_RISK`, or `CONTAINED`.
- **FR-06.3** The simulation MUST return: updated node states, blast-radius percentage of total infrastructure, and list of exposed critical assets.
- **FR-06.4** The simulation MUST support optional `block_edge_ids` to simulate patching specific network links.

### FR-07: Remediation & Verification (Stages 6–7)
- **FR-07.1** The system MUST execute real Docker SDK operations to apply network isolation or config patches to target-lab containers.
- **FR-07.2** Supported action types: `ISOLATE_INTERNAL_ROUTE`, `PATCH_WEB_HEADERS_AND_PORT`, `RESTRICT_DB_ACCESS`.
- **FR-07.3** After fix execution, the system MUST automatically re-run Nmap, Trivy, ZAP, and NetworkX path traversal.
- **FR-07.4** The system MUST generate a `VerificationReport` comparing Before vs. After: open ports, path status (`REACHABLE` → `BLOCKED`), risk scores, and percentage reduction.
- **FR-07.5** Raw scanner output MUST be included in the report as proof evidence.

### FR-08: Frontend SOC Dashboard
- **FR-08.1** A 7-stage pipeline progress indicator MUST show the active scan stage in real time via SSE.
- **FR-08.2** The KPI bar MUST display: Assets Discovered, Vulnerabilities (C/H/M/L counts), Critical Assets Exposed, Active Attack Paths, Verified Fixes.
- **FR-08.3** The attack graph canvas MUST render nodes as custom cards with Hostname, IP, Role badge, Criticality score, and CVE count.
- **FR-08.4** The #1 critical attack path MUST be highlighted with animated pulsing red edges; verified blocked paths MUST display as dashed emerald green.
- **FR-08.5** Clicking any node MUST trigger the What-If Compromise Simulator, recoloring downstream nodes.
- **FR-08.6** The AI Remediation Drawer MUST display Gemini's narrative, kill chain, and fix cards with "Apply in Lab & Verify" buttons.
- **FR-08.7** The Verification Modal MUST show side-by-side Before/After evidence with expandable raw scanner proof.
- **FR-08.8** The Asset & Vulnerability table MUST support search and severity filtering.

---

## 2. Non-Functional Requirements

### NFR-01: Zero Mock Data Policy
- ALL vulnerability data, risk scores, CVE IDs, attack paths, and verification results MUST derive from real tool execution. If a tool fails, the UI MUST display a structured error state — never fall back to hardcoded values.

### NFR-02: Performance
- Full 7-stage pipeline MUST complete in under 5 minutes for the 3-container lab (excluding ZAP active scan).
- API endpoints MUST respond within 2 seconds for all pre-computed data.
- SSE progress events MUST be emitted at minimum every 10 seconds during active scanning.

### NFR-03: Reliability
- The system MUST start cleanly with `docker-compose up --build` with no manual intervention.
- If Neo4j is unavailable, the system MUST fall back to NetworkX-only mode and log a warning.
- If NVD API rate-limits, the system MUST retry with exponential backoff and serve cached data.

### NFR-04: Security
- The Docker socket MUST be mounted read-write in the backend container only.
- Nmap and Trivy scans MUST only target IP ranges within `172.28.0.0/16`.
- All secrets MUST be loaded from environment variables via Pydantic `BaseSettings`.
- The backend MUST enforce CORS to only allow the frontend origin.

### NFR-05: Maintainability
- All scanner modules MUST be independently importable and testable.
- Backend MUST use async/await throughout for non-blocking I/O.
- Frontend MUST use strict TypeScript with no `any` types in API layer.

---

## 3. Constraints

- **C-01:** Active scanning is STRICTLY LIMITED to `172.28.0.0/16` Docker lab subnets.
- **C-02:** All containers run on a single Docker host (developer workstation).
- **C-03:** Gemini API requires a valid `GEMINI_API_KEY` environment variable.
- **C-04:** NVD API requests require an `NVD_API_KEY` for higher rate limits (optional but recommended).
- **C-05:** Trivy CLI must be installed in the backend Docker image.
- **C-06:** Nmap must be installed in the backend Docker image.

---

## 4. Assumptions

- The developer workstation runs Docker Engine with Linux containers.
- The `guardiannet_lab` network `172.28.0.0/16` is not in use by other services.
- The `GEMINI_API_KEY` grants access to `gemini-2.5-flash` model.
- Python 3.11+ is used in all Python containers.
