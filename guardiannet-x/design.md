# GuardianNet X — System Design Document

> *"Don't Wait for an Attack. Predict It. Simulate It. Stop It."*

---

## 1. System Overview

GuardianNet X is an AI-powered predictive cybersecurity platform that automates the full offensive/defensive lifecycle:
**Asset Discovery → Vulnerability Assessment → Threat Graph Correlation → AI Attack Prediction → What-If Simulation → Automated Remediation → Verified Defence.**

All data flows from real tool execution (Nmap, Trivy, OWASP ZAP, NVD API, Docker SDK) against an isolated internal Docker lab. Zero mock data is ever returned.

---

## 2. High-Level Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                        BROWSER (SOC Dashboard)                       │
│   React 18 + TypeScript + Vite + Tailwind CSS + @xyflow/react        │
│   TopCommandBar │ KPI Strip │ AttackGraph Canvas │ AI Drawer          │
└──────────────────────────┬──────────────────────────────────────────┘
                           │ REST / SSE
┌──────────────────────────▼──────────────────────────────────────────┐
│                      BACKEND (FastAPI / Python 3.11)                  │
│                                                                       │
│  ┌──────────┐  ┌──────────┐  ┌──────────────┐  ┌────────────────┐  │
│  │  Nmap    │  │  Trivy   │  │  OWASP ZAP   │  │  NVD REST API  │  │
│  │ Scanner  │  │ Scanner  │  │   Scanner    │  │  CVE Client    │  │
│  └────┬─────┘  └────┬─────┘  └──────┬───────┘  └───────┬────────┘  │
│       │             │               │                   │            │
│  ┌────▼─────────────▼───────────────▼───────────────────▼────────┐  │
│  │                  Graph Engine (NetworkX + Neo4j)                │  │
│  │  graph_builder → path_analyzer → risk_scorer                   │  │
│  └────────────────────────────┬───────────────────────────────────┘  │
│                               │                                       │
│  ┌────────────────────────────▼──────────────────┐                   │
│  │          AI Analyst (Google Gemini API)        │                   │
│  │  Structured JSON: Kill Chain + Remediations    │                   │
│  └────────────────────────────┬──────────────────┘                   │
│                               │                                       │
│  ┌────────────────────────────▼──────────────────┐                   │
│  │      Simulator (What-If + Verifier)            │                   │
│  │  Docker SDK: real network isolation / fix      │                   │
│  └───────────────────────────────────────────────┘                   │
│                                                                       │
│  Persistence: PostgreSQL (async SQLAlchemy) + Neo4j                  │
└───────────────────────────────────────────────────────────────────────┘
                           │ Docker socket / network calls
┌──────────────────────────▼──────────────────────────────────────────┐
│                   ISOLATED 3-TIER TARGET LAB                          │
│                                                                       │
│  ┌─────────────────┐  dmz_net    ┌──────────────────────────────┐   │
│  │  exposed-web    │◄────────────│  guardiannet-backend scanner  │   │
│  │  Nginx+Flask    │             └──────────────────────────────┘   │
│  │  port 8080      │                                                  │
│  │  dmz_net +      │  internal_net                                   │
│  │  internal_net   ├─────────────►  internal-app (Flask :5000)       │
│  └─────────────────┘             │  internal_net only                │
│                                  │        │                           │
│                                  │        ▼                           │
│                                  │  critical-db (Postgres :5432)      │
│                                  │  internal_net only                 │
│                                  └──────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────┘
```

---

## 3. Network Topology

| Network | Subnet | Type | Members |
|---------|--------|------|---------|
| `dmz_net` | 172.28.1.0/24 | bridge | backend, exposed-web |
| `internal_net` | 172.28.2.0/24 | internal bridge | exposed-web, internal-app, critical-db, backend (scanner only) |

**Attack Chain:** `Internet → exposed-web:8080 → internal-app:5000 → critical-db:5432`

---

## 4. Data Flow — 7-Stage Pipeline

```
Stage 1: DISCOVER
  nmap -sV -Pn --open → Asset{ip, hostname, ports, services, CPE}

Stage 2: ASSESS
  trivy image → CVE{id, pkg, severity, cvss}
  zap-baseline → Alert{type, url, risk, evidence}
  NVD API → CVE{cvss_v3, vector, cwe, description}

Stage 3: CORRELATE
  NetworkX DiGraph + Neo4j Cypher MERGE
  Nodes: Asset, Vulnerability
  Edges: NETWORK_REACHABLE, HAS_VULNERABILITY, TRUST_OR_CREDENTIAL_LINK

Stage 4: PREDICT
  path_analyzer → all_simple_paths(ENTRY_POINT → CRITICAL_ASSET)
  risk_scorer → PathRiskScore (CVSS×0.4 + Reachability×0.3 + Criticality×0.3)
  Gemini API → executive_summary + kill_chain + remediations

Stage 5: SIMULATE
  what_if(compromised_node) → BFS blast radius
  Classify: ENTRY | COMPROMISED | AT_RISK | CONTAINED

Stage 6: REMEDIATE
  Docker SDK → network disconnect / config patch / firewall rule

Stage 7: VERIFY
  Re-run nmap + trivy + ZAP + NetworkX
  Generate Before/After evidence report
```

---

## 5. Database Schema

### PostgreSQL (via async SQLAlchemy)

```
scan_runs        : id, started_at, completed_at, status, target_subnet
assets           : id, scan_run_id, ip, hostname, mac, role, criticality, network_zone, internet_exposed
ports            : id, asset_id, port, protocol, state, service, product, version, cpe
vulnerabilities  : id, asset_id, cve_id, source, severity, cvss_score, cvss_vector, pkg_name, pkg_version, fixed_version, description
zap_alerts       : id, asset_id, alert_type, risk_level, url, evidence, solution
attack_paths     : id, scan_run_id, path_nodes (JSON), path_edges (JSON), risk_score, status
remediation_actions : id, path_id, action_type, executed_at, status
verification_reports: id, action_id, before_state (JSON), after_state (JSON), risk_reduction_pct, timestamp
```

### Neo4j

Nodes: `(:Asset)`, `(:Vulnerability)`
Relationships: `[:NETWORK_REACHABLE]`, `[:HAS_VULNERABILITY]`, `[:TRUST_OR_CREDENTIAL_LINK]`, `[:EXPOSES_SERVICE]`

---

## 6. API Contract

| Method | Path | Description |
|--------|------|-------------|
| POST | `/api/v1/scan/run` | Trigger full 7-stage pipeline |
| GET | `/api/v1/scan/status/{run_id}` | Poll scan progress |
| GET | `/api/v1/scan/progress` | SSE live progress stream |
| GET | `/api/v1/assets` | All discovered assets + ports |
| GET | `/api/v1/vulnerabilities` | All CVEs + ZAP alerts |
| GET | `/api/v1/graph` | Full attack graph (nodes + edges) |
| GET | `/api/v1/attack-paths` | Ranked attack paths |
| GET | `/api/v1/ai-analysis/{path_id}` | Gemini AI analysis for path |
| POST | `/api/v1/simulate/what-if` | Blast radius simulation |
| POST | `/api/v1/remediate/verify` | Execute fix + re-scan + verify |
| GET | `/api/v1/verification/{action_id}` | Fetch verification report |

---

## 7. Frontend Component Architecture

```
App.tsx
├── TopCommandBar          — Pipeline stage tracker + scan launcher
├── PostureKpiBar          — 5 live KPI counters
├── AttackGraphCanvas      — React Flow topology + attack paths
│   └── Custom Nodes: AssetNode (ENTRY/PIVOT/CRITICAL)
│   └── Custom Edges: AttackEdge (animated red), BlockedEdge (dashed green)
├── WhatIfSimulatorPanel   — Blast radius overlay on graph
├── AiRemediationDrawer    — Gemini kill chain + fix cards
│   └── VerificationDiffModal — Before/After evidence proof
└── AssetVulnTable         — Searchable CVE/asset inventory
```

---

## 8. Security Design

- Backend never exposes Docker socket to frontend; all Docker ops are server-side only.
- Nmap and Trivy are strictly scoped to `172.28.0.0/16` subnets via allowlist validation.
- API keys (Gemini, NVD) loaded from environment only, never logged or returned to frontend.
- NVD responses cached in PostgreSQL to respect 50 req/30s rate limit.
- All Pydantic models use strict validation; SQL uses parameterized queries via SQLAlchemy ORM.

---

## 9. Phase 2 Extension Hooks

- `zap_scanner.py`: Active scan mode (currently baseline) — toggle via `ZAP_SCAN_MODE=active`
- `graph_builder.py`: Neo4j Bloom integration for visual graph exploration
- `gemini_service.py`: Multi-turn conversational threat Q&A (stateful session)
- `verifier.py`: Kubernetes network policy remediation adapter
- Frontend: Real-time WebSocket push for live scan event streaming
