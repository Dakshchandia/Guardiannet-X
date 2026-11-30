/**
 * GuardianNet X — Scan Telemetry Simulator
 * Provides deterministic, rich multi-stage scanning telemetry with real-time logs,
 * target node highlighting, and scanner engine indicators for offline demo or simulated replay.
 */

import type { ScanProgressEvent, ScanStage } from '../types/api'

export interface SimulatedScanStep {
  stage: ScanStage
  pct: number
  log_line: string
  target: string
  engine: string
  nodeId: string
  delayMs: number
}

export const SIMULATED_SCAN_SEQUENCE: SimulatedScanStep[] = [
  // ── 1. DISCOVER STAGE ─────────────────────────
  {
    stage: 'DISCOVER',
    pct: 4,
    log_line: '[DOCKER] Inspecting active lab networks: dmz_net (172.20.1.0/24), internal_net (172.20.2.0/24), mgmt_net (172.20.3.0/24)',
    target: 'Docker Subnets (dmz_net, internal_net, mgmt_net)',
    engine: 'Docker Network Inspector',
    nodeId: 'exposed-web',
    delayMs: 350,
  },
  {
    stage: 'DISCOVER',
    pct: 9,
    log_line: '[NMAP] Running SYN stealth sweep: nmap -sS -sV 172.20.1.0/24 172.20.2.0/24 172.20.3.0/24',
    target: '172.20.1.0/24 (dmz_net)',
    engine: 'Nmap 7.94 Subnet Sweeper',
    nodeId: 'exposed-web',
    delayMs: 650,
  },
  {
    stage: 'DISCOVER',
    pct: 15,
    log_line: '[NMAP] Host discovered: 172.20.1.10 (exposed-web) -> Open ports: 80/tcp (http), 443/tcp (https), 8080/tcp (api-gw)',
    target: 'exposed-web (172.20.1.10:80/443)',
    engine: 'Nmap 7.94 Port Scanner',
    nodeId: 'exposed-web',
    delayMs: 600,
  },
  {
    stage: 'DISCOVER',
    pct: 19,
    log_line: '[NMAP] Host discovered: 172.20.2.20 (internal-app) -> Open ports: 5000/tcp (node-express API worker)',
    target: 'internal-app (172.20.2.20:5000)',
    engine: 'Nmap 7.94 Port Scanner',
    nodeId: 'internal-app',
    delayMs: 600,
  },
  {
    stage: 'DISCOVER',
    pct: 23,
    log_line: '[NMAP] Host discovered: 172.20.3.30 (critical-db) -> Open ports: 5432/tcp (postgresql 16.2 production cluster)',
    target: 'critical-db (172.20.3.30:5432)',
    engine: 'Nmap 7.94 Port Scanner',
    nodeId: 'critical-db',
    delayMs: 600,
  },
  {
    stage: 'DISCOVER',
    pct: 26,
    log_line: '[DISCOVER] Network discovery complete: 3 multi-homed containers identified across 3 isolated Docker subnets',
    target: '3-Tier Subnets (dmz, internal, mgmt)',
    engine: 'Docker Network Inspector',
    nodeId: 'exposed-web',
    delayMs: 500,
  },

  // ── 2. ASSESS STAGE ───────────────────────────
  {
    stage: 'ASSESS',
    pct: 32,
    log_line: '[TRIVY] Scanning container image for exposed-web: nginx:1.25.1-alpine...',
    target: 'exposed-web (nginx:1.25.1)',
    engine: 'Trivy Container Inspector',
    nodeId: 'exposed-web',
    delayMs: 750,
  },
  {
    stage: 'ASSESS',
    pct: 40,
    log_line: '[TRIVY] CRITICAL VULNERABILITY flagged on exposed-web: CVE-2024-3094 (CVSS 9.1 - Upstream Memory Corruption)',
    target: 'exposed-web (172.20.1.10)',
    engine: 'Trivy Container Inspector',
    nodeId: 'exposed-web',
    delayMs: 700,
  },
  {
    stage: 'ASSESS',
    pct: 48,
    log_line: '[DAST] Probing internal-app:5000/proxy endpoint for Server-Side Request Forgery (SSRF)...',
    target: 'internal-app (172.20.2.20:5000)',
    engine: 'Web DAST SSRF Probe',
    nodeId: 'internal-app',
    delayMs: 750,
  },
  {
    stage: 'ASSESS',
    pct: 55,
    log_line: '[DAST] VULNERABILITY CONFIRMED: unvalidated SSRF redirect allows pivot from internal-app -> critical-db:5432',
    target: 'internal-app (GET /proxy?url=)',
    engine: 'Web DAST SSRF Probe',
    nodeId: 'internal-app',
    delayMs: 750,
  },
  {
    stage: 'ASSESS',
    pct: 61,
    log_line: '[OSINT] Auditing NovaCorp employee credentials at :3000 against breach dumps (HIBP k-Anonymity)...',
    target: 'Aarav M. (Identity :3000)',
    engine: 'OSINT & HIBP Credential Auditor',
    nodeId: 'aarav-identity',
    delayMs: 750,
  },
  {
    stage: 'ASSESS',
    pct: 65,
    log_line: '[OSINT] WEAK CREDENTIAL CRACKED: aarav@novacorp cracked in 0.4s using profile OSINT (DOB 1999 + Pet "Bruno")',
    target: 'Aarav M. (Identity :3000)',
    engine: 'OSINT & HIBP Credential Auditor',
    nodeId: 'aarav-identity',
    delayMs: 750,
  },
  {
    stage: 'ASSESS',
    pct: 68,
    log_line: '[DATA-LEAK] Inspecting uploaded vault documents: bank_stmt.pdf, q4_payroll.xlsx, and .env secrets detected',
    target: 'Sensitive Vault Docs',
    engine: 'Sensitive Data Exposure Inspector',
    nodeId: 'vault-docs',
    delayMs: 650,
  },

  // ── 3. CORRELATE STAGE ────────────────────────
  {
    stage: 'CORRELATE',
    pct: 72,
    log_line: '[NEO4J] Building multi-tier attack graph: syncing 5 nodes and 8 directional edges to Neo4j database...',
    target: 'Neo4j Graph Engine',
    engine: 'Graph Correlation Engine',
    nodeId: 'internal-app',
    delayMs: 800,
  },
  {
    stage: 'CORRELATE',
    pct: 78,
    log_line: '[NEO4J] Critical Attack Path #1 identified: exposed-web -> internal-app -> critical-db (Risk: 91.1/100, REACHABLE)',
    target: 'critical-db (172.20.3.30:5432)',
    engine: 'Graph Correlation Engine',
    nodeId: 'critical-db',
    delayMs: 800,
  },
  {
    stage: 'CORRELATE',
    pct: 82,
    log_line: '[CORRELATE] Correlated 2 lateral kill-chains connecting compromised employee identity to production DB',
    target: 'Aarav M. -> critical-db (Lateral Hop)',
    engine: 'Graph Correlation Engine',
    nodeId: 'aarav-identity',
    delayMs: 700,
  },

  // ── 4. PREDICT STAGE ──────────────────────────
  {
    stage: 'PREDICT',
    pct: 88,
    log_line: '[GEMINI AI] Synthesizing multi-stage kill-chain narrative with Google Gemini 1.5 Pro...',
    target: 'Gemini 1.5 Threat Analyst',
    engine: 'Gemini AI Threat Model',
    nodeId: 'critical-db',
    delayMs: 850,
  },
  {
    stage: 'PREDICT',
    pct: 94,
    log_line: '[GEMINI AI] Remediation playbooks synthesized: Isolate internal-app from mgmt_net (-79.7% risk reduction)',
    target: 'internal-app Isolation Policy',
    engine: 'Gemini AI Playbook Generator',
    nodeId: 'internal-app',
    delayMs: 750,
  },

  // ── 5. COMPLETED STAGE ────────────────────────
  {
    stage: 'COMPLETED',
    pct: 100,
    log_line: '[GUARDIANNET X] Full 7-stage security scan completed successfully. Real-time topology and risk scores synchronized.',
    target: 'GuardianNet X SOC Engine',
    engine: 'Autonomous Orchestrator',
    nodeId: 'critical-db',
    delayMs: 600,
  },
]

/**
 * Creates an initial bootstrap set of completed scan events so the console
 * has context even before the first live scan is triggered.
 */
export function getInitialScanEvents(scanId = 'scan-init'): ScanProgressEvent[] {
  return SIMULATED_SCAN_SEQUENCE.map(step => ({
    scan_id: scanId,
    stage: step.stage,
    progress_pct: step.pct,
    log_line: step.log_line,
    timestamp: new Date(Date.now() - (100 - step.pct) * 1200).toISOString(),
  }))
}
