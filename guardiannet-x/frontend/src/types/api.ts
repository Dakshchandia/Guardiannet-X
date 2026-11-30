// GuardianNet X — TypeScript API Types
// Mirror of backend Pydantic schemas

export type ScanStatus    = 'RUNNING' | 'COMPLETED' | 'FAILED'
export type ScanStage     = 'DISCOVER' | 'ASSESS' | 'CORRELATE' | 'PREDICT' | 'COMPLETED' | 'FAILED'
export type AssetRole     = 'ENTRY_POINT' | 'PIVOT_SERVER' | 'CRITICAL_ASSET' | 'STANDARD' | 'COMPROMISED_IDENTITY'
export type VulnSeverity  = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'
export type VulnSource    = 'TRIVY_CVE' | 'TRIVY_MISCONFIG' | 'WEB_DAST'
export type PathStatus    = 'REACHABLE' | 'BLOCKED'
export type SimState      = 'ENTRY' | 'COMPROMISED' | 'AT_RISK' | 'CONTAINED'
export type ActionType    =
  | 'ISOLATE_DMZ_TO_INTERNAL'
  | 'PATCH_NGINX_AND_DISABLE_PROXY'
  | 'LOCK_DB_NETWORK_ACCESS'

// ── Scan ─────────────────────────────────────────────────

export interface ScanRunOut {
  id:               string
  status:           ScanStatus
  current_stage:    ScanStage
  target_subnets:   string[]
  started_at:       string
  completed_at:     string | null
  error_message:    string | null
  summary_metrics:  SummaryMetrics | null
}

export interface SummaryMetrics {
  assets_count:             number
  vuln_counts_by_severity:  VulnCountsBySeverity
  critical_assets_exposed:  number
  active_paths_count:       number
  verified_fixes_count:     number
  max_path_risk:            number
}

export interface ScanProgressEvent {
  scan_id:      string
  stage:        ScanStage
  progress_pct: number
  log_line:     string
  timestamp:    string
  error?:       string
}

// ── KPIs ─────────────────────────────────────────────────

export interface VulnCountsBySeverity {
  CRITICAL: number
  HIGH:     number
  MEDIUM:   number
  LOW:      number
}

export interface PostureKpis {
  assets_discovered:       number
  vuln_counts_by_severity: VulnCountsBySeverity
  critical_assets_exposed: number
  active_paths_count:      number
  verified_fixes_count:    number
  max_path_risk:           number
}

// ── Assets ───────────────────────────────────────────────

export interface AssetPortOut {
  id:           string
  port:         number
  protocol:     string
  state:        string
  service_name: string | null
  product:      string | null
  version:      string | null
  cpe:          string | null
}

export interface AssetOut {
  id:               string
  scan_id:          string
  container_id:     string | null
  container_name:   string | null
  image_name:       string | null
  hostname:         string | null
  ip_addresses:     string[]
  network_zones:    string[]
  role:             AssetRole
  criticality:      number
  internet_exposed: boolean
  os_fingerprint:   string | null
  trust_targets:    string[]
  risk_score:       number
  ports:            AssetPortOut[]
  vulnerabilities:  VulnerabilityOut[]
}

// ── Vulnerabilities ───────────────────────────────────────

export interface VulnerabilityOut {
  id:                string
  asset_id:          string
  source:            VulnSource
  vuln_id:           string
  title:             string
  description:       string
  severity:          VulnSeverity
  cvss_score:        number
  cvss_vector:       string | null
  attack_vector:     string
  package_name:      string | null
  installed_version: string | null
  fixed_version:     string | null
  exploit_available: boolean
}

// ── Attack Paths ──────────────────────────────────────────

export interface EdgeDetail {
  source:    string
  target:    string
  edge_type: 'APP_TRUST_LINK' | 'NETWORK_ROUTE'
  ports:     number[]
  reason:    string
}

export interface AttackPathOut {
  id:               string
  scan_id:          string
  rank:             number
  entry_asset_id:   string
  target_asset_id:  string
  hop_asset_ids:    string[]
  hop_hostnames:    string[]
  edge_details:     EdgeDetail[]
  risk_score:       number
  status:           PathStatus
  ai_narrative:     string | null
  ai_likelihood_rationale: string | null
  ai_kill_chain:    KillChainStep[] | null
  ai_remediations:  RemediationPlaybook[] | null
  exposed_data_assets: ExposedDataAsset[]
}

// ── Gemini AI ─────────────────────────────────────────────

export interface KillChainStep {
  step_number:       number
  source_host:       string
  target_host:       string
  technique:         string
  exploited_flaw_id: string
  technical_impact:  string
}

export interface RemediationPlaybook {
  action_id:               string
  title:                   string
  target_host:             string
  priority:                'P1_CRITICAL' | 'P2_HIGH' | 'P3_MEDIUM'
  exact_fix_command:       string
  expected_risk_reduction: string
  lab_action_type:         ActionType
}

// ── Graph ─────────────────────────────────────────────────

export interface RFNodeData {
  label:              string
  hostname:           string
  ip_addresses:       string[]
  network_zones:      string[]
  role:               AssetRole
  criticality:        number
  internet_exposed:   boolean
  risk_score:         number
  cve_count:          number
  critical_cve_count: number
  simulation_state:   SimState | null
}

export interface RFNode {
  id:       string
  type:     string
  position: { x: number; y: number }
  data:     RFNodeData
}

export interface RFEdgeData {
  edge_type: 'APP_TRUST_LINK' | 'NETWORK_ROUTE'
  reason:    string
  weight:    number
  ports:     number[]
  blocked:   boolean
}

export interface RFEdge {
  id:       string
  source:   string
  target:   string
  type:     string
  animated: boolean
  data:     RFEdgeData
}

export interface GraphPayload {
  nodes: RFNode[]
  edges: RFEdge[]
}

// ── Verification ──────────────────────────────────────────

export interface VerificationReportOut {
  id:                    string
  scan_id:               string
  path_id:               string
  action_type:           ActionType
  action_title:          string
  target_hostname:       string
  executed_at:           string
  before_status:         string
  after_status:          string
  before_risk_score:     number
  after_risk_score:      number
  risk_reduction_pct:    number
  before_open_ports:     number[]
  after_open_ports:      number[]
  before_findings_count: number
  after_findings_count:  number
  scanner_proof_logs:    string | null
  verified:              boolean
}

// ── Dashboard ─────────────────────────────────────────────

export interface DashboardStateResponse {
  scan_run:        ScanRunOut | null
  kpis:            PostureKpis | null
  assets:          AssetOut[]
  vulnerabilities: VulnerabilityOut[]
  attack_paths:    AttackPathOut[]
  graph:           GraphPayload | null
  verifications:   VerificationReportOut[]
  active_profile:  ProfileId | null
  data_leakage:    DataLeakageSummary | null
}

// ── What-If ───────────────────────────────────────────────

export interface WhatIfRequest {
  scan_id:             string
  compromised_node_id: string
  blocked_edge_ids:    string[]
}

export interface NodeState {
  node_id:  string
  hostname: string
  state:    SimState
}

export interface WhatIfResponse {
  node_states:          NodeState[]
  blast_radius_pct:     number
  exposed_crown_jewels: string[]
  simulated_paths:      string[]
  exposed_data_assets:  ExposedDataAsset[]
}

// ── Lab Profiles ──────────────────────────────────────────

export type ProfileId =
  | 'FINTECH_3TIER'
  | 'API_KEY_LEAK_MICROSERVICE'
  | 'ZERO_TRUST_HARDENED'

export interface LabProfileOut {
  id:             ProfileId
  name:           string
  description:    string
  icon:           string
  risk_level:     string
  expected_paths: number
  active:         boolean
}

export interface SwitchProfileResponse {
  profile_id:   string
  profile_name: string
  status:       'SWITCHED' | 'PARTIAL' | 'ERROR'
  message:      string
  actions:      Array<{ action: string; status: string; output?: string }>
  errors:       Array<{ action: string; status: string; error: string }>
}

// ── Data Leakage ──────────────────────────────────────────

export interface ExposedDataAsset {
  asset_hostname: string
  leak_vector:    string
  data_class:     string   // PII | FINANCIAL | CREDENTIALS | CONFIG
  record_count:   number
  redacted_proof: string
  severity:       string
  reachable:      boolean
}

export interface DataLeakageSummary {
  total_exposures: number
  data_classes:    string[]
  summary:         string
  severity:        string   // CRITICAL | HIGH | SAFE
  exposures:       ExposedDataAsset[]
}

// ── Remediation ───────────────────────────────────────────

export interface VerifyRemediationRequest {
  scan_id:     string
  path_id:     string
  action_type: ActionType
}
