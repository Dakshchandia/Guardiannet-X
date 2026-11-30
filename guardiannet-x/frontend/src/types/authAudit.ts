// GuardianNet X — Credential Audit TypeScript Types
// Exact mirrors of auth_audit_schemas.py

export type AuditStatus =
  | 'UNAUDITED'
  | 'CRACKED_PERSONAL_LINK'
  | 'CRACKED_COMMON_PATTERN'
  | 'WEAK_POLICY'
  | 'VERIFIED_SECURE'

export type EmployeeRole = 'MANAGER' | 'EMPLOYEE'

// ── Employee ──────────────────────────────────────────────

export interface EmployeeProfileOut {
  id:               string
  username:         string
  email:            string
  role:             EmployeeRole
  full_name:        string
  dob:              string | null
  age:              number | null
  department:       string
  job_title:        string
  role_title?:      string | null
  employee_code?:   string | null
  manager_name?:    string | null
  office_location?: string | null
  phone_masked?:    string | null
  last_login_at?:   string | null
  hometown_or_city: string | null
  pet_or_nickname:  string | null
  hobby_or_alias:   string | null
  favorite_number:  string | null
  // password_hash is NEVER in this type
  audit_status:          AuditStatus
  risk_score:            number
  entropy_bits:          number
  matched_attack_rule:   string | null
  linked_profile_fields: string[]
  masked_cracked_pattern: string | null
  reset_required:        boolean
  last_audited_at:       string | null
  // 4 Deep Security Engines telemetry
  zxcvbn_score:          number
  crack_time_display:    string
  zxcvbn_feedback:       string[]
  breach_seen_count:     number
  is_flagged?:           boolean
  flag_reason?:          string | null
  matched_rule?:         string | null
  hibp_leaks?:           number
  pivot_target?:         string | null
  linked_infra_target?:  string | null
  uploaded_doc_count?:   number
  exposed_doc_count?:    number
  pending_review_count?: number
  created_at:            string
  warning_message:       string | null
}

// ── Requests ──────────────────────────────────────────────

export interface EmployeeCreateRequest {
  username:         string
  email:            string
  password:         string
  role?:            EmployeeRole
  full_name:        string
  dob?:             string
  age?:             number
  department?:      string
  job_title?:       string
  hometown_or_city?: string
  pet_or_nickname?:  string
  hobby_or_alias?:   string
  favorite_number?:  string
}

export interface LoginRequest {
  username: string
  password: string
}

export interface EmployeeProfileUpdate {
  full_name?:        string
  dob?:             string
  age?:             number
  department?:      string
  job_title?:       string
  hometown_or_city?: string
  pet_or_nickname?:  string
  hobby_or_alias?:   string
  favorite_number?:  string
}

export interface PasswordChangeRequest {
  new_password: string
}

// ── Audit Log ─────────────────────────────────────────────

export interface AuditLogOut {
  id:                 string
  employee_id:        string
  event_type:         string
  previous_status:    string
  new_status:         string
  previous_risk_score: number
  new_risk_score:     number
  candidates_tested:  number
  duration_ms:        number
  matched_rule:       string | null
  linked_fields:      string[]
  recommendation:     string
  executed_at:        string
}

// ── Password Change Verification ─────────────────────────

export interface PasswordChangeVerificationOut {
  employee_id:        string
  username:           string
  before_status:      AuditStatus
  after_status:       AuditStatus
  before_risk_score:  number
  after_risk_score:   number
  risk_reduction_pct: number
  candidates_tested:  number
  duration_ms:        number
  matched_rule:       string | null
  masked_pattern:     string | null
  verified_secure:    boolean
  recommendation:     string
  zxcvbn_score?:      number
  crack_time_display?: string
  zxcvbn_feedback?:   string[]
  breach_seen_count?: number
  linked_infra_target?: string | null
}

// ── Manager KPIs ──────────────────────────────────────────

export interface AuditKpis {
  total_employees:      number
  cracked_count:        number
  weak_policy_count:    number
  secure_count:         number
  unaudited_count:      number
  avg_credential_risk:  number
  crack_rate_pct:       number
}

export interface EmployeeListResponse {
  kpis:        AuditKpis
  employees:   EmployeeProfileOut[]
  recent_logs: AuditLogOut[]
}

// ── Attack Run ────────────────────────────────────────────

export interface AttackRunRequest {
  employee_id?: string | null
}

export interface CrackedAccountResult {
  employee_id:     string
  username:        string
  full_name:       string
  audit_status:    AuditStatus
  matched_rule:    string | null
  linked_fields:   string[]
  masked_pattern:  string | null
  risk_score:      number
  candidates_tested: number
  duration_ms:     number
}

export interface AttackRunResponse {
  message:                 string
  total_employees:         number
  total_candidates_tested: number
  cracked_accounts:        CrackedAccountResult[]
  execution_time_ms:       number
  crack_rate_pct:          number
}

// ── Seed demo ─────────────────────────────────────────────

export interface SeedDemoResponse {
  seeded:  Array<{ username: string; full_name: string; department: string; role: string; action: string }>
  message: string
}
