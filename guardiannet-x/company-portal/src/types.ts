export interface EmployeeProfile {
  id: string
  username: string
  email: string
  role: 'EMPLOYEE' | 'MANAGER' | 'ADMIN'
  full_name: string
  dob?: string | null
  age?: number | null
  department?: string | null
  job_title?: string | null
  role_title?: string | null
  employee_code?: string | null
  manager_name?: string | null
  office_location?: string | null
  phone_masked?: string | null
  last_login_at?: string | null
  hometown_or_city?: string | null
  pet_or_nickname?: string | null
  hobby_or_alias?: string | null
  favorite_number?: number | string | null
  audit_status: 'UNAUDITED' | 'CRACKED_PERSONAL_LINK' | 'CRACKED_COMMON_PATTERN' | 'WEAK_POLICY' | 'VERIFIED_SECURE'
  risk_score: number
  entropy_bits: number
  reset_required: boolean
  warning_message?: string | null
  zxcvbn_score?: number
  crack_time_display?: string
  zxcvbn_feedback?: string[]
  breach_seen_count?: number
  linked_infra_target?: string | null
  is_flagged?: boolean
  flag_reason?: string | null
  matched_rule?: string | null
  pivot_target?: string | null
  uploaded_doc_count?: number
  exposed_doc_count?: number
  pending_review_count?: number
  created_at?: string
  updated_at?: string
}

export interface EmployeeCreatePayload {
  username: string
  email: string
  password: string
  full_name: string
  dob?: string
  age?: number
  department?: string
  job_title?: string
  hometown_or_city?: string
  pet_or_nickname?: string
  hobby_or_alias?: string
  favorite_number?: number
  role?: 'EMPLOYEE' | 'MANAGER'
}

export interface LoginPayload {
  username: string
  password: string
}

export interface PasswordChangePayload {
  new_password: string
}

export interface PasswordChangeVerification {
  employee_id: string
  username: string
  before_status: string
  after_status: string
  before_risk_score: number
  after_risk_score: number
  risk_reduction_pct: number
  candidates_tested: number
  duration_ms: number
  matched_rule?: string | null
  masked_pattern?: string | null
  verified_secure: boolean
  recommendation?: string | null
  zxcvbn_score?: number
  crack_time_display?: string
  zxcvbn_feedback?: string[]
  breach_seen_count?: number
  linked_infra_target?: string | null
}

export interface EmployeeListResponse {
  kpis: {
    total_employees: number
    cracked_count: number
    weak_policy_count: number
    secure_count: number
    unaudited_count: number
    avg_credential_risk: number
    crack_rate_pct: number
  }
  employees: EmployeeProfile[]
  recent_logs: any[]
}

export type DocCategory = 'BANK_STATEMENT' | 'PAYROLL_PII' | 'API_SECRETS' | 'GENERAL_DOCS'
export type SensitivityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'
export type ExposureStatus = 'EXPOSED_VIA_WEAK_AUTH' | 'AT_RISK_PATH' | 'PROTECTED'

export interface UploadedDocument {
  id:                       string
  uploaded_by_employee_id:  string | null
  uploaded_by_username:     string
  employee_full_name?:      string | null
  department:               string
  filename:                 string
  file_extension?:          string
  file_size_bytes?:         number
  doc_category:             DocCategory
  sensitivity_level:        SensitivityLevel
  detected_indicators:      string[]
  redacted_findings:        string[]
  redacted_preview?:        string | null
  exposure_status:          ExposureStatus
  previous_exposure_status: ExposureStatus | null
  exposure_risk_score:      number
  review_status?:           'SUBMITTED_TO_MANAGER' | 'VERIFIED_BY_MANAGER' | 'FLAGGED_FOR_SECURITY'
  manager_note?:            string | null
  reviewed_at?:             string | null
  uploaded_at:              string
  employee_privacy_risk?:   'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'
  risk_flags?:              string[]
  manager_exposure_warning?: string | null
  redacted_excerpt?:        string | null
  popup_trigger?:           boolean
}

export interface DeptRiskItem {
  count:     number
  max_risk:  number
  exposed:   number
  at_risk:   number
  protected: number
}

export interface DocAuditSummary {
  total_docs:        number
  exposed_count:     number
  at_risk_count:     number
  protected_count:   number
  dept_risk_summary: Record<string, DeptRiskItem>
}

export interface DocListResponse {
  documents: UploadedDocument[]
  summary:   DocAuditSummary
}

export interface DocUploadResponse {
  document: UploadedDocument
  message:  string
  warning?: string | null
}

export interface DocReviewRequest {
  review_status: 'VERIFIED_BY_MANAGER' | 'FLAGGED_FOR_SECURITY' | 'SUBMITTED_TO_MANAGER'
  manager_note?: string | null
}

export interface EmployeeDossierResponse {
  employee: EmployeeProfile
  documents: UploadedDocument[]
  security_summary: {
    audit_status: string
    risk_score: number
    crack_time_display?: string
    zxcvbn_score?: number
    breach_seen_count?: number
    total_documents: number
    exposed_documents: number
    pending_reviews: number
    has_sensitive_leaks: boolean
    compromise_impact: string
  }
}

export interface PortalEmployeeListResponse {
  total_employees: number
  total_docs: number
  pending_reviews: number
  exposed_docs: number
  employees: EmployeeProfile[]
}

// ── Gemini AI Security Advisor Types ──────────────────────────────────────────

export interface AiPriorityAction {
  id: string
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM'
  title: string
  affected_count: number
  impact_explanation: string
  recommended_action_type:
    | 'FORCE_PASSWORD_RESET'
    | 'RESTRICT_PORTAL_ACCESS'
    | 'AUDIT_EXPOSED_DOCS'
    | 'ENFORCE_MFA'
    | 'FLAG_SOC_CONTAINMENT'
  action_label?: string
}

export interface AiHighestRiskEmployee {
  username: string
  name: string
  department: string
  risk_score: number
  rationale: string
}

export interface OrgAiSuggestionsResponse {
  executive_summary: string
  total_employees: number
  flagged_count: number
  exposed_documents_count: number
  top_department: string
  priority_actions: AiPriorityAction[]
  highest_risk_employees: AiHighestRiskEmployee[]
  source: string
  model: string
  analyzed_at: string
}

export interface EmployeeAiAdviceResponse {
  employee_id: string
  username: string
  full_name: string
  department: string
  role_title: string
  risk_score: number
  threat_level: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'
  audit_status: string
  flag_reason?: string
  pivot_target: string
  total_documents: number
  exposed_documents: number
  why_at_risk: string
  remediation_steps: string[]
  manager_notice_snippet: string
  recommended_action_type: string
  source: string
  analyzed_at: string
}

export interface AiActionExecutionResponse {
  success: boolean
  action_type: string
  affected_count: number
  employee_id?: string
  message: string
  audit_status?: string
}

