export type DocCategory = 'BANK_STATEMENT' | 'PAYROLL_PII' | 'API_SECRETS' | 'GENERAL_DOCS'
export type SensitivityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'
export type ExposureStatus = 'EXPOSED_VIA_WEAK_AUTH' | 'AT_RISK_PATH' | 'PROTECTED'

export interface UploadedDocumentOut {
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
  review_status?:           string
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

export interface DocAuditSummaryOut {
  total_docs:        number
  exposed_count:     number
  at_risk_count:     number
  protected_count:   number
  dept_risk_summary: Record<string, DeptRiskItem>
}

export interface DocListResponse {
  documents: UploadedDocumentOut[]
  summary:   DocAuditSummaryOut
}

export interface DocUploadResponse {
  document: UploadedDocumentOut
  message:  string
  warning?: string | null
}

export interface DocReevaluateResponse {
  updated_count:    number
  transition_count: number
  summary:          DocAuditSummaryOut
  message:          string
}
