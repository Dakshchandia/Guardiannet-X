export type PortalRole = 'manager' | 'employee'

export type PortalPageId =
  | 'page-landing'
  | 'page-role'
  | 'page-manager-dash'
  | 'page-emp-detail'
  | 'page-emp-login'
  | 'page-emp-register'
  | 'page-emp-dash'

export type SecurityStatus =
  | 'Clean'
  | 'Review Recommended'
  | 'Action Required'
  | 'Session Revoked / Policy Enforced'
  | 'Verified Secure'

export interface PortalDocument {
  name: string
  type: 'PDF' | 'XLSX' | 'CSV' | 'ENV'
  date: string
  sensitivity: string
  exposure: string
  scan: string
}

export interface PortalEmployee {
  id: string
  username?: string
  name: string
  designation: string
  department: string
  dob: string
  city: string
  pet: string
  hobby: string
  securityStatus: SecurityStatus
  passwordStrength: string
  credentialRisk: string
  osintCorrelation: string
  hibpBreach: string
  report: string
  documents: PortalDocument[]
  riskScore: number
  resetRequired: boolean
  linkedTarget?: string
  is_flagged?: boolean
  flag_reason?: string | null
  matched_rule?: string | null
  pivot_target?: string | null
}
