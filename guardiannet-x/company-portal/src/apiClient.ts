import axios from 'axios'
import type {
  EmployeeProfile,
  EmployeeCreatePayload,
  LoginPayload,
  PasswordChangeVerification,
  EmployeeListResponse,
} from './types'

const API_BASE = ((import.meta as any).env?.VITE_API_BASE_URL as string) || 'http://localhost:8000'

export const api = axios.create({
  baseURL: API_BASE,
  timeout: 30_000,
  headers: {
    'Content-Type': 'application/json',
  },
})

// Error formatting helper
api.interceptors.response.use(
  res => res,
  err => {
    const detail =
      err?.response?.data?.detail ??
      err?.response?.data?.error ??
      err?.message ??
      'Network or Server Error'

    let message: string
    if (typeof detail === 'string') {
      message = detail
    } else if (Array.isArray(detail)) {
      message = detail
        .map((d: any) => {
          const field = Array.isArray(d.loc)
            ? d.loc.filter((x: any) => x !== 'body').join('.')
            : ''
          const msg = (d.msg || 'Invalid field').replace(/^Value error,\s*/i, '')
          return field ? `${field}: ${msg}` : msg
        })
        .join('; ')
    } else if (detail && typeof detail === 'object') {
      message = (detail as any).message || JSON.stringify(detail)
    } else {
      message = String(detail)
    }

    const customErr = new Error(message)
    return Promise.reject(customErr)
  }
)

export async function registerEmployee(data: EmployeeCreatePayload): Promise<EmployeeProfile> {
  const res = await api.post('/api/v1/auth-audit/employees', data)
  return res.data
}

export async function loginEmployee(data: LoginPayload): Promise<EmployeeProfile> {
  const res = await api.post('/api/v1/auth-audit/login', data)
  return res.data
}

export async function changePassword(
  employeeId: string,
  newPassword: string
): Promise<PasswordChangeVerification> {
  const res = await api.put(`/api/v1/auth-audit/employees/${employeeId}/password`, {
    new_password: newPassword,
  })
  return res.data
}

export async function listEmployees(): Promise<EmployeeListResponse> {
  const res = await api.get('/api/v1/auth-audit/employees')
  return res.data
}

export async function flagReset(employeeId: string): Promise<EmployeeProfile> {
  const res = await api.post(`/api/v1/auth-audit/flag-reset/${employeeId}`)
  return res.data
}

export async function getPortalFeed(): Promise<any> {
  const res = await api.get('/api/v1/auth-audit/portal-feed')
  return res.data
}

export async function uploadDocument(formData: FormData): Promise<import('./types').DocUploadResponse> {
  const res = await api.post('/api/v1/docs/upload', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
  return res.data
}

export async function listDocuments(employeeUsername?: string): Promise<import('./types').DocListResponse> {
  const url = employeeUsername ? `/api/v1/docs?employee_username=${encodeURIComponent(employeeUsername)}` : '/api/v1/docs'
  const res = await api.get(url)
  return res.data
}

export async function getPortalEmployees(
  search?: string,
  department?: string,
  riskFilter?: string
): Promise<import('./types').PortalEmployeeListResponse> {
  const params = new URLSearchParams()
  if (search) params.append('search', search)
  if (department && department !== 'ALL') params.append('department', department)
  if (riskFilter && riskFilter !== 'ALL') params.append('risk_filter', riskFilter)
  const qs = params.toString() ? `?${params.toString()}` : ''
  const res = await api.get(`/api/v1/auth-audit/portal/employees${qs}`)
  return res.data
}

export async function getEmployeeDossier(
  employeeId: string
): Promise<import('./types').EmployeeDossierResponse> {
  const res = await api.get(`/api/v1/auth-audit/portal/employees/${encodeURIComponent(employeeId)}/dossier`)
  return res.data
}

export async function getDocument(
  docId: string
): Promise<import('./types').UploadedDocument> {
  const res = await api.get(`/api/v1/docs/${encodeURIComponent(docId)}`)
  return res.data
}

export async function reviewDocument(
  docId: string,
  reviewStatus: 'VERIFIED_BY_MANAGER' | 'FLAGGED_FOR_SECURITY' | 'SUBMITTED_TO_MANAGER',
  managerNote?: string
): Promise<import('./types').UploadedDocument> {
  const res = await api.patch(`/api/v1/docs/${docId}/review`, {
    review_status: reviewStatus,
    manager_note: managerNote || null,
  })
  return res.data
}

// ── Gemini AI Security Advisor Endpoints ─────────────────────────────────────

export async function getAiSuggestions(): Promise<import('./types').OrgAiSuggestionsResponse> {
  const res = await api.get('/api/v1/portal/ai-suggestions')
  return res.data
}

export async function getEmployeeAiAdvice(
  employeeId: string
): Promise<import('./types').EmployeeAiAdviceResponse> {
  const res = await api.get(`/api/v1/portal/employees/${encodeURIComponent(employeeId)}/ai-advice`)
  return res.data
}

export async function executeAiAction(
  actionType: string,
  employeeId?: string,
  reason?: string
): Promise<import('./types').AiActionExecutionResponse> {
  const res = await api.post('/api/v1/portal/ai-actions/execute', {
    action_type: actionType,
    employee_id: employeeId || null,
    reason: reason || null,
  })
  return res.data
}

