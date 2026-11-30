// GuardianNet X — Typed Axios API Client
import axios from 'axios'
import type {
  DashboardStateResponse, VerifyRemediationRequest,
  VerificationReportOut, WhatIfRequest, WhatIfResponse,
} from '../types/api'

const BASE = (import.meta.env.VITE_API_BASE_URL as string) || 'http://localhost:8000'

export const http = axios.create({
  baseURL: BASE,
  timeout: 120_000,
  headers: { 'Content-Type': 'application/json' },
})

// Global response interceptor — surface structured backend errors
http.interceptors.response.use(
  res => res,
  err => {
    // Attach a clean human-readable message to every error
    const detail =
      err?.response?.data?.detail ??
      err?.response?.data?.error ??
      err?.message ??
      'Unknown error'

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

    err.userMessage = message
    return Promise.reject(err)
  }
)

// ── Scans ─────────────────────────────────────────────────

export async function startScan(): Promise<{ scan_id: string }> {
  const { data } = await http.post('/api/v1/scans/start')
  return data
}

export async function getLatest(): Promise<DashboardStateResponse> {
  const { data } = await http.get('/api/v1/scans/latest')
  return data
}

export async function requestAiAnalysis(targetNode: string, prompt?: string): Promise<any> {
  const { data } = await http.post('/api/v1/ai/analyze', { target_node: targetNode, prompt })
  return data
}

// ── What-If ───────────────────────────────────────────────

export async function runWhatIf(req: WhatIfRequest): Promise<WhatIfResponse> {
  const { data } = await http.post('/api/v1/simulate/what-if', req)
  return data
}

// ── Remediation ───────────────────────────────────────────

export async function remediateAndVerify(
  req: VerifyRemediationRequest,
): Promise<VerificationReportOut> {
  const { data } = await http.post('/api/v1/remediate/verify', req)
  return data
}

export async function listVerifications(): Promise<VerificationReportOut[]> {
  const { data } = await http.get('/api/v1/verifications')
  return data
}

// ── Lab reset ─────────────────────────────────────────────

export async function resetLab(): Promise<{ status: string; message: string }> {
  const { data } = await http.post('/api/v1/lab/reset')
  return data
}

// ── Lab profiles ──────────────────────────────────────────

export async function getLabProfiles(): Promise<{ profiles: import('../types/api').LabProfileOut[] }> {
  const { data } = await http.get('/api/v1/lab/profiles')
  return data
}

export async function switchLabProfile(
  profileId: import('../types/api').ProfileId,
): Promise<import('../types/api').SwitchProfileResponse> {
  const { data } = await http.post('/api/v1/lab/switch-profile', { profile_id: profileId })
  return data
}

// ── Health ────────────────────────────────────────────────

export async function checkHealth(): Promise<boolean> {
  try { await http.get('/health', { timeout: 3000 }); return true }
  catch { return false }
}

// ── SSE stream URL helper ─────────────────────────────────

export function scanStreamUrl(scanId: string): string {
  return `${BASE}/api/v1/scans/${scanId}/stream`
}
