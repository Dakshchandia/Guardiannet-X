// GuardianNet X — Credential Audit API Client
import { http } from './client'
import type {
  AttackRunRequest, AttackRunResponse,
  EmployeeCreateRequest, EmployeeListResponse, EmployeeProfileOut,
  EmployeeProfileUpdate, LoginRequest,
  PasswordChangeRequest, PasswordChangeVerificationOut,
  SeedDemoResponse,
} from '../types/authAudit'

const BASE = '/api/v1/auth-audit'

// ── Employee registration ─────────────────────────────────

export async function registerEmployee(req: EmployeeCreateRequest): Promise<EmployeeProfileOut> {
  const { data } = await http.post(`${BASE}/employees`, req)
  return data
}

// ── Login ─────────────────────────────────────────────────

export async function loginEmployee(req: LoginRequest): Promise<EmployeeProfileOut> {
  const { data } = await http.post(`${BASE}/login`, req)
  return data
}

// ── Profile update ────────────────────────────────────────

export async function updateEmployeeProfile(
  employeeId: string,
  req: EmployeeProfileUpdate,
): Promise<EmployeeProfileOut> {
  const { data } = await http.put(`${BASE}/employees/${employeeId}/profile`, req)
  return data
}

// ── Password change ───────────────────────────────────────

export async function changePassword(
  employeeId: string,
  req: PasswordChangeRequest,
): Promise<PasswordChangeVerificationOut> {
  const { data } = await http.put(`${BASE}/employees/${employeeId}/password`, req)
  return data
}

// ── Manager: list all employees ───────────────────────────

export async function listEmployees(): Promise<EmployeeListResponse> {
  const { data } = await http.get(`${BASE}/employees`)
  return data
}

// ── Manager: run attack ───────────────────────────────────

export async function runAttack(req: AttackRunRequest = {}): Promise<AttackRunResponse> {
  const { data } = await http.post(`${BASE}/run-attack`, req)
  return data
}

// ── Seed demo ─────────────────────────────────────────────

export async function seedDemoEmployees(): Promise<SeedDemoResponse> {
  const { data } = await http.post(`${BASE}/seed-demo`)
  return data
}

// ── Reset baseline to Unaudited (Before Scan) ───────────────

export async function resetBaseline(): Promise<{ status: string; message: string; kpis: any }> {
  const { data } = await http.post(`${BASE}/reset-baseline`)
  return data
}

// ── Portal feed ───────────────────────────────────────────

export async function getPortalFeed(): Promise<any> {
  const { data } = await http.get(`${BASE}/portal-feed`)
  return data
}
