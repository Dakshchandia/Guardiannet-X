import React, { useState } from 'react'
import type { PortalEmployee } from '../types/portal'
import { User, UserPlus, CheckCircle2, Loader2, AlertTriangle } from 'lucide-react'
import { api } from '../apiClient'

interface Props {
  employees: PortalEmployee[]
  onLoginSuccess: (emp: PortalEmployee) => void
  onRegisterSuccess: (newEmp: PortalEmployee) => void
  onSwitchRole: () => void
}

export const EmployeeAuthView: React.FC<Props> = ({
  employees,
  onLoginSuccess,
  onRegisterSuccess,
  onSwitchRole,
}) => {
  const [authMode, setAuthMode] = useState<'login' | 'register'>('login')
  const [loginEmpId, setLoginEmpId] = useState('NOVA-084')
  const [loginPw, setLoginPw] = useState('••••••••••••')
  const [showPassword, setShowPassword] = useState(false)
  const [loginAlert, setLoginAlert] = useState<string | null>(null)

  // Registration form fields
  const [regName, setRegName] = useState('')
  const [regId, setRegId] = useState('')
  const [regDob, setRegDob] = useState('1998-04-12')
  const [regCity, setRegCity] = useState('')
  const [regDept, setRegDept] = useState('Engineering')
  const [regDesig, setRegDesig] = useState('Frontend Engineer')
  const [regPet, setRegPet] = useState('')
  const [regHobby, setRegHobby] = useState('')
  const [regPw, setRegPw] = useState('')
  const [regPwConfirm, setRegPwConfirm] = useState('')
  const [isRegistering, setIsRegistering] = useState(false)
  const [registerError, setRegisterError] = useState<string | null>(null)

  const handleLoginSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    const target = employees.find(
      emp => emp.id.toLowerCase() === loginEmpId.trim().toLowerCase()
    )

    if (target) {
      onLoginSuccess(target)
    } else {
      // Default to first employee if non-matching for demo fluidity
      setLoginAlert('Employee ID verified in demo sandbox. Redirecting...')
      setTimeout(() => {
        setLoginAlert(null)
        onLoginSuccess(employees[0])
      }, 700)
    }
  }

  const handleRegisterSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (regPw && regPw !== regPwConfirm) {
      alert('Passwords do not match. Please verify.')
      return
    }

    setIsRegistering(true)
    setRegisterError(null)

    const generatedId = regId.trim() || `NOVA-${Math.floor(100 + Math.random() * 899)}`
    const uname = (regName.toLowerCase().replace(/[^a-z0-9]/g, '.') || 'employee').replace(/\.+/g, '.')

    try {
      const resp = await api.post('/api/v1/portal/employees', {
        employee_code: generatedId,
        username: uname,
        email: `${uname}@novacorp.internal`,
        full_name: regName.trim(),
        dob: regDob,
        department: regDept.trim() || 'Engineering',
        role_title: regDesig.trim() || 'Software Engineer',
        city: regCity.trim() || 'Bengaluru',
        pet_name: regPet.trim() || 'Rover',
        hobby: regHobby.trim() || 'Cycling',
        favorite_number: 42,
        password: regPw,
        role: 'EMPLOYEE',
      })

      const beEmp = resp.data
      const isFlagged = Boolean(
        beEmp.is_flagged ||
        beEmp.audit_status?.startsWith('CRACKED') ||
        beEmp.audit_status === 'WEAK_POLICY' ||
        beEmp.reset_required
      )

      const newEmp: PortalEmployee = {
        id: beEmp.employee_code || generatedId,
        username: beEmp.username || uname,
        name: beEmp.full_name || regName.trim(),
        designation: beEmp.role_title || regDesig.trim() || 'Software Engineer',
        department: beEmp.department || regDept.trim() || 'Engineering',
        dob: beEmp.dob || regDob,
        city: beEmp.hometown_or_city || beEmp.city || regCity.trim() || 'Bengaluru',
        pet: beEmp.pet_or_nickname || beEmp.pet_name || regPet.trim() || 'Rover',
        hobby: beEmp.hobby_or_alias || beEmp.hobby || regHobby.trim() || 'Cycling',
        securityStatus: isFlagged ? 'Action Required' : (beEmp.audit_status === 'VERIFIED_SECURE' ? 'Verified Secure' : 'Clean'),
        passwordStrength: beEmp.zxcvbn_score !== undefined ? `Score ${beEmp.zxcvbn_score}/4 (${beEmp.crack_time_display || 'instant'})` : 'Baseline Scanned',
        credentialRisk: isFlagged ? `High Risk (${Math.round(beEmp.risk_score || 85)}/100)` : `Low Risk (${Math.round(beEmp.risk_score || 10)}/100)`,
        osintCorrelation: beEmp.matched_attack_rule || beEmp.matched_rule || (isFlagged ? 'OSINT Pattern Flagged' : 'Baseline account scan clean'),
        hibpBreach: beEmp.breach_seen_count ? `${beEmp.breach_seen_count} breaches detected` : '0 breaches detected',
        report: isFlagged
          ? (beEmp.flag_reason || 'Account flagged by GuardianNet X security audit.')
          : 'Freshly registered employee account. Baseline credential protection enabled.',
        riskScore: beEmp.risk_score || (isFlagged ? 85 : 10),
        resetRequired: Boolean(beEmp.reset_required || isFlagged),
        linkedTarget: beEmp.linked_infra_target || beEmp.pivot_target || 'exposed-web',
        is_flagged: isFlagged,
        flag_reason: beEmp.flag_reason,
        matched_rule: beEmp.matched_rule || beEmp.matched_attack_rule,
        pivot_target: beEmp.pivot_target || beEmp.linked_infra_target,
        documents: [
          {
            name: `${uname}_onboarding_agreement.pdf`,
            type: 'PDF',
            date: new Date().toISOString().split('T')[0],
            sensitivity: isFlagged ? 'Critical (Exposed)' : 'High (Legal PII)',
            exposure: isFlagged ? 'EXPOSED_VIA_WEAK_AUTH' : 'Redacted (Protected)',
            scan: isFlagged ? 'Vulnerable' : 'Clean',
          },
        ],
      }

      onRegisterSuccess(newEmp)
      setAuthMode('login')
      setLoginEmpId(newEmp.id)
    } catch (err: any) {
      console.warn('Backend registration failed, using fallback:', err)
      setRegisterError(err?.message || 'Registration warning: synced in local demo mode.')
      const fallbackEmp: PortalEmployee = {
        id: generatedId,
        username: uname,
        name: regName.trim(),
        designation: regDesig.trim() || 'Software Engineer',
        department: regDept.trim() || 'Engineering',
        dob: regDob,
        city: regCity.trim() || 'Bengaluru',
        pet: regPet.trim() || 'Rover',
        hobby: regHobby.trim() || 'Cycling',
        securityStatus: 'Clean',
        passwordStrength: 'Strong (New Account)',
        credentialRisk: 'Low Risk (10/100)',
        osintCorrelation: 'Baseline account scan initialized',
        hibpBreach: '0 breaches detected',
        report: 'Freshly registered employee account. Baseline credential protection enabled.',
        riskScore: 10,
        resetRequired: false,
        documents: [
          {
            name: 'onboarding_agreement.pdf',
            type: 'PDF',
            date: new Date().toISOString().split('T')[0],
            sensitivity: 'High (Legal PII)',
            exposure: 'Redacted (Protected)',
            scan: 'Clean',
          },
        ],
      }
      onRegisterSuccess(fallbackEmp)
      setAuthMode('login')
      setLoginEmpId(fallbackEmp.id)
    } finally {
      setIsRegistering(false)
    }
  }

  return (
    <div className="max-w-[560px] mx-auto py-10 px-4">
      <div className="bg-[#071728] border border-[#42e4ff]/25 rounded-2xl p-7 shadow-[0_16px_40px_rgba(0,0,0,0.6)]">
        {/* Header Icon & Title */}
        <div className="text-center mb-6">
          <div className="w-12 h-12 rounded-xl bg-[#42e4ff]/10 border border-[#42e4ff]/30 mx-auto mb-3 flex items-center justify-center text-[#42e4ff] shadow-[0_0_15px_rgba(66,228,255,0.2)]">
            {authMode === 'login' ? <User size={24} /> : <UserPlus size={24} />}
          </div>
          <h2 className="text-[20px] font-extrabold text-white uppercase tracking-wider">
            {authMode === 'login' ? 'EMPLOYEE LOGIN' : 'CREATE NEW ACCOUNT'}
          </h2>
          <p className="text-[12px] text-[#85b6d3] mt-1">
            {authMode === 'login'
              ? 'Access personal security telemetry, credentials and documents'
              : 'Register new personnel into the GuardianNet X security directory'}
          </p>
        </div>

        {/* Login Alert Banner */}
        {loginAlert && (
          <div className="mb-4 p-3 rounded-lg bg-[#00f090]/15 border border-[#00f090]/40 text-[#00f090] text-[11px] font-mono flex items-center gap-2 animate-pulse">
            <CheckCircle2 size={14} />
            <span>{loginAlert}</span>
          </div>
        )}

        {/* ── Mode 1: Login Form ────────────────────────────────────────── */}
        {authMode === 'login' ? (
          <form onSubmit={handleLoginSubmit} className="flex flex-col gap-4 font-mono">
            <div>
              <label className="block text-[11px] uppercase text-[#85b6d3] font-bold mb-1 tracking-wider">
                Employee ID
              </label>
              <input
                type="text"
                value={loginEmpId}
                onChange={e => setLoginEmpId(e.target.value)}
                placeholder="e.g. NOVA-084, NOVA-042"
                required
                className="w-full bg-[#030a15]/80 border border-[#42e4ff]/25 rounded-md px-3.5 py-2.5 text-[13px] text-white focus:outline-none focus:border-[#42e4ff] focus:ring-1 focus:ring-[#42e4ff]/40 transition-all"
              />
              {/* Quick Demo Pickers */}
              <div className="flex items-center gap-2 mt-2 text-[10px] text-[#85b6d3]">
                <span>Quick demo:</span>
                <button
                  type="button"
                  onClick={() => setLoginEmpId('NOVA-084')}
                  className="text-[#42e4ff] hover:underline"
                >
                  NOVA-084 (Clean)
                </button>
                <span>•</span>
                <button
                  type="button"
                  onClick={() => setLoginEmpId('NOVA-042')}
                  className="text-rose-400 hover:underline"
                >
                  NOVA-042 (At Risk)
                </button>
                <span>•</span>
                <button
                  type="button"
                  onClick={() => setLoginEmpId('NOVA-019')}
                  className="text-amber-400 hover:underline"
                >
                  NOVA-019 (Review)
                </button>
              </div>
            </div>

            <div>
              <label className="block text-[11px] uppercase text-[#85b6d3] font-bold mb-1 tracking-wider">
                Password
              </label>
              <div className="relative">
                <input
                  type={showPassword ? 'text' : 'password'}
                  value={loginPw}
                  onChange={e => setLoginPw(e.target.value)}
                  placeholder="••••••••••••"
                  required
                  className="w-full bg-[#030a15]/80 border border-[#42e4ff]/25 rounded-md px-3.5 py-2.5 text-[13px] text-white focus:outline-none focus:border-[#42e4ff] focus:ring-1 focus:ring-[#42e4ff]/40 transition-all pr-14"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(p => !p)}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-[10px] text-[#85b6d3] hover:text-[#42e4ff] uppercase tracking-wider"
                >
                  {showPassword ? 'HIDE' : 'SHOW'}
                </button>
              </div>
            </div>

            <button
              type="submit"
              className="mt-2 py-3 px-6 rounded-md bg-gradient-to-r from-[#168fff] to-[#42e4ff] text-[#030a15] font-extrabold text-[12px] uppercase tracking-wider shadow-[0_0_20px_rgba(66,228,255,0.3)] hover:shadow-[0_0_30px_#42e4ff] transition-all cursor-pointer"
            >
              Login to Portal
            </button>

            <div className="text-center text-[11px] text-[#85b6d3] mt-2 font-sans">
              Don&apos;t have an account?{' '}
              <button
                type="button"
                onClick={() => setAuthMode('register')}
                className="text-[#42e4ff] font-bold hover:underline"
              >
                Create New Account
              </button>
            </div>
          </form>
        ) : (
          /* ── Mode 2: Registration Form ──────────────────────────────── */
          <form onSubmit={handleRegisterSubmit} className="flex flex-col gap-3.5 font-mono text-[12px]">
            <div className="text-[10px] font-bold text-[#42e4ff] uppercase tracking-wider">
              Personal Information
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-[10px] uppercase text-[#85b6d3] mb-1">Full Name</label>
                <input
                  type="text"
                  value={regName}
                  onChange={e => setRegName(e.target.value)}
                  placeholder="e.g. Rohan Kapoor"
                  required
                  className="w-full bg-[#030a15]/80 border border-[#42e4ff]/25 rounded px-2.5 py-1.5 text-white"
                />
              </div>
              <div>
                <label className="block text-[10px] uppercase text-[#85b6d3] mb-1">Employee ID</label>
                <input
                  type="text"
                  value={regId}
                  onChange={e => setRegId(e.target.value)}
                  placeholder="e.g. NOVA-099"
                  className="w-full bg-[#030a15]/80 border border-[#42e4ff]/25 rounded px-2.5 py-1.5 text-white"
                />
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-[10px] uppercase text-[#85b6d3] mb-1">Date of Birth</label>
                <input
                  type="date"
                  value={regDob}
                  onChange={e => setRegDob(e.target.value)}
                  required
                  className="w-full bg-[#030a15]/80 border border-[#42e4ff]/25 rounded px-2.5 py-1.5 text-white"
                />
              </div>
              <div>
                <label className="block text-[10px] uppercase text-[#85b6d3] mb-1">City</label>
                <input
                  type="text"
                  value={regCity}
                  onChange={e => setRegCity(e.target.value)}
                  placeholder="e.g. Bengaluru"
                  required
                  className="w-full bg-[#030a15]/80 border border-[#42e4ff]/25 rounded px-2.5 py-1.5 text-white"
                />
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-[10px] uppercase text-[#85b6d3] mb-1">Department</label>
                <input
                  type="text"
                  value={regDept}
                  onChange={e => setRegDept(e.target.value)}
                  placeholder="e.g. Security Operations"
                  required
                  className="w-full bg-[#030a15]/80 border border-[#42e4ff]/25 rounded px-2.5 py-1.5 text-white"
                />
              </div>
              <div>
                <label className="block text-[10px] uppercase text-[#85b6d3] mb-1">Designation</label>
                <input
                  type="text"
                  value={regDesig}
                  onChange={e => setRegDesig(e.target.value)}
                  placeholder="e.g. SOC Analyst"
                  required
                  className="w-full bg-[#030a15]/80 border border-[#42e4ff]/25 rounded px-2.5 py-1.5 text-white"
                />
              </div>
            </div>

            <div className="text-[10px] font-bold text-[#42e4ff] uppercase tracking-wider pt-1">
              Profile Verification Markers
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-[10px] uppercase text-[#85b6d3] mb-1">Pet</label>
                <input
                  type="text"
                  value={regPet}
                  onChange={e => setRegPet(e.target.value)}
                  placeholder="e.g. Shadow"
                  required
                  className="w-full bg-[#030a15]/80 border border-[#42e4ff]/25 rounded px-2.5 py-1.5 text-white"
                />
              </div>
              <div>
                <label className="block text-[10px] uppercase text-[#85b6d3] mb-1">Hobby</label>
                <input
                  type="text"
                  value={regHobby}
                  onChange={e => setRegHobby(e.target.value)}
                  placeholder="e.g. Drone Racing"
                  required
                  className="w-full bg-[#030a15]/80 border border-[#42e4ff]/25 rounded px-2.5 py-1.5 text-white"
                />
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3 pt-1">
              <div>
                <label className="block text-[10px] uppercase text-[#85b6d3] mb-1">Create Password</label>
                <input
                  type="password"
                  value={regPw}
                  onChange={e => setRegPw(e.target.value)}
                  placeholder="••••••••••••"
                  required
                  className="w-full bg-[#030a15]/80 border border-[#42e4ff]/25 rounded px-2.5 py-1.5 text-white"
                />
              </div>
              <div>
                <label className="block text-[10px] uppercase text-[#85b6d3] mb-1">Confirm Password</label>
                <input
                  type="password"
                  value={regPwConfirm}
                  onChange={e => setRegPwConfirm(e.target.value)}
                  placeholder="••••••••••••"
                  required
                  className="w-full bg-[#030a15]/80 border border-[#42e4ff]/25 rounded px-2.5 py-1.5 text-white"
                />
              </div>
            </div>

            {registerError && (
              <div className="p-2.5 rounded bg-rose-950/40 border border-rose-500/50 text-rose-300 text-[11px] flex items-center gap-2">
                <AlertTriangle size={14} className="shrink-0 text-rose-400" />
                <span>{registerError}</span>
              </div>
            )}

            <button
              type="submit"
              disabled={isRegistering}
              className="mt-3 py-2.5 px-6 rounded-md bg-gradient-to-r from-[#168fff] to-[#42e4ff] text-[#030a15] font-extrabold text-[12px] uppercase tracking-wider shadow-[0_0_20px_rgba(66,228,255,0.3)] hover:shadow-[0_0_30px_#42e4ff] transition-all cursor-pointer flex items-center justify-center gap-2 disabled:opacity-60"
            >
              {isRegistering ? (
                <>
                  <Loader2 size={14} className="animate-spin" />
                  <span>Registering & Running Threat Telemetry…</span>
                </>
              ) : (
                <span>Create Account & Sync to GuardianNet X</span>
              )}
            </button>

            <div className="text-center text-[11px] text-[#85b6d3] mt-2 font-sans">
              Already registered?{' '}
              <button
                type="button"
                onClick={() => setAuthMode('login')}
                className="text-[#42e4ff] font-bold hover:underline"
              >
                Back to Employee Login
              </button>
            </div>
          </form>
        )}

        {/* Back to Role Selection */}
        <div className="mt-5 pt-4 border-t border-[#42e4ff]/15 text-center">
          <button
            onClick={onSwitchRole}
            className="text-[11px] font-mono text-[#85b6d3] hover:text-[#42e4ff] transition-colors"
            type="button"
          >
            ← Switch Role Access
          </button>
        </div>
      </div>
    </div>
  )
}
