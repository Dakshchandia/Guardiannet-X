import { useState } from 'react'
import { UserPlus, LogIn, ShieldAlert, ShieldCheck, Loader2, AlertTriangle, Key } from 'lucide-react'
import { registerEmployee, loginEmployee, changePassword } from '../../api/authAuditClient'
import PasswordVerificationModal from './PasswordVerificationModal'
import type {
  EmployeeCreateRequest, EmployeeProfileOut,
  PasswordChangeVerificationOut,
} from '../../types/authAudit'

// ── Helpers ───────────────────────────────────────────────

function Field({
  label, name, value, onChange, type = 'text', required = false, placeholder = '',
}: {
  label: string; name: string; value: string; onChange: (v: string) => void
  type?: string; required?: boolean; placeholder?: string
}) {
  return (
    <div className="flex flex-col gap-1">
      <label className="text-[10px] text-subtext uppercase tracking-wider">
        {label}{required && <span className="text-crimson ml-0.5">*</span>}
      </label>
      <input
        type={type}
        name={name}
        value={value}
        onChange={e => onChange(e.target.value)}
        placeholder={placeholder || label}
        className="bg-canvas border border-border rounded-lg px-3 py-2 text-sm text-white outline-none focus:border-cyan/60 transition-colors placeholder:text-subtext/50"
      />
    </div>
  )
}

// ── Audit Status display ──────────────────────────────────

function AuditResultCard({ emp }: { emp: EmployeeProfileOut }) {
  const isVulnerable = ['CRACKED_PERSONAL_LINK', 'CRACKED_COMMON_PATTERN', 'WEAK_POLICY'].includes(emp.audit_status)

  if (emp.audit_status === 'VERIFIED_SECURE') {
    return (
      <div className="bg-emerald/10 border border-emerald/30 rounded-xl p-4">
        <div className="flex items-center gap-2 mb-2">
          <ShieldCheck className="text-emerald" size={18} />
          <span className="font-bold text-emerald">Password Verified Secure</span>
        </div>
        <p className="text-xs text-subtext">
          Your password withstood all targeted and pattern-based attacks.
          Risk score: <span className="text-emerald font-bold">{emp.risk_score.toFixed(0)}/100</span>
        </p>
      </div>
    )
  }

  if (isVulnerable && emp.warning_message) {
    return (
      <div className="bg-crimson/10 border border-crimson/40 rounded-xl p-4">
        <div className="flex items-center gap-2 mb-2">
          <ShieldAlert className="text-crimson" size={18} />
          <span className="font-bold text-crimson text-sm">🔴 Security Alert — Change Your Password Now</span>
        </div>
        <p className="text-xs text-slate-300 leading-relaxed mb-3">{emp.warning_message}</p>
        <div className="flex gap-3 text-xs">
          {emp.matched_attack_rule && (
            <div className="bg-muted/20 border border-border rounded-lg px-2.5 py-1.5">
              <span className="text-subtext">Attack Rule: </span>
              <span className="text-orange-400 font-bold">{emp.matched_attack_rule}</span>
            </div>
          )}
          {emp.masked_cracked_pattern && (
            <div className="bg-muted/20 border border-border rounded-lg px-2.5 py-1.5">
              <span className="text-subtext">Pattern: </span>
              <span className="text-crimson font-mono font-bold">{emp.masked_cracked_pattern}</span>
            </div>
          )}
          <div className="bg-muted/20 border border-border rounded-lg px-2.5 py-1.5">
            <span className="text-subtext">Risk: </span>
            <span className="text-crimson font-bold">{emp.risk_score.toFixed(0)}/100</span>
          </div>
        </div>
      </div>
    )
  }

  return null
}

// ── Tab A: Create Employee ────────────────────────────────

function CreateEmployeeTab() {
  const [form, setForm] = useState<EmployeeCreateRequest>({
    username: '', email: '', password: '', full_name: '',
    dob: '', age: undefined, department: '', job_title: '',
    hometown_or_city: '', pet_or_nickname: '', hobby_or_alias: '', favorite_number: '',
  })
  const [loading,    setLoading]    = useState(false)
  const [result,     setResult]     = useState<EmployeeProfileOut | null>(null)
  const [error,      setError]      = useState<string | null>(null)
  const [verifModal, setVerifModal] = useState<PasswordChangeVerificationOut | null>(null)
  const [newPwd,     setNewPwd]     = useState('')
  const [pwdLoading, setPwdLoading] = useState(false)

  const set = (k: keyof EmployeeCreateRequest) => (v: string) => {
    if (k === 'username') {
      const clean = v.replace(/\s+/g, '.').toLowerCase()
      setForm(prev => ({ ...prev, username: clean }))
    } else {
      setForm(prev => ({ ...prev, [k]: v }))
    }
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    setLoading(true); setError(null)
    try {
      const cleanUsername = form.username.trim().replace(/\s+/g, '.').toLowerCase()

      let cleanDob = (form.dob || '').trim()
      const dMatch = cleanDob.match(/^(\d{1,2})[-/.](\d{1,2})[-/.](\d{4})$/)
      if (dMatch) {
        cleanDob = `${dMatch[3]}-${dMatch[2].padStart(2, '0')}-${dMatch[1].padStart(2, '0')}`
      }

      let ageNum = form.age ? Number(form.age) : undefined
      if (!ageNum && cleanDob.includes('-')) {
        const y = parseInt(cleanDob.split('-')[0], 10)
        if (!isNaN(y)) {
          ageNum = Math.max(0, new Date().getFullYear() - y)
        }
      }

      const emp = await registerEmployee({
        ...form,
        username: cleanUsername,
        dob: cleanDob || undefined,
        age: ageNum,
      })
      setResult(emp)
    } catch (err: any) {
      let msg = (err as any).userMessage ?? err?.response?.data?.detail ?? err?.message ?? 'Registration failed'
      if (typeof msg === 'object') {
        try {
          msg = Array.isArray(msg)
            ? msg.map((m: any) => (m.msg || JSON.stringify(m)).replace(/^Value error,\s*/i, '')).join('; ')
            : JSON.stringify(msg)
        } catch {
          msg = 'Registration failed'
        }
      }
      setError(String(msg))
    } finally { setLoading(false) }
  }

  async function handlePwdChange() {
    if (!result || !newPwd) return
    setPwdLoading(true)
    try {
      const r = await changePassword(result.id, { new_password: newPwd })
      setVerifModal(r)
      // Refresh result
      setResult(prev => prev ? { ...prev, audit_status: r.after_status as any, risk_score: r.after_risk_score, warning_message: null } : prev)
      setNewPwd('')
    } catch (err: any) {
      setError((err as any).userMessage ?? 'Password change failed')
    } finally { setPwdLoading(false) }
  }

  return (
    <div className="flex flex-col gap-4 max-w-2xl mx-auto p-4">
      <div>
        <h2 className="text-base font-bold text-white mb-0.5">Create Employee Account</h2>
        <p className="text-xs text-subtext">
          Your password will be instantly audited against your personal details and common patterns.
        </p>
      </div>

      {!result ? (
        <form onSubmit={handleSubmit} className="flex flex-col gap-3">
          {/* Account basics */}
          <div className="bg-muted/10 border border-border rounded-xl p-4 flex flex-col gap-3">
            <p className="text-[10px] text-subtext uppercase tracking-wider font-bold">Account</p>
            <div className="grid grid-cols-2 gap-3">
              <Field label="Username"  name="username"  value={form.username}  onChange={set('username')}  required placeholder="e.g. rahul.sharma" />
              <Field label="Email"     name="email"     value={form.email}     onChange={set('email')}     required type="email" />
            </div>
            <Field label="Password" name="password" value={form.password} onChange={set('password')} required type="password"
              placeholder="Choose a strong password — do NOT use your name/birthday" />
          </div>

          {/* Personal profile */}
          <div className="bg-muted/10 border border-border rounded-xl p-4 flex flex-col gap-3">
            <p className="text-[10px] text-subtext uppercase tracking-wider font-bold">
              Personal Profile <span className="text-crimson">(used in targeted attack simulation)</span>
            </p>
            <div className="grid grid-cols-2 gap-3">
              <Field label="Full Name"   name="full_name"  value={form.full_name}   onChange={set('full_name')}  required />
              <Field label="Date of Birth (YYYY-MM-DD)" name="dob" value={form.dob ?? ''} onChange={set('dob')} placeholder="1998-07-14" />
              <Field label="Age"         name="age"        value={form.age?.toString() ?? ''} onChange={set('age')} type="number" />
              <Field label="Department"  name="department" value={form.department ?? ''}  onChange={set('department')} />
              <Field label="Job Title"   name="job_title"  value={form.job_title ?? ''}   onChange={set('job_title')} />
              <Field label="City/Hometown" name="hometown_or_city" value={form.hometown_or_city ?? ''} onChange={set('hometown_or_city')} />
              <Field label="Pet / Nickname" name="pet_or_nickname" value={form.pet_or_nickname ?? ''} onChange={set('pet_or_nickname')} />
              <Field label="Hobby / Alias"  name="hobby_or_alias"  value={form.hobby_or_alias ?? ''}  onChange={set('hobby_or_alias')} />
              <Field label="Favourite Number" name="favorite_number" value={form.favorite_number ?? ''} onChange={set('favorite_number')} placeholder="e.g. 7" />
            </div>
          </div>

          {error && (
            <div className="bg-crimson/10 border border-crimson/30 rounded-lg p-3 text-xs text-crimson flex gap-2">
              <AlertTriangle size={14} className="shrink-0 mt-0.5" /> {error}
            </div>
          )}

          <button type="submit" disabled={loading}
            className="btn-primary flex items-center justify-center gap-2 py-2.5">
            {loading
              ? <><Loader2 size={14} className="animate-spin" /> Creating & Auditing…</>
              : <><UserPlus size={14} /> Create Account & Run Security Audit</>
            }
          </button>
        </form>
      ) : (
        <div className="flex flex-col gap-4">
          <div className="bg-muted/10 border border-border rounded-xl p-4">
            <div className="flex items-center gap-3 mb-3">
              <div className="w-10 h-10 rounded-full bg-cyan/20 flex items-center justify-center font-bold text-cyan text-sm">
                {result.full_name.charAt(0)}
              </div>
              <div>
                <p className="font-bold text-white">{result.full_name}</p>
                <p className="text-xs text-subtext">@{result.username} · {result.department}</p>
              </div>
            </div>
            <AuditResultCard emp={result} />
          </div>

          {/* Password change if vulnerable */}
          {result.reset_required && (
            <div className="bg-muted/10 border border-border rounded-xl p-4 flex flex-col gap-3">
              <p className="text-xs font-bold text-crimson flex items-center gap-1.5">
                <Key size={12} /> Change to a strong password
              </p>
              <input
                type="password"
                value={newPwd}
                onChange={e => setNewPwd(e.target.value)}
                placeholder="Enter a new strong password (avoid personal details)"
                className="bg-canvas border border-border rounded-lg px-3 py-2 text-sm text-white outline-none focus:border-cyan/60"
              />
              <button onClick={handlePwdChange} disabled={pwdLoading || !newPwd}
                className="btn-primary flex items-center justify-center gap-2 text-xs py-2">
                {pwdLoading
                  ? <><Loader2 size={12} className="animate-spin" /> Verifying…</>
                  : <><ShieldCheck size={12} /> Apply & Re-Audit</>
                }
              </button>
            </div>
          )}

          <button onClick={() => { setResult(null); setForm({ username:'',email:'',password:'',full_name:'',dob:'',department:'',job_title:'',hometown_or_city:'',pet_or_nickname:'',hobby_or_alias:'',favorite_number:'' }) }}
            className="btn-ghost text-xs">
            ← Create Another Account
          </button>
        </div>
      )}

      {verifModal && (
        <PasswordVerificationModal result={verifModal} onClose={() => setVerifModal(null)} />
      )}
    </div>
  )
}

// ── Tab B: Login & Self-Check ─────────────────────────────

function LoginTab() {
  const [username,   setUsername]   = useState('')
  const [password,   setPassword]   = useState('')
  const [loading,    setLoading]    = useState(false)
  const [result,     setResult]     = useState<EmployeeProfileOut | null>(null)
  const [error,      setError]      = useState<string | null>(null)
  const [newPwd,     setNewPwd]     = useState('')
  const [pwdLoading, setPwdLoading] = useState(false)
  const [verifModal, setVerifModal] = useState<PasswordChangeVerificationOut | null>(null)

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault()
    setLoading(true); setError(null)
    try {
      setResult(await loginEmployee({ username, password }))
    } catch (err: any) {
      setError((err as any).userMessage ?? 'Invalid credentials')
    } finally { setLoading(false) }
  }

  async function handlePwdChange() {
    if (!result || !newPwd) return
    setPwdLoading(true)
    try {
      const r = await changePassword(result.id, { new_password: newPwd })
      setVerifModal(r)
      setResult(prev => prev ? { ...prev, audit_status: r.after_status as any, risk_score: r.after_risk_score, warning_message: null, reset_required: !r.verified_secure } : prev)
      setNewPwd('')
    } catch (err: any) {
      setError((err as any).userMessage ?? 'Password change failed')
    } finally { setPwdLoading(false) }
  }

  return (
    <div className="flex flex-col gap-4 max-w-md mx-auto p-4">
      <div>
        <h2 className="text-base font-bold text-white mb-0.5">Employee Login & Security Check</h2>
        <p className="text-xs text-subtext">Log in to view your personal credential risk report.</p>
      </div>

      {!result ? (
        <form onSubmit={handleLogin} className="flex flex-col gap-3">
          <Field label="Username" name="username" value={username} onChange={setUsername} required />
          <Field label="Password" name="password" value={password} onChange={setPassword} required type="password" />
          {error && (
            <div className="bg-crimson/10 border border-crimson/30 rounded-lg p-3 text-xs text-crimson flex gap-2">
              <AlertTriangle size={14} className="shrink-0" /> {error}
            </div>
          )}
          <button type="submit" disabled={loading}
            className="btn-primary flex items-center justify-center gap-2 py-2.5">
            {loading
              ? <><Loader2 size={14} className="animate-spin" /> Checking…</>
              : <><LogIn size={14} /> Login & Check Security</>
            }
          </button>
        </form>
      ) : (
        <div className="flex flex-col gap-4">
          <div className="bg-muted/10 border border-border rounded-xl p-4">
            <div className="flex items-center gap-3 mb-3">
              <div className="w-10 h-10 rounded-full bg-cyan/20 flex items-center justify-center font-bold text-cyan text-sm">
                {result.full_name.charAt(0)}
              </div>
              <div>
                <p className="font-bold text-white">{result.full_name}</p>
                <p className="text-xs text-subtext">@{result.username} · {result.department}</p>
              </div>
            </div>
            <AuditResultCard emp={result} />
          </div>

          {result.reset_required && (
            <div className="bg-muted/10 border border-border rounded-xl p-4 flex flex-col gap-3">
              <p className="text-xs font-bold text-crimson flex items-center gap-1.5">
                <Key size={12} /> Change to a strong password
              </p>
              <input type="password" value={newPwd} onChange={e => setNewPwd(e.target.value)}
                placeholder="New strong password (avoid personal details)"
                className="bg-canvas border border-border rounded-lg px-3 py-2 text-sm text-white outline-none focus:border-cyan/60" />
              <button onClick={handlePwdChange} disabled={pwdLoading || !newPwd}
                className="btn-primary flex items-center justify-center gap-2 text-xs py-2">
                {pwdLoading
                  ? <><Loader2 size={12} className="animate-spin" /> Verifying…</>
                  : <><ShieldCheck size={12} /> Apply & Re-Audit</>}
              </button>
              {error && <p className="text-crimson text-xs">{error}</p>}
            </div>
          )}

          <button onClick={() => { setResult(null); setUsername(''); setPassword('') }} className="btn-ghost text-xs">
            ← Log Out
          </button>
        </div>
      )}

      {verifModal && (
        <PasswordVerificationModal result={verifModal} onClose={() => setVerifModal(null)} />
      )}
    </div>
  )
}

// ── Main portal ───────────────────────────────────────────

export default function EmployeeProfilePortal() {
  const [tab, setTab] = useState<'create' | 'login'>('create')

  return (
    <div className="flex flex-col h-full overflow-hidden">
      {/* Sub-tabs */}
      <div className="flex border-b border-border bg-card shrink-0">
        {(['create', 'login'] as const).map(t => (
          <button key={t} onClick={() => setTab(t)}
            className={`px-6 py-2.5 text-xs font-bold uppercase tracking-wider border-r border-border transition-colors ${
              tab === t ? 'text-cyan bg-cyan/5' : 'text-subtext hover:text-white'
            }`}>
            {t === 'create' ? '+ Create Account & Profile' : 'Login & Self-Check'}
          </button>
        ))}
      </div>

      {/* Content */}
      <div className="flex-1 overflow-y-auto">
        {tab === 'create' ? <CreateEmployeeTab /> : <LoginTab />}
      </div>
    </div>
  )
}
