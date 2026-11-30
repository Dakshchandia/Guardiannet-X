import { useState, useEffect, useCallback } from 'react'
import { ShieldAlert, ShieldCheck, Zap, Users, AlertTriangle, Loader2, Key, Radio, RotateCcw } from 'lucide-react'
import { listEmployees, runAttack, seedDemoEmployees, changePassword, getPortalFeed, resetBaseline } from '../../api/authAuditClient'
import PasswordVerificationModal from './PasswordVerificationModal'
import LiveCrackerModal from './LiveCrackerModal'
import type {
  EmployeeListResponse, EmployeeProfileOut, AuditStatus,
  PasswordChangeVerificationOut,
} from '../../types/authAudit'

// ── Status badge ──────────────────────────────────────────

const STATUS_STYLES: Record<AuditStatus, { label: string; cls: string }> = {
  UNAUDITED:              { label: 'UNAUDITED (BEFORE SCAN)', cls: 'bg-cyan-950/40 text-cyan-300 border-cyan-500/40 font-mono font-bold' },
  CRACKED_PERSONAL_LINK:  { label: 'CRACKED — PERSONAL',   cls: 'bg-crimson/20 text-crimson border-crimson/40 font-bold' },
  CRACKED_COMMON_PATTERN: { label: 'CRACKED — PATTERN',    cls: 'bg-crimson/20 text-crimson border-crimson/40 font-bold' },
  WEAK_POLICY:            { label: 'WEAK POLICY',          cls: 'bg-amber/20 text-amber border-amber/40 font-bold' },
  VERIFIED_SECURE:        { label: 'VERIFIED SECURE',      cls: 'bg-emerald/20 text-emerald border-emerald/40 font-bold' },
}

function StatusBadge({ status }: { status: AuditStatus }) {
  const s = STATUS_STYLES[status] ?? STATUS_STYLES.UNAUDITED
  return <span className={`text-[9px] font-bold px-2 py-0.5 rounded-full border whitespace-nowrap ${s.cls}`}>{s.label}</span>
}

function CrackTimeBadge({ display, score, status }: { display?: string; score?: number; status?: AuditStatus }) {
  if (status === 'UNAUDITED') {
    return <span className="text-[9px] text-slate-400 bg-black/40 border border-slate-700 px-2 py-0.5 rounded-full font-mono">Pending Scan</span>
  }
  if (!display || display === 'unknown') {
    return <span className="text-[9px] text-subtext">—</span>
  }
  const d = display.toLowerCase()
  let cls = 'bg-muted/30 text-subtext border-border'
  if (d.includes('second') || d.includes('instant') || (typeof score === 'number' && score <= 1)) {
    cls = 'bg-crimson/20 text-crimson border-crimson/40 font-bold'
  } else if (d.includes('minute') || d.includes('hour') || d.includes('day') || score === 2) {
    cls = 'bg-amber/20 text-amber border-amber/40 font-bold'
  } else {
    cls = 'bg-emerald/20 text-emerald border-emerald/40 font-bold'
  }
  return <span className={`text-[9px] px-2 py-0.5 rounded-full border ${cls}`}>{display}</span>
}

function BreachBadge({ count, status }: { count?: number; status?: AuditStatus }) {
  if (status === 'UNAUDITED') {
    return <span className="text-[9px] text-slate-400 bg-black/30 border border-slate-800 px-1.5 py-0.5 rounded-full font-mono">HIBP Unchecked</span>
  }
  if (!count || count <= 0) {
    return <span className="text-[9px] text-emerald bg-emerald/10 border border-emerald/30 px-1.5 py-0.5 rounded-full">0 leaks</span>
  }
  return (
    <span className="text-[9px] text-crimson bg-crimson/20 border border-crimson/40 px-1.5 py-0.5 rounded-full font-bold">
      HIBP: {count.toLocaleString()} leaks
    </span>
  )
}

function RiskBar({ score, status }: { score: number; status?: AuditStatus }) {
  if (status === 'UNAUDITED') {
    return <span className="text-[9px] text-slate-500 font-mono">0 (Unassessed)</span>
  }
  const color = score >= 80 ? '#EF4444' : score >= 50 ? '#F59E0B' : score >= 20 ? '#EAB308' : '#10B981'
  return (
    <div className="flex items-center gap-2">
      <div className="relative h-1.5 w-24 bg-muted/40 rounded-full overflow-hidden">
        <div className="absolute inset-y-0 left-0 rounded-full" style={{ width: `${score}%`, background: color }} />
      </div>
      <span className="text-[10px] font-bold tabular-nums" style={{ color }}>{score.toFixed(0)}</span>
    </div>
  )
}

// ── Reset password modal ──────────────────────────────────

function ResetPasswordModal({
  employee,
  onDone,
  onClose,
}: {
  employee: EmployeeProfileOut
  onDone:  (r: PasswordChangeVerificationOut) => void
  onClose: () => void
}) {
  const [pwd,     setPwd]     = useState('')
  const [loading, setLoading] = useState(false)
  const [error,   setError]   = useState<string | null>(null)

  async function submit() {
    if (!pwd.trim()) return
    setLoading(true); setError(null)
    try {
      const r = await changePassword(employee.id, { new_password: pwd })
      onDone(r)
    } catch (e: any) {
      setError((e as any).userMessage ?? e?.message ?? 'Failed')
    } finally { setLoading(false) }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm">
      <div className="bg-card border border-border rounded-2xl p-6 w-full max-w-sm shadow-2xl">
        <h3 className="font-bold text-sm mb-1">Reset Password</h3>
        <p className="text-xs text-subtext mb-4">
          Setting new password for <span className="text-cyan font-bold">{employee.username}</span>
        </p>
        <input
          type="password"
          value={pwd}
          onChange={e => setPwd(e.target.value)}
          placeholder="Enter strong new password"
          className="w-full bg-canvas border border-border rounded-lg px-3 py-2 text-sm text-white outline-none focus:border-cyan/60 mb-3"
          autoFocus
        />
        {error && <p className="text-crimson text-xs mb-2">{error}</p>}
        <div className="flex gap-2">
          <button onClick={onClose} className="btn-ghost flex-1 text-xs">Cancel</button>
          <button onClick={submit} disabled={loading || !pwd} className="btn-primary flex-1 flex items-center justify-center gap-1.5 text-xs">
            {loading ? <><Loader2 size={12} className="animate-spin" /> Auditing…</> : <><Key size={12} /> Set & Verify</>}
          </button>
        </div>
      </div>
    </div>
  )
}

// ── Main dashboard ────────────────────────────────────────

interface ManagerAuditDashboardProps {
  onNavigateToTopology?: (targetNodeId?: string) => void
}

export default function ManagerAuditDashboard({ onNavigateToTopology }: ManagerAuditDashboardProps = {}) {
  const [data,             setData]             = useState<EmployeeListResponse | null>(null)
  const [loading,          setLoading]          = useState(false)
  const [attacking,        setAttacking]        = useState(false)
  const [seeding,          setSeeding]          = useState(false)
  const [baselineResetting, setBaselineResetting] = useState(false)
  const [autoSync,         setAutoSync]         = useState(true)
  const [filterFlaggedOnly, setFilterFlaggedOnly] = useState(false)
  const [syncedPill,       setSyncedPill]       = useState<{ username: string; id: string } | null>(null)
  const [showCrackerModal, setShowCrackerModal] = useState(false)
  const [crackerInitialEmpId, setCrackerInitialEmpId] = useState<string | undefined>(undefined)
  const [toast,            setToast]            = useState<string | null>(null)
  const [resetEmp,         setResetEmp]         = useState<EmployeeProfileOut | null>(null)
  const [verifModal,       setVerifModal]       = useState<PasswordChangeVerificationOut | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    try { setData(await listEmployees()) }
    catch { /* silently fail */ }
    finally { setLoading(false) }
  }, [])

  useEffect(() => { load() }, [load])

  // Real-Time SSE Stream Subscription
  useEffect(() => {
    const API_BASE = (import.meta.env.VITE_API_BASE_URL as string) || 'http://localhost:8000'
    const sseUrl = `${API_BASE}/api/v1/sync/events`
    let evtSource: EventSource | null = null
    try {
      evtSource = new EventSource(sseUrl)
      evtSource.onmessage = (event) => {
        try {
          const payload = JSON.parse(event.data)
          if (!payload || !payload.type) return

          if (payload.type === 'employee_created' && payload.employee) {
            const newEmp: EmployeeProfileOut = payload.employee
            setData(prev => {
              if (!prev) return prev
              const existingIdx = prev.employees.findIndex(e => e.id === newEmp.id || e.username === newEmp.username)
              let updatedEmps: EmployeeProfileOut[]
              if (existingIdx !== -1) {
                updatedEmps = [...prev.employees]
                updatedEmps[existingIdx] = newEmp
              } else {
                updatedEmps = [newEmp, ...prev.employees]
              }
              return {
                ...prev,
                employees: updatedEmps,
                kpis: {
                  ...prev.kpis,
                  total_employees: updatedEmps.length,
                  unaudited_count: updatedEmps.filter(e => e.audit_status === 'UNAUDITED').length,
                }
              }
            })
            setSyncedPill({ username: newEmp.username, id: newEmp.id })
            showToast(`New account synced from NovaCorp Hub: @${newEmp.username}`)
          } else if ((payload.type === 'account_flagged' || payload.type === 'credential_cracked') && payload.employee) {
            const flaggedEmp: EmployeeProfileOut = payload.employee
            setData(prev => {
              if (!prev) return prev
              const updatedEmps = prev.employees.map(e => (e.id === flaggedEmp.id || e.username === flaggedEmp.username) ? { ...e, ...flaggedEmp, is_flagged: true } : e)
              return {
                ...prev,
                employees: updatedEmps,
              }
            })
          } else if ((payload.type === 'employee_updated' || payload.type === 'account_unflagged') && payload.employee) {
            const updEmp: EmployeeProfileOut = payload.employee
            setData(prev => {
              if (!prev) return prev
              const updatedEmps = prev.employees.map(e => (e.id === updEmp.id || e.username === updEmp.username) ? { ...e, ...updEmp } : e)
              return {
                ...prev,
                employees: updatedEmps,
              }
            })
          }
        } catch (e) {
          console.error('SSE event error in ManagerAuditDashboard', e)
        }
      }
    } catch (e) {
      console.warn('SSE connect notice', e)
    }

    return () => {
      if (evtSource) evtSource.close()
    }
  }, [])

  // Periodic Auto-Sync from Company Portal (:3000)
  useEffect(() => {
    if (!autoSync) return
    const interval = setInterval(async () => {
      try {
        const feed = await getPortalFeed()
        if (feed && typeof feed.total_registered === 'number') {
          const fresh = await listEmployees()
          setData(fresh)
        }
      } catch { /* quiet fallback */ }
    }, 5000)
    return () => clearInterval(interval)
  }, [autoSync])

  function showToast(msg: string) {
    setToast(msg)
    setTimeout(() => setToast(null), 5000)
  }

  async function handleResetBaseline() {
    setBaselineResetting(true)
    try {
      const r = await resetBaseline()
      showToast(r.message || 'All accounts reset to UNAUDITED baseline (Before-Scan state).')
      await load()
    } catch (e: any) {
      showToast((e as any).userMessage ?? 'Reset baseline failed')
    } finally {
      setBaselineResetting(false)
    }
  }

  async function handleSeed() {
    setSeeding(true)
    try {
      const r = await seedDemoEmployees()
      showToast(r.message)
      await load()
    } catch (e: any) { showToast((e as any).userMessage ?? 'Seed failed') }
    finally { setSeeding(false) }
  }

  async function handleAttack() {
    setAttacking(true)
    try {
      const r = await runAttack({ employee_id: null })
      showToast(
        `Attack complete: ${r.cracked_accounts.length} cracked, ` +
        `${r.total_candidates_tested.toLocaleString()} guesses in ${r.execution_time_ms}ms`
      )
      await load()
    } catch (e: any) { showToast((e as any).userMessage ?? 'Attack failed') }
    finally { setAttacking(false) }
  }

  const kpis = data?.kpis
  const isBeforeScan = kpis && kpis.cracked_count === 0 && kpis.unaudited_count > 0
  const isAfterScan = kpis && kpis.cracked_count > 0

  const flaggedAccounts = (data?.employees ?? []).filter(e =>
    Boolean(
      e.is_flagged ||
      e.audit_status === 'CRACKED_PERSONAL_LINK' ||
      e.audit_status === 'CRACKED_COMMON_PATTERN' ||
      e.audit_status === 'WEAK_POLICY' ||
      e.reset_required
    )
  )

  const displayedEmployees = (data?.employees ?? []).filter(e => {
    if (!filterFlaggedOnly) return true
    return Boolean(
      e.is_flagged ||
      e.audit_status === 'CRACKED_PERSONAL_LINK' ||
      e.audit_status === 'CRACKED_COMMON_PATTERN' ||
      e.audit_status === 'WEAK_POLICY' ||
      e.reset_required
    )
  })

  return (
    <div className="flex flex-col h-full overflow-hidden">
      {/* Action bar */}
      <div className="flex items-center gap-3 px-4 py-3 border-b border-border bg-card shrink-0 flex-wrap">
        <div className="flex items-center gap-2">
          <span className="text-sm font-bold text-soc-text">Manager Audit Console</span>
          <span className="text-[10px] px-2 py-0.5 rounded font-mono font-bold bg-black/40 border border-slate-700 text-slate-300">
            {isBeforeScan ? 'STATE: BEFORE SCAN' : isAfterScan ? 'STATE: AFTER SCAN' : 'LIVE'}
          </span>
        </div>

        <div className="ml-auto flex items-center gap-2">
          {/* Reset Baseline (Before Scan) */}
          <button
            onClick={handleResetBaseline}
            disabled={baselineResetting || attacking}
            className="bg-slate-800/80 hover:bg-slate-700 border border-cyan-500/40 text-cyan-300 font-semibold px-3 py-1.5 rounded-lg flex items-center gap-1.5 text-xs transition-all active:scale-95 shadow"
            title="Reset all employee accounts to clean UNAUDITED baseline (Before-Scan state)"
          >
            {baselineResetting ? <Loader2 size={12} className="animate-spin" /> : <RotateCcw size={12} />}
            <span>Reset Baseline (Before Scan)</span>
          </button>

          {/* Run Password Attack (After Scan) */}
          <button
            onClick={handleAttack}
            disabled={attacking || seeding || baselineResetting}
            className={`font-bold px-3 py-1.5 rounded-lg flex items-center gap-1.5 text-xs shadow-lg transition-all active:scale-95 ${
              isBeforeScan
                ? 'bg-crimson hover:bg-rose-600 text-white shadow-[0_0_16px_rgba(239,68,68,0.7)] animate-pulse'
                : 'btn-danger'
            }`}
            title="Run dictionary & OSINT hash-cracking attack across all employee credentials"
          >
            {attacking ? <Loader2 size={14} className="animate-spin" /> : <Zap size={14} />}
            {attacking ? 'Running Audit Scan…' : 'Run Password Attack (After Scan)'}
          </button>

          <button
            onClick={() => {
              setCrackerInitialEmpId(undefined)
              setShowCrackerModal(true)
            }}
            className="bg-crimson/20 hover:bg-crimson/30 border border-crimson/50 text-white font-bold px-3 py-1.5 rounded-lg flex items-center gap-1.5 text-xs shadow-lg transition-all"
          >
            <Zap size={14} className="text-crimson fill-crimson" />
            Watch Live Password Crack
          </button>

          {/* Auto-Sync Toggle with Company Portal */}
          <button
            onClick={() => setAutoSync(v => !v)}
            className={`flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-semibold border transition-all ${
              autoSync
                ? 'bg-emerald/10 border-emerald/50 text-emerald'
                : 'bg-muted/20 border-border text-subtext hover:text-white'
            }`}
            title="Continuous telemetry poll from NovaCorp Company Portal (:3000)"
          >
            <span className={`w-2 h-2 rounded-full ${autoSync ? 'bg-emerald animate-ping' : 'bg-subtext'}`} />
            <span>Auto-Sync</span>
          </button>
        </div>
      </div>

      {/* Demo State Banner */}
      {isBeforeScan && (
        <div className="mx-4 mt-2.5 px-3.5 py-2 rounded-lg bg-cyan-950/40 border border-cyan-500/50 shadow-[0_0_12px_rgba(34,211,238,0.15)] flex flex-wrap items-center justify-between gap-2 shrink-0">
          <div className="flex items-center gap-2">
            <span className="w-2.5 h-2.5 rounded-full bg-cyan-400 animate-ping shrink-0" />
            <span className="font-mono text-xs font-bold text-cyan-300 uppercase tracking-wider">
              DEMO STATE: BEFORE SCAN (UNAUDITED BASELINE)
            </span>
            <span className="text-xs text-slate-300">
              — All {kpis.total_employees} accounts are awaiting security scan. Click "Run Password Attack" or top "Run Full Scan" to simulate breach!
            </span>
          </div>
          <button
            onClick={handleAttack}
            disabled={attacking}
            className="px-3 py-1 rounded bg-crimson hover:bg-rose-600 text-white font-mono text-xs font-bold shadow-[0_0_10px_rgba(239,68,68,0.5)] flex items-center gap-1 transition-all"
          >
            <Zap size={12} className="fill-white" />
            Trigger Scan Breach
          </button>
        </div>
      )}

      {isAfterScan && (
        <div className="mx-4 mt-2.5 px-3.5 py-2 rounded-lg bg-rose-950/40 border border-rose-500/50 shadow-[0_0_12px_rgba(244,63,94,0.15)] flex flex-wrap items-center justify-between gap-2 shrink-0">
          <div className="flex items-center gap-2">
            <span className="w-2.5 h-2.5 rounded-full bg-rose-400 animate-ping shrink-0" />
            <span className="font-mono text-xs font-bold text-rose-300 uppercase tracking-wider">
              DEMO STATE: AFTER SCAN ({kpis.cracked_count} CRACKED · {kpis.weak_policy_count} WEAK · {kpis.secure_count} SECURE)
            </span>
            <span className="text-xs text-slate-300">
              — Vulnerabilities exposed via OSINT correlation & HIBP hash matching.
            </span>
          </div>
          <button
            onClick={handleResetBaseline}
            disabled={baselineResetting}
            className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-cyan-500/40 font-mono text-xs font-bold flex items-center gap-1 transition-all"
          >
            <RotateCcw size={12} />
            Reset to Before-Scan
          </button>
        </div>
      )}

      {/* KPI strip */}
      {kpis && (
        <div className="flex gap-3 px-4 py-2 border-b border-border shrink-0 overflow-x-auto">
          <KpiCard icon={<Users size={15}/>}       label="Total Employees" value={kpis.total_employees}  color="text-cyan" />
          <KpiCard icon={<ShieldAlert size={15}/>} label="Cracked"         value={kpis.cracked_count}    color="text-crimson"
            sub={`${kpis.crack_rate_pct.toFixed(0)}% crack rate`} />
          <KpiCard icon={<AlertTriangle size={15}/>} label="Weak Policy"   value={kpis.weak_policy_count} color="text-amber" />
          <KpiCard icon={<ShieldCheck size={15}/>} label="Verified Secure" value={kpis.secure_count}     color="text-emerald" />
          <KpiCard icon={<Zap size={15}/>}         label="Avg Risk"        value={`${kpis.avg_credential_risk.toFixed(0)}/100`} color="text-orange-400" />
        </div>
      )}

      {/* Live Synced Notification Pill from NovaCorp Hub */}
      {syncedPill && (
        <div className="mx-4 mt-2 px-3.5 py-1.5 rounded-lg bg-cyan-950/70 border border-cyan-400 text-cyan-300 font-mono text-xs flex items-center justify-between gap-3 shadow-[0_0_15px_rgba(34,211,238,0.25)] animate-bounce shrink-0">
          <div className="flex items-center gap-2">
            <Radio size={14} className="text-cyan-400 animate-pulse" />
            <span>
              Real-time Account Synced from NovaCorp Hub: <strong className="text-white font-bold">@{syncedPill.username}</strong>
            </span>
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={() => {
                setCrackerInitialEmpId(syncedPill.id)
                setShowCrackerModal(true)
                setSyncedPill(null)
              }}
              className="px-2.5 py-0.5 rounded bg-cyan-500 hover:bg-cyan-400 text-black font-bold text-[10px] uppercase tracking-wider flex items-center gap-1 cursor-pointer transition-colors shadow"
            >
              <Zap size={11} className="fill-black" />
              <span>1-Click Audit Account</span>
            </button>
            <button
              onClick={() => setSyncedPill(null)}
              className="text-slate-400 hover:text-white text-xs px-1 cursor-pointer"
            >
              ✕
            </button>
          </div>
        </div>
      )}

      {/* Flagged Accounts Summary Strip */}
      <div className="mx-4 mt-2 px-3 py-2 rounded-lg bg-[#0e1626] border border-border flex flex-wrap items-center justify-between gap-2.5 shrink-0">
        <div className="flex items-center gap-2 flex-wrap">
          <span className="flex items-center gap-1.5 text-xs font-bold text-crimson uppercase tracking-wider">
            <ShieldAlert size={14} className="text-crimson" />
            <span>Flagged Accounts ({flaggedAccounts.length}):</span>
          </span>
          <div className="flex flex-wrap items-center gap-1.5">
            {flaggedAccounts.length === 0 ? (
              <span className="text-[11px] text-slate-400 italic font-mono">No accounts currently flagged. All credentials verified or unaudited.</span>
            ) : (
              flaggedAccounts.map(fa => (
                <button
                  key={fa.id}
                  onClick={() => {
                    setCrackerInitialEmpId(fa.id)
                    setShowCrackerModal(true)
                  }}
                  className="px-2 py-0.5 rounded-full bg-crimson/15 hover:bg-crimson/30 border border-crimson/40 text-crimson text-[10px] font-mono font-bold flex items-center gap-1 transition-all cursor-pointer shadow-sm"
                  title={`Flag reason: ${fa.flag_reason || fa.matched_attack_rule || 'Weak credential'}. Click to audit.`}
                >
                  <span>@{fa.username}</span>
                  <span className="text-[9px] text-rose-300 font-normal">({fa.risk_score.toFixed(0)}/100)</span>
                </button>
              ))
            )}
          </div>
        </div>

        {/* Filter Toggle: All vs Flagged */}
        <div className="flex items-center rounded-lg bg-black/40 border border-border p-0.5 text-xs font-mono">
          <button
            onClick={() => setFilterFlaggedOnly(false)}
            className={`px-2.5 py-1 rounded transition-colors ${!filterFlaggedOnly ? 'bg-cyan/20 text-cyan font-bold border border-cyan/40 shadow' : 'text-subtext hover:text-white'}`}
          >
            All Accounts ({data?.employees.length ?? 0})
          </button>
          <button
            onClick={() => setFilterFlaggedOnly(true)}
            className={`px-2.5 py-1 rounded transition-colors flex items-center gap-1.5 ${filterFlaggedOnly ? 'bg-crimson/30 text-crimson font-bold border border-crimson/50 shadow' : 'text-rose-400 hover:text-rose-200'}`}
          >
            <span>Flagged Only</span>
            <span className="bg-crimson/30 px-1 rounded text-[9px] font-bold">{flaggedAccounts.length}</span>
          </button>
        </div>
      </div>

      {/* Employee table */}
      <div className="flex-1 overflow-auto mt-2">
        {loading && !data ? (
          <div className="flex items-center justify-center h-32">
            <Loader2 className="animate-spin text-cyan" size={28} />
          </div>
        ) : (
          <table className="w-full text-xs min-w-[1050px]">
            <thead className="sticky top-0 bg-card z-10">
              <tr className="text-subtext border-b border-border">
                {['Employee','Department','Profile Attributes','Audit Status','Crack Time & Leaks','Attack Vector & Match','Risk','Action'].map(h => (
                  <th key={h} className="px-3 py-2 text-left font-semibold text-[10px] uppercase tracking-wider">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {displayedEmployees.map(emp => {
                const isFlaggedEmp = Boolean(
                  emp.is_flagged ||
                  emp.audit_status === 'CRACKED_PERSONAL_LINK' ||
                  emp.audit_status === 'CRACKED_COMMON_PATTERN' ||
                  emp.audit_status === 'WEAK_POLICY' ||
                  emp.reset_required
                )

                return (
                <tr key={emp.id} className={`border-b border-border/50 hover:bg-muted/20 transition-colors ${isFlaggedEmp ? 'bg-rose-950/10' : ''}`}>
                  {/* Employee */}
                  <td className="px-3 py-2.5">
                    <div className="font-bold text-white flex items-center gap-1.5 flex-wrap">
                      <span>{emp.full_name}</span>
                      {isFlaggedEmp && (
                        <span className="text-[8px] bg-crimson/25 text-crimson border border-crimson/50 px-1.5 py-0.2 rounded font-mono font-bold tracking-wider animate-pulse">
                          FLAGGED
                        </span>
                      )}
                    </div>
                    <div className="text-subtext text-[9px]">@{emp.username}</div>
                    {emp.flag_reason && (
                      <div className="text-[8.5px] text-rose-400 font-mono mt-0.5 max-w-[220px] truncate" title={emp.flag_reason}>
                        • {emp.flag_reason}
                      </div>
                    )}
                    <div className="flex items-center gap-1 mt-0.5">
                      {emp.audit_status === 'UNAUDITED' && (
                        <span className="text-[8px] bg-cyan/20 text-cyan border border-cyan/40 px-1 py-0.2 rounded font-mono font-bold">
                          NEW REGISTRATION
                        </span>
                      )}
                      {emp.reset_required && (
                        <span className="text-[8px] bg-crimson/20 text-crimson px-1 py-0.2 rounded font-bold">
                          RESET REQUIRED
                        </span>
                      )}
                    </div>
                  </td>
                  {/* Department */}
                  <td className="px-3 py-2.5 text-subtext">
                    <div>{emp.department}</div>
                    <div className="text-[9px]">{emp.job_title}</div>
                  </td>
                  {/* Profile attributes pills */}
                  <td className="px-3 py-2.5">
                    <div className="flex flex-wrap gap-1">
                      {emp.dob              && <Pill label={`DOB: ${emp.dob}`} />}
                      {emp.pet_or_nickname  && <Pill label={`Pet: ${emp.pet_or_nickname}`} />}
                      {emp.hometown_or_city && <Pill label={`City: ${emp.hometown_or_city}`} />}
                      {emp.hobby_or_alias   && <Pill label={`Hobby: ${emp.hobby_or_alias}`} />}
                      {emp.favorite_number  && <Pill label={`#${emp.favorite_number}`} />}
                    </div>
                  </td>
                  {/* Audit status */}
                  <td className="px-3 py-2.5">
                    <StatusBadge status={emp.audit_status} />
                  </td>
                  {/* Crack Time & Leaks */}
                  <td className="px-3 py-2.5">
                    <div className="flex flex-col gap-1 items-start">
                      <CrackTimeBadge display={emp.crack_time_display} score={emp.zxcvbn_score} status={emp.audit_status} />
                      <BreachBadge count={emp.breach_seen_count} status={emp.audit_status} />
                      {emp.linked_infra_target && (
                        <span className="text-[8px] text-fuchsia-400 bg-fuchsia-500/10 border border-fuchsia-500/30 px-1 py-0.2 rounded font-mono">
                          Pivots: {emp.linked_infra_target}
                        </span>
                      )}
                    </div>
                  </td>
                  {/* Attack vector */}
                  <td className="px-3 py-2.5 max-w-[200px]">
                    {emp.matched_attack_rule && emp.audit_status !== 'UNAUDITED' ? (
                      <div>
                        <div className="text-orange-400 text-[10px] font-bold">{emp.matched_attack_rule}</div>
                        {emp.masked_cracked_pattern && (
                          <div className="text-subtext text-[9px] font-mono">
                            Match: <span className="text-crimson font-bold">{emp.masked_cracked_pattern}</span>
                          </div>
                        )}
                        {emp.linked_profile_fields.length > 0 && (
                          <div className="text-[9px] text-subtext">
                            Fields: {emp.linked_profile_fields.join(', ')}
                          </div>
                        )}
                      </div>
                    ) : (
                      <span className="text-subtext text-[9px]">
                        {emp.audit_status === 'UNAUDITED' ? (
                          <span className="text-cyan-400/80 font-mono text-[9px] italic flex items-center gap-1">
                            <span className="w-1.5 h-1.5 rounded-full bg-cyan-400/60" />
                            Awaiting scan...
                          </span>
                        ) : emp.audit_status === 'VERIFIED_SECURE' ? (
                          <span className="text-emerald font-semibold">✓ withstood all attacks</span>
                        ) : '—'}
                      </span>
                    )}
                  </td>
                  {/* Risk score */}
                  <td className="px-3 py-2.5"><RiskBar score={emp.risk_score} status={emp.audit_status} /></td>
                  {/* Action */}
                  <td className="px-3 py-2.5">
                    <div className="flex items-center gap-1.5 whitespace-nowrap">
                      <button
                        onClick={() => {
                          setCrackerInitialEmpId(emp.id)
                          setShowCrackerModal(true)
                        }}
                        className={`text-[10px] px-2 py-1 rounded transition-colors flex items-center gap-1 font-bold ${
                          emp.audit_status.startsWith('CRACKED')
                            ? 'bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 border border-rose-500/50 shadow-[0_0_8px_rgba(244,63,94,0.3)]'
                            : 'bg-muted/30 hover:bg-cyan/20 text-cyan border border-border hover:border-cyan/40'
                        }`}
                        title="Open Live Hash Cracker and Breach Dossier for this employee"
                      >
                        <Zap size={10} className={emp.audit_status.startsWith('CRACKED') ? 'text-rose-400 fill-rose-400' : 'text-cyan'} />
                        {emp.audit_status.startsWith('CRACKED') ? 'Breach Dossier' : 'Crack Live'}
                      </button>
                      <button
                        onClick={() => setResetEmp(emp)}
                        className="text-[10px] bg-muted/30 hover:bg-cyan/20 text-cyan border border-border hover:border-cyan/40 px-2 py-1 rounded transition-colors flex items-center gap-1"
                        title="Reset password"
                      >
                        <Key size={10} /> Reset
                      </button>
                    </div>
                  </td>
                </tr>
              )})}
            </tbody>
          </table>
        )}
      </div>

      {/* Modals */}
      {resetEmp && (
        <ResetPasswordModal
          employee={resetEmp}
          onClose={() => setResetEmp(null)}
          onDone={(r) => { setResetEmp(null); setVerifModal(r); load() }}
        />
      )}
      {verifModal && (
        <PasswordVerificationModal result={verifModal} onClose={() => setVerifModal(null)} />
      )}

      {/* Live Cracker Modal */}
      {showCrackerModal && (
        <LiveCrackerModal
          employees={data?.employees ?? []}
          isOpen={showCrackerModal}
          onClose={() => setShowCrackerModal(false)}
          onAttackComplete={load}
          onResetPassword={emp => setResetEmp(emp)}
          onNavigateToTopology={onNavigateToTopology}
          initialEmployeeId={crackerInitialEmpId}
        />
      )}

      {/* Toast */}
      {toast && (
        <div className="fixed bottom-6 left-1/2 -translate-x-1/2 z-50 bg-card border border-border rounded-xl px-5 py-3 text-sm shadow-2xl max-w-lg text-center">
          {toast}
        </div>
      )}
    </div>
  )
}

function KpiCard({ icon, label, value, color, sub }: {
  icon: React.ReactNode; label: string; value: string | number; color: string; sub?: string
}) {
  return (
    <div className="kpi-card shrink-0">
      <div className="flex items-center gap-1.5">
        <span className={color}>{icon}</span>
        <span className="text-subtext text-[10px] uppercase tracking-wider">{label}</span>
      </div>
      <span className={`text-2xl font-bold leading-none ${color}`}>{value}</span>
      {sub && <span className="text-subtext text-[10px]">{sub}</span>}
    </div>
  )
}

function Pill({ label }: { label: string }) {
  return (
    <span className="text-[8px] bg-muted/30 text-subtext border border-border px-1.5 py-0.5 rounded-full">
      {label}
    </span>
  )
}
