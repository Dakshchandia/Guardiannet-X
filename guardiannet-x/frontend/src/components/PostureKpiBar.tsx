import type { WarRoomKPIs } from '../types/guardiannet'
import type { PostureKpis } from '../types/api'

interface Props {
  kpis?: PostureKpis | null
  warRoomKpis?: WarRoomKPIs | null
  loading?: boolean
}

export default function PostureKpiBar({ kpis, warRoomKpis, loading }: Props) {
  // Derive metrics gracefully from live props or defaults
  const criticalPaths = warRoomKpis?.criticalAttackPaths ?? (kpis?.active_paths_count ?? 2)
  const pathDetail = warRoomKpis?.criticalPathDetail ?? 'exposed-web → critical-db (3 hops)'

  const weakCreds = warRoomKpis?.weakCredentialsCracked ?? 3
  const totalCreds = warRoomKpis?.weakCredentialsTotal ?? 5
  const credsDetail = warRoomKpis?.weakCredentialsDetail ?? '2 cracked via profile OSINT (bcrypt)'

  const exposedDocs = warRoomKpis?.exposedDocsCount ?? 4
  const docsDetail = warRoomKpis?.exposedDocsDetail ?? 'bank_stmt.pdf, payroll.xlsx, .env'

  const rawScore = warRoomKpis?.compositeRiskScore ?? (kpis?.max_path_risk ? Math.round(kpis.max_path_risk) : 84)
  const compositeRisk = Math.min(100, Math.max(0, rawScore))
  const isCritical = compositeRisk >= 80

  if (loading && !kpis && !warRoomKpis) {
    return (
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 w-full">
        {Array.from({ length: 4 }).map((_, i) => (
          <div key={i} className="bg-[#091122]/90 border border-slate-800 rounded-lg p-3 animate-pulse h-24" />
        ))}
      </div>
    )
  }

  return (
    <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 w-full">
      {/* KPI 1: Critical Attack Paths */}
      <div className="relative bg-[#091122]/90 border border-slate-800 rounded-lg p-3 flex flex-col justify-between overflow-hidden shadow-[0_4px_20px_rgba(0,0,0,0.5)] backdrop-blur-md group hover:border-rose-500/40 transition-colors">
        <div className="absolute top-0 left-0 right-0 h-[2px] bg-gradient-to-r from-rose-500 via-rose-400 to-transparent" />
        <div className="flex items-center justify-between">
          <span className="font-mono text-[10px] text-slate-400 font-semibold tracking-wider uppercase">
            CRITICAL ATTACK PATHS
          </span>
          <span className="material-symbols-outlined text-[15px] text-rose-400">alt_route</span>
        </div>
        <div className="my-1.5 flex items-baseline justify-between">
          <div className="flex items-baseline gap-2">
            <span className="font-mono text-[26px] font-black text-rose-400 tracking-tight drop-shadow-[0_0_10px_rgba(251,113,133,0.4)]">
              {String(criticalPaths).padStart(2, '0')}
            </span>
            <span className="px-1.5 py-0.5 rounded bg-rose-500/15 border border-rose-500/30 text-rose-300 font-mono text-[9px] uppercase tracking-wider font-bold">
              Active Vector
            </span>
          </div>
          <div className="w-2 h-2 rounded-full bg-rose-500 animate-ping" />
        </div>
        <div className="flex items-center gap-1.5 pt-1 border-t border-slate-800/80">
          <span className="h-1.5 w-1.5 rounded-full bg-rose-400 shrink-0" />
          <span className="font-mono text-[10px] text-slate-300 truncate">{pathDetail}</span>
        </div>
      </div>

      {/* KPI 2: Weak / OSINT Credentials */}
      <div className="relative bg-[#091122]/90 border border-slate-800 rounded-lg p-3 flex flex-col justify-between overflow-hidden shadow-[0_4px_20px_rgba(0,0,0,0.5)] backdrop-blur-md group hover:border-amber-500/40 transition-colors">
        <div className="absolute top-0 left-0 right-0 h-[2px] bg-gradient-to-r from-amber-400 via-amber-500 to-transparent" />
        <div className="flex items-center justify-between">
          <span className="font-mono text-[10px] text-slate-400 font-semibold tracking-wider uppercase">
            WEAK / OSINT CREDENTIALS
          </span>
          <span className="material-symbols-outlined text-[15px] text-amber-400">key_visualizer</span>
        </div>
        <div className="my-1.5 flex items-baseline justify-between">
          <div className="flex items-baseline gap-2">
            <span className="font-mono text-[26px] font-black text-amber-300 tracking-tight drop-shadow-[0_0_10px_rgba(251,191,36,0.35)]">
              {String(weakCreds).padStart(2, '0')}{' '}
              <span className="text-slate-500 text-[16px] font-normal">/ {String(totalCreds).padStart(2, '0')}</span>
            </span>
            <span className="px-1.5 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 text-amber-300 font-mono text-[9px] uppercase tracking-wider font-bold">
              High Risk
            </span>
          </div>
          <span className="material-symbols-outlined text-[14px] text-amber-400">warning</span>
        </div>
        <div className="flex items-center gap-1.5 pt-1 border-t border-slate-800/80">
          <span className="h-1.5 w-1.5 rounded-full bg-amber-400 shrink-0" />
          <span className="font-mono text-[10px] text-slate-300 truncate">{credsDetail}</span>
        </div>
      </div>

      {/* KPI 3: Exposed Sensitive Docs */}
      <div className="relative bg-[#091122]/90 border border-slate-800 rounded-lg p-3 flex flex-col justify-between overflow-hidden shadow-[0_4px_20px_rgba(0,0,0,0.5)] backdrop-blur-md group hover:border-rose-500/40 transition-colors">
        <div className="absolute top-0 left-0 right-0 h-[2px] bg-gradient-to-r from-rose-500 via-rose-400 to-transparent" />
        <div className="flex items-center justify-between">
          <span className="font-mono text-[10px] text-slate-400 font-semibold tracking-wider uppercase">
            EXPOSED SENSITIVE DOCS
          </span>
          <span className="material-symbols-outlined text-[15px] text-rose-400">find_in_page</span>
        </div>
        <div className="my-1.5 flex items-baseline justify-between">
          <div className="flex items-baseline gap-2">
            <span className="font-mono text-[26px] font-black text-rose-400 tracking-tight drop-shadow-[0_0_10px_rgba(251,113,133,0.4)]">
              {String(exposedDocs).padStart(2, '0')}
            </span>
            <span className="px-1.5 py-0.5 rounded bg-rose-500/15 border border-rose-500/30 text-rose-300 font-mono text-[9px] uppercase tracking-wider font-bold">
              Confidential
            </span>
          </div>
          <span className="material-symbols-outlined text-[14px] text-rose-400">lock_open</span>
        </div>
        <div className="flex items-center gap-1.5 pt-1 border-t border-slate-800/80">
          <span className="h-1.5 w-1.5 rounded-full bg-rose-400 shrink-0" />
          <span className="font-mono text-[10px] text-slate-300 truncate">{docsDetail}</span>
        </div>
      </div>

      {/* KPI 4: Composite Risk Score */}
      <div className="relative bg-[#091122]/90 border border-slate-800 rounded-lg p-3 flex flex-col justify-between overflow-hidden shadow-[0_4px_20px_rgba(0,0,0,0.5)] backdrop-blur-md group hover:border-cyan-500/40 transition-colors">
        <div className="absolute top-0 left-0 right-0 h-[2px] bg-gradient-to-r from-cyan-400 via-amber-400 to-rose-500" />
        <div className="flex items-center justify-between">
          <span className="font-mono text-[10px] text-slate-400 font-semibold tracking-wider uppercase">
            COMPOSITE RISK SCORE
          </span>
          <span
            className={`px-1.5 py-0.5 rounded font-mono text-[9px] font-extrabold tracking-widest uppercase ${
              isCritical
                ? 'bg-rose-500 text-black shadow-[0_0_8px_rgba(251,113,133,0.6)]'
                : 'bg-amber-500 text-black shadow-[0_0_8px_rgba(251,191,36,0.5)]'
            }`}
          >
            {isCritical ? 'CRITICAL' : 'ELEVATED'}
          </span>
        </div>
        <div className="my-1.5 flex items-baseline justify-between">
          <span className="font-mono text-[26px] font-black text-white tracking-tight">
            {compositeRisk} <span className="text-slate-500 text-[16px] font-normal">/ 100</span>
          </span>
          {/* Glowing Segmented Threat Level Bar */}
          <div className="flex items-center gap-1">
            <span className="h-3.5 w-1.5 rounded-xs bg-cyan-400 shadow-[0_0_6px_rgba(34,211,238,0.5)]" />
            <span className="h-4.5 w-1.5 rounded-xs bg-cyan-400 shadow-[0_0_6px_rgba(34,211,238,0.5)]" />
            <span className="h-5.5 w-1.5 rounded-xs bg-amber-400 shadow-[0_0_6px_rgba(251,191,36,0.5)]" />
            <span
              className={`h-6 w-1.5 rounded-xs ${
                isCritical
                  ? 'bg-rose-500 shadow-[0_0_8px_rgba(251,113,133,0.7)] animate-pulse'
                  : 'bg-slate-800'
              }`}
            />
            <span className="h-4 w-1.5 rounded-xs bg-slate-800" />
          </div>
        </div>
        {/* Continuous Gradient Progress Bar */}
        <div className="w-full bg-slate-800/80 rounded-full h-1.5 overflow-hidden">
          <div
            className="bg-gradient-to-r from-cyan-400 via-amber-400 to-rose-500 h-full rounded-full transition-all duration-500"
            style={{ width: `${compositeRisk}%` }}
          />
        </div>
      </div>
    </section>
  )
}
