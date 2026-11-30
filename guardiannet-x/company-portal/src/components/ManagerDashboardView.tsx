import React, { useState } from 'react'
import type { PortalEmployee } from '../types/portal'
import {
  Users,
  Search,
  ArrowRight,
  ShieldAlert,
  Building2,
  FileText,
  Shield,
  LogOut,
  RefreshCw,
  FolderOpen,
} from 'lucide-react'
import { GeminiAdvisorPanel } from './GeminiAdvisorPanel'

interface Props {
  employees: PortalEmployee[]
  onViewEmployee: (empId: string) => void
  onSwitchRole: () => void
  onSeedDemoTeam?: () => void
  onActionSuccess?: (msg: string) => void
}

export const ManagerDashboardView: React.FC<Props> = ({
  employees,
  onViewEmployee,
  onSwitchRole,
  onSeedDemoTeam,
  onActionSuccess,
}) => {
  const [search, setSearch] = useState('')
  const [selectedDept, setSelectedDept] = useState<string>('ALL')
  const [filterFlaggedOnly, setFilterFlaggedOnly] = useState<boolean>(false)

  const filtered = employees.filter(emp => {
    const isCompromised = Boolean(
      emp.is_flagged ||
      emp.securityStatus === 'Action Required' ||
      emp.securityStatus === 'Review Recommended' ||
      emp.resetRequired
    )

    if (filterFlaggedOnly && !isCompromised) {
      return false
    }

    const q = search.toLowerCase().trim()
    const matchesSearch =
      !q ||
      emp.name.toLowerCase().includes(q) ||
      emp.id.toLowerCase().includes(q) ||
      emp.department.toLowerCase().includes(q) ||
      emp.designation.toLowerCase().includes(q)

    const matchesDept = selectedDept === 'ALL' || emp.department === selectedDept
    return matchesSearch && matchesDept
  })

  // KPI calculations
  const totalEmployees = employees.length
  const atRiskCount = employees.filter(
    e => e.securityStatus === 'Action Required' || e.securityStatus === 'Review Recommended'
  ).length
  const secureCount = employees.filter(
    e => e.securityStatus === 'Clean' || e.securityStatus === 'Verified Secure'
  ).length

  return (
    <div className="max-w-[1340px] mx-auto py-6 px-4">
      <div className="grid grid-cols-1 lg:grid-cols-[250px_1fr] gap-6 items-start">
        {/* ── Left Sidebar ────────────────────────────────────────────── */}
        <aside className="bg-[#071728] border border-[#42e4ff]/20 rounded-xl p-5 shadow-xl relative lg:sticky lg:top-20 z-10 flex flex-col gap-5">
          {/* Organization Info */}
          <div className="border-b border-[#42e4ff]/15 pb-4">
            <div className="text-[10px] font-mono uppercase text-[#85b6d3] tracking-widest mb-1">
              Organization
            </div>
            <div className="text-[16px] font-bold text-white tracking-wide">NovaCorp</div>
            <div className="text-[11px] text-[#85b6d3] mt-0.5">Engineering &amp; Operations</div>
            <span className="inline-block mt-2.5 text-[9.5px] font-mono font-bold px-2 py-0.5 rounded bg-[#ffb020]/15 text-[#ffb020] border border-[#ffb020]/30 tracking-wider">
              HASH | 13TH PROTOCOL
            </span>
          </div>

          {/* Navigation Menu */}
          <nav className="flex flex-col gap-1 text-[13px] font-mono">
            <button
              onClick={() => {
                setSelectedDept('ALL')
                setFilterFlaggedOnly(false)
              }}
              className={`flex items-center gap-2.5 px-3 py-2 rounded-lg transition-all text-left ${
                selectedDept === 'ALL' && !filterFlaggedOnly
                  ? 'bg-[#42e4ff]/15 text-[#42e4ff] border border-[#42e4ff]/30 font-bold shadow-[0_0_12px_rgba(66,228,255,0.2)]'
                  : 'text-[#85b6d3] hover:text-white hover:bg-[#0b213a]'
              }`}
              type="button"
            >
              <Users size={15} />
              <span>All Employees</span>
              <span className="ml-auto text-[10px] bg-slate-900 px-1.5 py-0.2 rounded border border-slate-800 text-slate-300">
                {totalEmployees}
              </span>
            </button>

            <button
              onClick={() => setFilterFlaggedOnly(v => !v)}
              className={`flex items-center gap-2.5 px-3 py-2 rounded-lg transition-all text-left ${
                filterFlaggedOnly
                  ? 'bg-rose-500/20 text-[#ff4d6d] border border-rose-500/40 font-bold shadow-[0_0_12px_rgba(255,77,109,0.3)]'
                  : 'text-rose-400/80 hover:text-rose-300 hover:bg-rose-950/30'
              }`}
              type="button"
            >
              <ShieldAlert size={15} />
              <span>Flagged Accounts</span>
              <span className="ml-auto text-[10px] bg-rose-950 px-1.5 py-0.2 rounded border border-rose-800 text-rose-300 font-bold">
                {atRiskCount}
              </span>
            </button>

            <button
              onClick={() => {
                setSelectedDept('Engineering')
                setFilterFlaggedOnly(false)
              }}
              className={`flex items-center gap-2.5 px-3 py-2 rounded-lg transition-all text-left ${
                selectedDept === 'Engineering' && !filterFlaggedOnly
                  ? 'bg-[#42e4ff]/15 text-[#42e4ff] border border-[#42e4ff]/30 font-bold'
                  : 'text-[#85b6d3] hover:text-white hover:bg-[#0b213a]'
              }`}
              type="button"
            >
              <Building2 size={15} />
              <span>Engineering</span>
            </button>

            <button
              onClick={() => setSelectedDept('Product & Design')}
              className={`flex items-center gap-2.5 px-3 py-2 rounded-lg transition-all text-left ${
                selectedDept === 'Product & Design'
                  ? 'bg-[#42e4ff]/15 text-[#42e4ff] border border-[#42e4ff]/30 font-bold'
                  : 'text-[#85b6d3] hover:text-white hover:bg-[#0b213a]'
              }`}
              type="button"
            >
              <FolderOpen size={15} />
              <span>Product &amp; Design</span>
            </button>

            <button
              onClick={() => setSelectedDept('Human Resources')}
              className={`flex items-center gap-2.5 px-3 py-2 rounded-lg transition-all text-left ${
                selectedDept === 'Human Resources'
                  ? 'bg-[#42e4ff]/15 text-[#42e4ff] border border-[#42e4ff]/30 font-bold'
                  : 'text-[#85b6d3] hover:text-white hover:bg-[#0b213a]'
              }`}
              type="button"
            >
              <FileText size={15} />
              <span>Human Resources</span>
            </button>
          </nav>

          {/* Seed Team CTA if provided */}
          {onSeedDemoTeam && (
            <button
              onClick={onSeedDemoTeam}
              className="mt-2 w-full py-2 px-3 rounded bg-[#42e4ff]/10 hover:bg-[#42e4ff]/20 border border-[#42e4ff]/30 text-[#42e4ff] text-[11px] font-mono font-bold flex items-center justify-center gap-1.5 transition-all"
              type="button"
            >
              <RefreshCw size={12} />
              <span>Reset Demo Roster</span>
            </button>
          )}

          {/* Switch Role Button */}
          <div className="pt-3 border-t border-[#42e4ff]/15 mt-auto">
            <button
              onClick={onSwitchRole}
              className="w-full flex items-center justify-center gap-2 text-[#85b6d3] hover:text-[#42e4ff] font-mono text-[11px] py-2 transition-colors cursor-pointer"
              type="button"
            >
              <LogOut size={13} />
              <span>Switch Role Access</span>
            </button>
          </div>
        </aside>

        {/* ── Main Directory Section ──────────────────────────────────── */}
        <section className="flex flex-col gap-5">
          {/* KPI Strip */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3.5">
            <div className="bg-[#071728] border border-[#42e4ff]/20 rounded-xl p-4 shadow-md flex items-center justify-between">
              <div>
                <div className="text-[10px] font-mono uppercase text-[#85b6d3] tracking-wider">
                  Total Team Members
                </div>
                <div className="text-[22px] font-extrabold text-white font-mono mt-0.5">
                  {totalEmployees}
                </div>
              </div>
              <div className="w-9 h-9 rounded-lg bg-[#42e4ff]/10 border border-[#42e4ff]/30 flex items-center justify-center text-[#42e4ff]">
                <Users size={18} />
              </div>
            </div>

            <div className="bg-[#071728] border border-[#ff4d6d]/30 rounded-xl p-4 shadow-md flex items-center justify-between">
              <div>
                <div className="text-[10px] font-mono uppercase text-[#ff4d6d] tracking-wider">
                  At Risk / Leaked Credentials
                </div>
                <div className="text-[22px] font-extrabold text-[#ff4d6d] font-mono mt-0.5">
                  {atRiskCount}
                </div>
              </div>
              <div className="w-9 h-9 rounded-lg bg-[#ff4d6d]/10 border border-[#ff4d6d]/30 flex items-center justify-center text-[#ff4d6d]">
                <ShieldAlert size={18} />
              </div>
            </div>

            <div className="bg-[#071728] border border-[#00f090]/30 rounded-xl p-4 shadow-md flex items-center justify-between">
              <div>
                <div className="text-[10px] font-mono uppercase text-[#00f090] tracking-wider">
                  Verified Compliant
                </div>
                <div className="text-[22px] font-extrabold text-[#00f090] font-mono mt-0.5">
                  {secureCount}
                </div>
              </div>
              <div className="w-9 h-9 rounded-lg bg-[#00f090]/10 border border-[#00f090]/30 flex items-center justify-center text-[#00f090]">
                <Shield size={18} />
              </div>
            </div>
          </div>

          {/* ── Gemini AI Security Advisor Briefing & Action Playbook ── */}
          <GeminiAdvisorPanel
            onViewEmployee={onViewEmployee}
            onActionSuccess={onActionSuccess}
          />

          {/* Directory Card */}
          <div className="bg-[#071728] border border-[#42e4ff]/20 rounded-xl p-5 shadow-xl">
            {/* Card Header & Search */}
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#42e4ff]/15 pb-4 mb-4">
              <div>
                <h2 className="text-[17px] font-bold text-white flex items-center gap-2">
                  <Users size={18} className="text-[#42e4ff]" />
                  <span>Employee Directory</span>
                </h2>
                <div className="text-[11.5px] text-[#85b6d3] mt-0.5">
                  Manage operational members and their active credential audits
                </div>
              </div>

              {/* Filter Toggles & Search Box */}
              <div className="flex flex-wrap items-center gap-2.5 w-full sm:w-auto">
                <div className="flex items-center rounded-lg bg-[#030a15] border border-[#42e4ff]/25 p-0.5 text-[11px] font-mono">
                  <button
                    onClick={() => setFilterFlaggedOnly(false)}
                    className={`px-3 py-1 rounded transition-colors ${!filterFlaggedOnly ? 'bg-[#42e4ff]/20 text-[#42e4ff] font-bold shadow-[0_0_8px_rgba(66,228,255,0.2)]' : 'text-[#85b6d3] hover:text-white'}`}
                  >
                    All ({totalEmployees})
                  </button>
                  <button
                    onClick={() => setFilterFlaggedOnly(true)}
                    className={`px-3 py-1 rounded transition-colors flex items-center gap-1.5 ${filterFlaggedOnly ? 'bg-rose-500/30 text-rose-300 font-bold border border-rose-500/40 shadow-[0_0_10px_rgba(255,77,109,0.3)]' : 'text-rose-400 hover:text-rose-200'}`}
                  >
                    <span>Flagged Only</span>
                    <span className="bg-rose-500/30 text-rose-300 px-1 rounded text-[9px] font-bold">{atRiskCount}</span>
                  </button>
                </div>

                <div className="relative w-full sm:w-[220px]">
                  <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#85b6d3]" />
                  <input
                    type="text"
                    value={search}
                    onChange={e => setSearch(e.target.value)}
                    placeholder="Search by name, ID..."
                    className="w-full bg-[#030a15]/80 border border-[#42e4ff]/25 rounded-md pl-9 pr-3 py-1 text-[12px] text-white focus:outline-none focus:border-[#42e4ff] focus:ring-1 focus:ring-[#42e4ff]/40 font-mono transition-all"
                  />
                </div>
              </div>
            </div>

            {/* Employee Table */}
            <div className="overflow-x-auto">
              <table className="w-full text-left font-mono text-[12px] border-collapse">
                <thead>
                  <tr className="border-b border-[#42e4ff]/15 text-[10px] text-[#85b6d3] uppercase tracking-wider">
                    <th className="pb-3 pl-2">Employee</th>
                    <th className="pb-3">ID Code</th>
                    <th className="pb-3">Designation</th>
                    <th className="pb-3">Security Status</th>
                    <th className="pb-3 text-right pr-2">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {filtered.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="py-8 text-center text-slate-500 italic">
                        No employees found matching &quot;{search}&quot;.
                      </td>
                    </tr>
                  ) : (
                    filtered.map(emp => {
                      const isDanger = emp.securityStatus === 'Action Required'
                      const isWarning = emp.securityStatus === 'Review Recommended'
                      const isEnforced = emp.securityStatus === 'Session Revoked / Policy Enforced'

                      const initials = emp.name
                        .split(' ')
                        .map(n => n[0])
                        .join('')
                        .toUpperCase()

                      return (
                        <tr
                          key={emp.id}
                          onClick={() => onViewEmployee(emp.id)}
                          className="hover:bg-[#42e4ff]/5 cursor-pointer transition-colors"
                        >
                          <td className="py-3 pl-2">
                            <div className="flex items-center gap-3">
                              <div className="w-8 h-8 rounded-lg bg-[#0b213a] border border-[#42e4ff]/25 flex items-center justify-center font-bold text-[#42e4ff] text-[11px] shrink-0">
                                {initials}
                              </div>
                              <div>
                                <div className="font-bold text-white flex items-center gap-2">
                                  <span>{emp.name}</span>
                                  {Boolean(emp.is_flagged || isDanger) && (
                                    <span className="text-[8.5px] px-1.5 py-0.2 rounded bg-rose-500/25 text-[#ff4d6d] border border-rose-500/50 font-bold uppercase tracking-wider animate-pulse">
                                      FLAGGED
                                    </span>
                                  )}
                                </div>
                                <div className="text-[10px] text-[#85b6d3] font-normal flex items-center gap-1.5 flex-wrap">
                                  <span>{emp.department}</span>
                                  {emp.is_flagged && emp.flag_reason && (
                                    <span className="text-rose-400 font-mono text-[9px]">
                                      • {emp.flag_reason}
                                    </span>
                                  )}
                                </div>
                              </div>
                            </div>
                          </td>

                          <td className="py-3">
                            <span className="text-[#42e4ff] font-bold">{emp.id}</span>
                          </td>

                          <td className="py-3 text-[#cce3f3]">{emp.designation}</td>

                          <td className="py-3">
                            <span
                              className={`px-2 py-0.5 rounded-full text-[9.5px] font-bold tracking-wider inline-flex items-center gap-1.5 uppercase ${
                                isDanger
                                  ? 'bg-[#ff4d6d]/15 border border-[#ff4d6d]/40 text-[#ff4d6d]'
                                  : isWarning
                                  ? 'bg-[#ffb020]/15 border border-[#ffb020]/40 text-[#ffb020]'
                                  : isEnforced
                                  ? 'bg-[#ffb020]/15 border border-[#ffb020]/40 text-[#ffb020]'
                                  : 'bg-[#00f090]/15 border border-[#00f090]/40 text-[#00f090]'
                              }`}
                            >
                              <span className="w-1.5 h-1.5 rounded-full bg-currentColor" />
                              <span>{emp.securityStatus}</span>
                            </span>
                          </td>

                          <td className="py-3 text-right pr-2">
                            <button
                              onClick={e => {
                                e.stopPropagation()
                                onViewEmployee(emp.id)
                              }}
                              className="px-2.5 py-1 rounded bg-[#42e4ff]/10 hover:bg-[#42e4ff]/25 border border-[#42e4ff]/30 text-[#eaf8ff] text-[10.5px] font-bold transition-all inline-flex items-center gap-1.5"
                              type="button"
                            >
                              <span>View Details</span>
                              <ArrowRight size={11} />
                            </button>
                          </td>
                        </tr>
                      )
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </section>
      </div>
    </div>
  )
}
