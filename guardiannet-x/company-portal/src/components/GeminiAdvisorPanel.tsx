import React, { useEffect, useState } from 'react'
import {
  Sparkles,
  ShieldAlert,
  Lock,
  RefreshCw,
  FileWarning,
  CheckCircle2,
  ArrowRight,
  Zap,
  AlertTriangle,
} from 'lucide-react'
import { getAiSuggestions, executeAiAction } from '../apiClient'
import type { OrgAiSuggestionsResponse, AiPriorityAction } from '../types'

interface Props {
  onViewEmployee?: (empId: string) => void
  onActionSuccess?: (message: string) => void
}

export const GeminiAdvisorPanel: React.FC<Props> = ({
  onViewEmployee,
  onActionSuccess,
}) => {
  const [data, setData] = useState<OrgAiSuggestionsResponse | null>(null)
  const [loading, setLoading] = useState<boolean>(true)
  const [refreshing, setRefreshing] = useState<boolean>(false)
  const [actionInProgress, setActionInProgress] = useState<string | null>(null)
  const [actionDone, setActionDone] = useState<{ [key: string]: boolean }>({})
  const [statusMessage, setStatusMessage] = useState<string | null>(null)

  const fetchSuggestions = async (isManualRefresh = false) => {
    if (isManualRefresh) setRefreshing(true)
    try {
      const resp = await getAiSuggestions()
      if (resp && resp.executive_summary) {
        setData(resp)
      }
    } catch (err: any) {
      console.warn('Could not fetch AI suggestions:', err)
    } finally {
      setLoading(false)
      setRefreshing(false)
    }
  }

  useEffect(() => {
    fetchSuggestions()
  }, [])

  const handleExecuteAction = async (action: AiPriorityAction) => {
    setActionInProgress(action.id)
    setStatusMessage(null)
    try {
      const res = await executeAiAction(
        action.recommended_action_type,
        undefined,
        `Manager one-click action via Gemini AI Advisor: ${action.title}`
      )
      setActionDone(prev => ({ ...prev, [action.id]: true }))
      const msg = res.message || `Action executed: ${action.title} on ${res.affected_count} records.`
      setStatusMessage(msg)
      if (onActionSuccess) onActionSuccess(msg)
      // Refresh AI analysis to reflect updated DB state
      await fetchSuggestions()
    } catch (err: any) {
      setStatusMessage(`Action failed: ${err.message || 'Unknown error'}`)
    } finally {
      setActionInProgress(null)
    }
  }

  if (loading && !data) {
    return (
      <div className="bg-[#071728] border border-[#42e4ff]/20 rounded-xl p-6 shadow-xl flex items-center justify-center gap-3 font-mono text-[13px] text-[#42e4ff]">
        <RefreshCw size={18} className="animate-spin text-[#42e4ff]" />
        <span>Correlating Live Audit Telemetry with Gemini AI Advisor...</span>
      </div>
    )
  }

  if (!data) return null

  const getSeverityStyle = (sev: string) => {
    switch (sev) {
      case 'CRITICAL':
        return {
          border: 'border-[#ff4d6d]/40',
          bg: 'bg-[#ff4d6d]/10',
          text: 'text-[#ff4d6d]',
          badge: 'bg-[#ff4d6d]/20 text-[#ff4d6d] border-[#ff4d6d]/40',
        }
      case 'HIGH':
        return {
          border: 'border-[#ffb020]/40',
          bg: 'bg-[#ffb020]/10',
          text: 'text-[#ffb020]',
          badge: 'bg-[#ffb020]/20 text-[#ffb020] border-[#ffb020]/40',
        }
      default:
        return {
          border: 'border-[#42e4ff]/40',
          bg: 'bg-[#42e4ff]/10',
          text: 'text-[#42e4ff]',
          badge: 'bg-[#42e4ff]/20 text-[#42e4ff] border-[#42e4ff]/40',
        }
    }
  }

  const getActionIcon = (actionType: string) => {
    switch (actionType) {
      case 'FORCE_PASSWORD_RESET':
        return <Lock size={14} className="shrink-0" />
      case 'AUDIT_EXPOSED_DOCS':
      case 'QUARANTINE_DOCS':
        return <FileWarning size={14} className="shrink-0" />
      default:
        return <Zap size={14} className="shrink-0" />
    }
  }

  return (
    <div className="bg-[#071728] border border-[#42e4ff]/30 rounded-xl p-5 shadow-2xl flex flex-col gap-5 relative overflow-hidden">
      {/* Decorative cyber gradient glow */}
      <div className="absolute top-0 right-0 w-80 h-40 bg-gradient-to-bl from-[#42e4ff]/10 via-[#00f090]/5 to-transparent pointer-events-none" />

      {/* ── Top Header Strip ────────────────────────────────────────── */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#42e4ff]/15 pb-4">
        <div className="flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-lg bg-[#42e4ff]/15 border border-[#42e4ff]/40 flex items-center justify-center text-[#42e4ff] shadow-[0_0_12px_rgba(66,228,255,0.3)]">
            <Sparkles size={18} />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h2 className="text-[16px] font-bold text-white tracking-wide flex items-center gap-1.5">
                <span>Gemini AI Security Advisor</span>
              </h2>
              <span className="text-[9.5px] font-mono px-2 py-0.5 rounded-full bg-[#00f090]/15 text-[#00f090] border border-[#00f090]/30 font-bold uppercase tracking-wider flex items-center gap-1">
                <span className="w-1.5 h-1.5 rounded-full bg-[#00f090] animate-ping" />
                <span>Live Telemetry Correlated</span>
              </span>
            </div>
            <p className="text-[11px] text-[#85b6d3] mt-0.5">
              Automated SOC intelligence synthesizing PostgreSQL audit logs, HIBP exposure, and exposed vault documents
            </p>
          </div>
        </div>

        {/* Right Action & Source info */}
        <div className="flex items-center gap-2.5">
          <div className="text-right hidden sm:block">
            <div className="text-[9.5px] font-mono text-[#85b6d3] uppercase">Model Engine</div>
            <div className="text-[11px] font-mono text-[#42e4ff] font-semibold">
              {data.source === 'gemini_2_5_flash'
                ? 'Gemini 2.5 Flash'
                : 'Telemetry-Grounded Fallback'}
            </div>
          </div>
          <button
            onClick={() => fetchSuggestions(true)}
            disabled={refreshing}
            className="px-3 py-1.5 rounded-lg bg-[#42e4ff]/10 hover:bg-[#42e4ff]/20 border border-[#42e4ff]/30 text-[#eaf8ff] font-mono text-[11px] font-bold flex items-center gap-1.5 transition-all disabled:opacity-50 cursor-pointer"
            type="button"
          >
            <RefreshCw size={12} className={refreshing ? 'animate-spin text-[#42e4ff]' : 'text-[#42e4ff]'} />
            <span>{refreshing ? 'Analyzing...' : 'Re-Analyze'}</span>
          </button>
        </div>
      </div>

      {/* ── Executive Briefing Card ──────────────────────────────────── */}
      <div className="bg-[#030a15]/80 border border-[#42e4ff]/20 rounded-xl p-4 flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
        <div className="flex items-start gap-3">
          <div className="w-9 h-9 rounded-lg bg-[#ffb020]/10 border border-[#ffb020]/30 flex items-center justify-center text-[#ffb020] shrink-0 mt-0.5">
            <AlertTriangle size={18} />
          </div>
          <div>
            <div className="text-[10px] font-mono uppercase text-[#ffb020] tracking-widest font-bold">
              Executive Posture Briefing
            </div>
            <p className="text-[12.5px] text-[#eaf8ff] leading-relaxed mt-1">
              {data.executive_summary}
            </p>
          </div>
        </div>

        {/* Quick KPI pills */}
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div className="px-3 py-1.5 rounded-lg bg-[#ff4d6d]/10 border border-[#ff4d6d]/30 font-mono text-center">
            <div className="text-[9px] uppercase text-[#ff4d6d]">Flagged Accounts</div>
            <div className="text-[14px] font-extrabold text-[#ff4d6d]">
              {data.flagged_count ?? (data as any).live_telemetry_summary?.flagged_count ?? 0} /{' '}
              {data.total_employees ?? (data as any).live_telemetry_summary?.total_employees ?? 0}
            </div>
          </div>
          <div className="px-3 py-1.5 rounded-lg bg-[#ffb020]/10 border border-[#ffb020]/30 font-mono text-center">
            <div className="text-[9px] uppercase text-[#ffb020]">Exposed Documents</div>
            <div className="text-[14px] font-extrabold text-[#ffb020]">
              {data.exposed_documents_count ?? (data as any).live_telemetry_summary?.exposed_docs_count ?? 0} Files
            </div>
          </div>
          <div className="px-3 py-1.5 rounded-lg bg-[#42e4ff]/10 border border-[#42e4ff]/30 font-mono text-center">
            <div className="text-[9px] uppercase text-[#42e4ff]">Key Department</div>
            <div className="text-[14px] font-extrabold text-white">
              {data.top_department ?? (data as any).live_telemetry_summary?.top_risk_department ?? 'Engineering'}
            </div>
          </div>
        </div>
      </div>

      {/* Status / Success Banner */}
      {statusMessage && (
        <div className="p-3 rounded-lg bg-[#00f090]/15 border border-[#00f090]/40 text-[#00f090] text-[12px] font-mono flex items-center gap-2 animate-fadeIn">
          <CheckCircle2 size={16} className="shrink-0" />
          <span>{statusMessage}</span>
        </div>
      )}

      {/* ── Priority Action Cards ────────────────────────────────────── */}
      <div>
        <div className="text-[11px] font-mono uppercase text-[#85b6d3] tracking-wider mb-2.5 flex items-center justify-between">
          <span>Priority Remediation Playbook ({data.priority_actions.length} Actionable Items)</span>
          <span className="text-[10px] text-[#42e4ff]">One-Click Execution Enabled</span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
          {data.priority_actions.map(action => {
            const style = getSeverityStyle(action.severity)
            const isActing = actionInProgress === action.id
            const isExecuted = actionDone[action.id]

            return (
              <div
                key={action.id}
                className={`bg-[#030a15]/90 border ${style.border} rounded-xl p-4 flex flex-col justify-between gap-3 shadow-lg hover:border-[#42e4ff]/50 transition-all`}
              >
                <div className="flex flex-col gap-2">
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className={`text-[9.5px] font-mono font-extrabold px-2 py-0.5 rounded border uppercase tracking-wider ${style.badge}`}
                    >
                      {action.severity} SEVERITY
                    </span>
                    <span className="text-[10px] font-mono text-[#85b6d3]">
                      Affected: <strong className="text-white">{action.affected_count}</strong>
                    </span>
                  </div>

                  <h3 className="text-[13.5px] font-bold text-white leading-snug">
                    {action.title}
                  </h3>

                  <p className="text-[11.5px] text-[#85b6d3] leading-relaxed line-clamp-3">
                    {action.impact_explanation}
                  </p>
                </div>

                {/* Execution CTA Button */}
                <button
                  onClick={() => handleExecuteAction(action)}
                  disabled={isActing || isExecuted}
                  className={`w-full py-2 px-3 rounded-lg font-mono text-[11px] font-bold flex items-center justify-center gap-2 transition-all cursor-pointer shadow-md ${
                    isExecuted
                      ? 'bg-[#00f090]/20 border border-[#00f090]/40 text-[#00f090] cursor-default'
                      : isActing
                      ? 'bg-[#42e4ff]/20 border border-[#42e4ff]/40 text-[#42e4ff] animate-pulse cursor-wait'
                      : 'bg-[#42e4ff]/15 hover:bg-[#42e4ff]/30 border border-[#42e4ff]/40 text-[#eaf8ff] hover:text-white active:scale-95'
                  }`}
                  type="button"
                >
                  {isExecuted ? (
                    <>
                      <CheckCircle2 size={13} className="text-[#00f090]" />
                      <span>Action Applied</span>
                    </>
                  ) : isActing ? (
                    <>
                      <RefreshCw size={13} className="animate-spin text-[#42e4ff]" />
                      <span>Executing...</span>
                    </>
                  ) : (
                    <>
                      {getActionIcon(action.recommended_action_type)}
                      <span>{action.action_label || 'Execute Recommendation'}</span>
                    </>
                  )}
                </button>
              </div>
            )
          })}
        </div>
      </div>

      {/* ── Highest Risk Identities Section ──────────────────────────── */}
      {data.highest_risk_employees && data.highest_risk_employees.length > 0 && (
        <div className="border-t border-[#42e4ff]/15 pt-3.5">
          <div className="text-[11px] font-mono uppercase text-[#ff4d6d] tracking-wider mb-2.5 flex items-center gap-2">
            <ShieldAlert size={14} className="text-[#ff4d6d]" />
            <span>Highest Risk Identities Identified by Gemini AI</span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
            {data.highest_risk_employees.map(emp => (
              <div
                key={emp.username}
                className="bg-[#030a15]/60 border border-[#ff4d6d]/25 rounded-lg p-3 flex flex-col justify-between gap-2"
              >
                <div>
                  <div className="flex items-center justify-between gap-1.5">
                    <span className="text-[12.5px] font-bold text-white font-mono">
                      @{emp.username}
                    </span>
                    <span className="text-[10px] font-mono text-[#ff4d6d] font-bold">
                      Risk: {Math.round(emp.risk_score)}/100
                    </span>
                  </div>
                  <div className="text-[10.5px] text-[#85b6d3] mt-0.5">
                    {emp.name} &bull; {emp.department}
                  </div>
                  <p className="text-[11px] text-[#eaf8ff]/80 mt-1 leading-snug line-clamp-2">
                    {emp.rationale}
                  </p>
                </div>

                {onViewEmployee && (
                  <button
                    onClick={() => onViewEmployee(emp.username)}
                    className="text-[10.5px] font-mono text-[#42e4ff] hover:text-white flex items-center gap-1 mt-1 transition-colors self-start cursor-pointer"
                    type="button"
                  >
                    <span>Inspect Security Dossier</span>
                    <ArrowRight size={11} />
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
