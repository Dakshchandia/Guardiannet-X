import { useState } from 'react'
import {
  Brain, ChevronDown, ChevronUp, Terminal, Shield,
  Loader2, X, AlertTriangle, Copy, CheckCircle,
} from 'lucide-react'
import { remediateAndVerify } from '../api/client'
import DataLeakageCard from './DataLeakageCard'
import type {
  AttackPathOut, VerificationReportOut, ActionType, RemediationPlaybook,
  DataLeakageSummary,
} from '../types/api'

const PRIORITY_COLORS: Record<string, string> = {
  P1_CRITICAL: 'text-crimson',
  P2_HIGH:     'text-orange-400',
  P3_MEDIUM:   'text-amber',
}

interface Props {
  path:        AttackPathOut | null
  scanId:      string | null
  leakage:     DataLeakageSummary | null
  onVerified:  (r: VerificationReportOut) => void
  onClose:     () => void
}

export default function AiRemediationDrawer({ path, scanId, leakage, onVerified, onClose }: Props) {
  const [expandedKill, setExpandedKill] = useState(false)
  // Track which action is in-flight and any per-action errors
  const [applyingId,   setApplyingId]   = useState<string | null>(null)
  const [actionErrors, setActionErrors] = useState<Record<string, string>>({})
  const [copiedId,     setCopiedId]     = useState<string | null>(null)

  if (!path) return null

  async function applyFix(action: RemediationPlaybook) {
    if (!scanId || !path || applyingId) return
    setApplyingId(action.action_id)
    setActionErrors(prev => {
      const next = { ...prev }
      delete next[action.action_id]
      return next
    })
    try {
      const report = await remediateAndVerify({
        scan_id:     scanId,
        path_id:     path.id,
        action_type: action.lab_action_type as ActionType,
      })
      onVerified(report)
    } catch (e: any) {
      const msg = (e as any).userMessage ?? e?.message ?? 'Remediation failed'
      setActionErrors(prev => ({ ...prev, [action.action_id]: msg }))
    } finally {
      setApplyingId(null)
    }
  }

  function copyCmd(id: string, cmd: string) {
    navigator.clipboard.writeText(cmd).catch(() => {})
    setCopiedId(id)
    setTimeout(() => setCopiedId(null), 2000)
  }

  const killChain    = path.ai_kill_chain    ?? []
  const remediations = path.ai_remediations  ?? []
  const isBlocked    = path.status === 'BLOCKED'

  return (
    <aside className="w-96 bg-card border-l border-border flex flex-col overflow-hidden shrink-0">
      {/* Header */}
      <div className="flex items-center justify-between px-4 py-3 border-b border-border shrink-0 bg-muted/10">
        <div className="flex items-center gap-2">
          <Brain className="text-cyan" size={18} />
          <span className="font-bold text-sm">AI Predictive Analyst</span>
        </div>
        <button
          onClick={onClose}
          className="text-subtext hover:text-white transition-colors"
          title="Close drawer"
        >
          <X size={15} />
        </button>
      </div>

      <div className="flex-1 overflow-y-auto p-4 flex flex-col gap-4">
        {/* Path summary badge */}
        <div className="bg-muted/20 border border-border rounded-xl p-3">
          <div className="flex items-center justify-between mb-1">
            <span className="text-[10px] text-subtext uppercase tracking-wider">
              Attack Path #{path.rank}
            </span>
            <span
              className={`text-[10px] font-bold px-1.5 py-0.5 rounded-full ${
                isBlocked
                  ? 'bg-emerald/20 text-emerald'
                  : 'bg-crimson/20 text-crimson animate-pulse'
              }`}
            >
              {path.status}
            </span>
          </div>
          <p className="text-xs text-subtext truncate">{path.hop_hostnames.join(' → ')}</p>
          <div className="flex items-center gap-3 mt-1">
            <span className="text-[10px] text-subtext">Risk</span>
            <span className="font-bold text-crimson">{path.risk_score.toFixed(1)}/100</span>
            <span className="text-[10px] text-subtext">{path.hop_asset_ids.length} hops</span>
          </div>
        </div>

        {/* Executive summary */}
        {path.ai_narrative ? (
          <div className="bg-muted/20 border border-border rounded-xl p-3">
            <p className="text-[10px] text-subtext uppercase tracking-wider mb-2 flex items-center gap-1">
              <Brain size={11} /> Executive Summary
            </p>
            <p className="text-xs text-slate-300 leading-relaxed">{path.ai_narrative}</p>
            {path.ai_likelihood_rationale && (
              <p className="text-[10px] text-subtext mt-2 italic border-t border-border/50 pt-2">
                {path.ai_likelihood_rationale}
              </p>
            )}
          </div>
        ) : (
          <div className="bg-amber/10 border border-amber/30 rounded-xl p-3 text-xs text-amber flex gap-2">
            <AlertTriangle size={14} className="shrink-0 mt-0.5" />
            <span>
              AI analysis pending - ensure <code className="font-mono">GEMINI_API_KEY</code> is set
              and re-run the scan.
            </span>
          </div>
        )}

        {/* Kill chain (collapsible) */}
        {killChain.length > 0 && (
          <div className="bg-muted/20 border border-border rounded-xl overflow-hidden">
            <button
              className="w-full flex items-center justify-between px-3 py-2 text-xs font-bold hover:bg-muted/30 transition-colors"
              onClick={() => setExpandedKill(v => !v)}
            >
              <span className="flex items-center gap-1.5">
                <Terminal size={12} className="text-crimson" />
                Kill Chain ({killChain.length} steps)
              </span>
              {expandedKill ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
            </button>

            {expandedKill && (
              <div className="px-3 pb-3 flex flex-col gap-3">
                {killChain.map((step: any) => (
                  <div key={step.step_number} className="border-l-2 border-crimson/40 pl-2">
                    <div className="flex items-center gap-1.5 mb-0.5">
                      <span className="text-crimson text-[10px] font-bold">
                        Step {step.step_number}
                      </span>
                      <span className="text-subtext text-[10px]">
                        {step.source_host} → {step.target_host}
                      </span>
                    </div>
                    <p className="text-xs text-slate-300">{step.technique}</p>
                    <span className="inline-block text-[9px] bg-crimson/20 text-crimson px-1.5 py-0.5 rounded-full mt-0.5">
                      {step.exploited_flaw_id}
                    </span>
                    <p className="text-[10px] text-subtext mt-0.5">{step.technical_impact}</p>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* Remediation playbooks */}
        {remediations.length > 0 && (
          <div className="flex flex-col gap-2">
            <p className="text-[10px] text-subtext uppercase tracking-wider flex items-center gap-1.5">
              <Shield size={11} className="text-emerald" /> Remediation Playbooks
            </p>

            {remediations.map((r: any) => {
              const isApplying = applyingId === r.action_id
              const cardError  = actionErrors[r.action_id]

              return (
                <div key={r.action_id} className="bg-muted/20 border border-border rounded-xl p-3">
                  <div className="flex items-start justify-between gap-2 mb-1">
                    <span className={`text-[10px] font-bold ${PRIORITY_COLORS[r.priority] ?? 'text-subtext'}`}>
                      {r.priority.replace(/_/g, ' ')}
                    </span>
                    <span className="text-emerald text-[10px] font-bold shrink-0">
                      {r.expected_risk_reduction}
                    </span>
                  </div>

                  <p className="text-xs font-bold text-white mb-1">{r.title}</p>
                  <p className="text-[10px] text-subtext mb-2">Target: {r.target_host}</p>

                  {/* Command block with copy button */}
                  <div className="relative bg-canvas rounded-lg p-2 mb-2">
                    <code className="text-[9px] text-cyan font-mono break-all leading-relaxed pr-6">
                      {r.exact_fix_command}
                    </code>
                    <button
                      onClick={() => copyCmd(r.action_id, r.exact_fix_command)}
                      className="absolute top-1.5 right-1.5 text-subtext hover:text-white transition-colors"
                      title="Copy command"
                    >
                      {copiedId === r.action_id
                        ? <CheckCircle size={12} className="text-emerald" />
                        : <Copy size={12} />
                      }
                    </button>
                  </div>

                  {/* Per-card error (persists after apply completes) */}
                  {cardError && (
                    <div className="flex gap-2 text-crimson text-[10px] bg-crimson/10 border border-crimson/30 rounded-lg p-2 mb-2">
                      <AlertTriangle size={12} className="shrink-0 mt-0.5" />
                      {cardError}
                    </div>
                  )}

                  <button
                    onClick={() => applyFix(r)}
                    disabled={applyingId !== null}
                    className="btn-primary w-full flex items-center justify-center gap-1.5 text-xs disabled:opacity-60"
                  >
                    {isApplying
                      ? <><Loader2 size={12} className="animate-spin" /> Applying Fix & Re-scanning...</>
                      : <><Shield size={12} /> Apply in Lab & Verify</>
                    }
                  </button>
                </div>
              )
            })}
          </div>
        )}
      </div>
    </aside>
  )
}
