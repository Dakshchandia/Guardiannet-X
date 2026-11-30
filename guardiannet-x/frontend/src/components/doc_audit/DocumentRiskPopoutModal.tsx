import React, { useState } from 'react'
import {
  X,
  ShieldAlert,
  ShieldCheck,
  FileText,
  Lock,
  ExternalLink,
  AlertTriangle,
  Sparkles,
  CheckCircle2,
  Flag,
  Share2,
} from 'lucide-react'
import type { UploadedDocumentOut } from '../../types/docAudit'
import { reviewDocument } from '../../api/docAuditClient'

interface Props {
  document: UploadedDocumentOut | null
  isOpen: boolean
  onClose: () => void
  onInspectInGraph?: (username: string) => void
  onDocUpdated?: (updated: UploadedDocumentOut) => void
}

export const DocumentRiskPopoutModal: React.FC<Props> = ({
  document,
  isOpen,
  onClose,
  onInspectInGraph,
  onDocUpdated,
}) => {
  const [isFlagging, setIsFlagging] = useState(false)
  const [flagSuccess, setFlagSuccess] = useState<string | null>(null)

  if (!isOpen || !document) return null

  const isWeakAuth = document.exposure_status === 'EXPOSED_VIA_WEAK_AUTH'
  const effectivePrivacyRisk =
    (document.employee_privacy_risk && document.employee_privacy_risk !== 'LOW')
      ? document.employee_privacy_risk
      : isWeakAuth
      ? 'CRITICAL'
      : (document.exposure_risk_score >= 70 || document.sensitivity_level === 'CRITICAL' || document.sensitivity_level === 'HIGH')
      ? 'HIGH'
      : (document.exposure_risk_score >= 40 || document.sensitivity_level === 'MEDIUM')
      ? 'MEDIUM'
      : (document.employee_privacy_risk || 'LOW')

  const isCritical = effectivePrivacyRisk === 'CRITICAL'
  const isHigh = effectivePrivacyRisk === 'HIGH'
  const isMedium = effectivePrivacyRisk === 'MEDIUM'

  const effectiveRiskFlags =
    document.risk_flags && document.risk_flags.length > 0
      ? document.risk_flags
      : [
          ...(isWeakAuth ? ['WEAK_AUTH_EXPOSURE'] : []),
          ...(document.detected_indicators && document.detected_indicators.length > 0
            ? document.detected_indicators
            : ['PERSONAL_DATA_MONITORED']),
        ]

  const effectiveWarning =
    document.manager_exposure_warning ||
    (isWeakAuth
      ? `CRITICAL PRIVACY WARNING: Account @${document.uploaded_by_username || 'user'} has weak credentials. Document payload is exposed across internal service routes.`
      : `Document monitored in compliance vault with Protocol 13 PII masking.`)

  const handleFlagForSecurity = async () => {
    setIsFlagging(true)
    try {
      const res = await reviewDocument(
        document.id,
        'FLAGGED_FOR_SECURITY',
        'Flagged via Document Risk Scanner Pop-Out Inspection'
      )
      setFlagSuccess('Document flagged for security containment.')
      if (onDocUpdated) onDocUpdated(res)
      setTimeout(() => setFlagSuccess(null), 3000)
    } catch {
      setFlagSuccess('Failed to flag document.')
      setTimeout(() => setFlagSuccess(null), 3000)
    } finally {
      setIsFlagging(false)
    }
  }

  const formatFileSize = (bytes?: number) => {
    if (!bytes) return '< 1 KB'
    if (bytes < 1024) return `${bytes} B`
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
  }

  return (
    <div className="fixed inset-0 z-50 bg-[#030a15]/90 backdrop-blur-md flex items-center justify-center p-4 overflow-y-auto animate-fadeIn">
      <div className="bg-[#071224] border border-[#22d3ee]/40 rounded-2xl max-w-[760px] w-full shadow-[0_0_50px_rgba(34,211,238,0.25)] overflow-hidden flex flex-col my-auto relative">
        {/* Top glowing cyber accent line */}
        <div
          className={`h-1 w-full ${
            isCritical
              ? 'bg-gradient-to-r from-rose-500 via-rose-400 to-amber-500 animate-pulse'
              : isHigh
              ? 'bg-gradient-to-r from-amber-500 via-amber-400 to-cyan-500'
              : 'bg-gradient-to-r from-cyan-500 to-emerald-500'
          }`}
        />

        {/* ── Modal Header ────────────────────────────────────────────── */}
        <div className="p-5 border-b border-[#22d3ee]/15 flex items-center justify-between bg-[#040b17]/80">
          <div className="flex items-center gap-3">
            <div
              className={`w-10 h-10 rounded-xl flex items-center justify-center border shadow-lg ${
                isCritical
                  ? 'bg-rose-500/15 border-rose-500/50 text-rose-400 shadow-rose-950/50'
                  : 'bg-cyan-500/15 border-cyan-500/50 text-cyan-400 shadow-cyan-950/50'
              }`}
            >
              <ShieldAlert size={22} />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h3 className="text-[16px] font-bold text-white tracking-wide font-mono">
                  EMPLOYEE PRIVATE-DATA &amp; RISK SCANNER
                </h3>
                <span className="text-[9.5px] font-mono font-extrabold px-2 py-0.5 rounded-full bg-cyan-500/15 border border-cyan-400/40 text-cyan-300 uppercase tracking-widest flex items-center gap-1">
                  <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-ping" />
                  <span>LIVE POP-OUT</span>
                </span>
              </div>
              <div className="text-[11.5px] text-slate-400 mt-0.5">
                Automated confidential document audit &bull; Cross-Site Synced with NovaCorp Hub
              </div>
            </div>
          </div>

          <button
            onClick={onClose}
            className="w-8 h-8 rounded-lg bg-slate-900 border border-slate-700 hover:border-cyan-400 text-slate-400 hover:text-white flex items-center justify-center transition-all cursor-pointer"
            type="button"
          >
            <X size={16} />
          </button>
        </div>

        {/* ── Modal Body ──────────────────────────────────────────────── */}
        <div className="p-6 flex flex-col gap-4 max-h-[75vh] overflow-y-auto font-mono text-[12px]">
          {/* File & Identity Summary Bar */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 p-3.5 rounded-xl bg-[#030914] border border-cyan-500/20">
            <div>
              <div className="text-[10px] uppercase text-slate-400">Target File</div>
              <div className="text-[13px] font-bold text-white flex items-center gap-1.5 truncate mt-0.5">
                <FileText size={14} className="text-cyan-400 shrink-0" />
                <span className="truncate">{document.filename}</span>
              </div>
              <div className="text-[10.5px] text-slate-500 mt-0.5">
                {formatFileSize(document.file_size_bytes)} &bull; {document.file_extension?.toUpperCase() || 'FILE'}
              </div>
            </div>

            <div>
              <div className="text-[10px] uppercase text-slate-400">Uploaded By Identity</div>
              <div className="text-[13px] font-bold text-cyan-300 mt-0.5 truncate">
                @{document.uploaded_by_username}
              </div>
              <div className="text-[10.5px] text-slate-400 mt-0.5">
                {document.employee_full_name || 'NovaCorp Personnel'} ({document.department || 'General'})
              </div>
            </div>

            <div>
              <div className="text-[10px] uppercase text-slate-400">Audit Status</div>
              <div className="mt-0.5">
                <span
                  className={`inline-block text-[10.5px] font-extrabold px-2.5 py-0.5 rounded border uppercase tracking-wider ${
                    document.exposure_status === 'EXPOSED_VIA_WEAK_AUTH'
                      ? 'bg-rose-950/80 border-rose-500/60 text-rose-300 animate-pulse'
                      : document.exposure_status === 'AT_RISK_PATH'
                      ? 'bg-amber-950/80 border-amber-500/60 text-amber-300'
                      : 'bg-emerald-950/80 border-emerald-500/60 text-emerald-300'
                  }`}
                >
                  {document.exposure_status}
                </span>
              </div>
              <div className="text-[10px] text-slate-500 mt-1">
                Risk Score: {Math.round(document.exposure_risk_score)}/100
              </div>
            </div>
          </div>

          {/* Privacy Risk Assessment Card */}
          <div className="p-4 rounded-xl bg-gradient-to-r from-[#0d1629] to-[#040916] border border-[#22d3ee]/30 flex flex-col gap-3">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-cyan-500/15 pb-2.5">
              <div className="flex items-center gap-2">
                <AlertTriangle size={15} className={isCritical ? 'text-rose-400' : 'text-amber-400'} />
                <span className="text-[11px] font-bold uppercase tracking-wider text-white">
                  Employee Private-Data Risk Check:
                </span>
              </div>

              <span
                className={`text-[11px] font-extrabold px-3 py-1 rounded-md border uppercase tracking-widest ${
                  isCritical
                    ? 'bg-rose-500/20 border-rose-500/60 text-rose-400 shadow-[0_0_15px_rgba(244,63,94,0.3)] animate-pulse'
                    : isHigh
                    ? 'bg-orange-500/20 border-orange-500/60 text-orange-400'
                    : isMedium
                    ? 'bg-amber-500/20 border-amber-500/60 text-amber-400'
                    : 'bg-emerald-500/20 border-emerald-500/60 text-emerald-400'
                }`}
              >
                {effectivePrivacyRisk} PRIVACY RISK
              </span>
            </div>

            {/* Risk Flag Badges */}
            <div>
              <div className="text-[10px] uppercase text-slate-400 mb-1.5">Detected Sensitive Data Flags:</div>
              <div className="flex flex-wrap gap-1.5">
                {effectiveRiskFlags.map((flag, idx) => (
                  <span
                    key={idx}
                    className="px-2 py-0.5 rounded bg-[#030914] border border-rose-500/40 text-rose-300 text-[10.5px] font-bold"
                  >
                    &bull; {flag}
                  </span>
                ))}
              </div>
            </div>

            {/* Exposure Warning Narrative */}
            {effectiveWarning && (
              <div className="p-3 rounded-lg bg-rose-950/20 border border-rose-500/30 text-[11px] text-slate-200 leading-relaxed">
                <span className="text-rose-400 font-bold block mb-0.5">Manager &amp; Workflow Exposure Warning:</span>
                {effectiveWarning}
              </div>
            )}
          </div>

          {/* Masked / Redacted Terminal Excerpt */}
          <div className="flex flex-col gap-1.5">
            <div className="flex items-center justify-between text-[10.5px] text-slate-400">
              <span className="text-cyan-400 uppercase font-bold flex items-center gap-1.5">
                <Lock size={12} />
                <span>Masked / Sanitized Excerpt (Protocol 13 Certified Zero-Leak)</span>
              </span>
              <span className="text-slate-500">Sensitive tokens redacted per compliance</span>
            </div>

            <div className="p-3.5 rounded-xl bg-[#02060f] border border-slate-800 text-slate-300 font-mono text-[11px] leading-relaxed max-h-[180px] overflow-y-auto whitespace-pre-wrap select-all">
              {document.redacted_excerpt ||
                document.redacted_preview ||
                `[Document: ${document.filename} — Clean token preview generated. Sensitive payload masked.]`}
            </div>
          </div>

          {/* Status feedback message */}
          {flagSuccess && (
            <div className="p-2.5 rounded bg-emerald-500/15 border border-emerald-500/40 text-emerald-300 text-[11px] flex items-center gap-2">
              <CheckCircle2 size={14} />
              <span>{flagSuccess}</span>
            </div>
          )}
        </div>

        {/* ── Modal Footer Actions ────────────────────────────────────── */}
        <div className="p-4 border-t border-[#22d3ee]/15 bg-[#040b17] flex flex-wrap items-center justify-between gap-3">
          <div className="text-[10px] text-slate-500 font-mono">
            ID: <span className="text-slate-400">{document.id}</span>
          </div>

          <div className="flex items-center gap-2.5">
            {onInspectInGraph && (
              <button
                type="button"
                onClick={() => {
                  onInspectInGraph(document.uploaded_by_username)
                  onClose()
                }}
                className="px-3.5 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-400/40 text-cyan-300 hover:text-white font-mono text-[11px] font-bold flex items-center gap-1.5 transition-all cursor-pointer shadow-[0_0_12px_rgba(34,211,238,0.2)]"
              >
                <Share2 size={12} />
                <span>Inspect in Attack Graph</span>
              </button>
            )}

            <button
              type="button"
              onClick={handleFlagForSecurity}
              disabled={isFlagging || document.review_status === 'FLAGGED_FOR_SECURITY'}
              className="px-3.5 py-1.5 rounded-lg bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/40 text-rose-300 font-mono text-[11px] font-bold flex items-center gap-1.5 transition-all cursor-pointer disabled:opacity-50"
            >
              <Flag size={12} />
              <span>
                {document.review_status === 'FLAGGED_FOR_SECURITY'
                  ? 'Flagged for Security'
                  : 'Mark High Risk / Flag'}
              </span>
            </button>

            <button
              type="button"
              onClick={onClose}
              className="px-4 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 hover:text-white font-mono text-[11px] font-bold transition-all cursor-pointer"
            >
              Close Pop-Out
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}
