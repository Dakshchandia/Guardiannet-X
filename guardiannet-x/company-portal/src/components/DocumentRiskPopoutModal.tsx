import React, { useState } from 'react'
import {
  X,
  ShieldAlert,
  FileText,
  Lock,
  AlertTriangle,
  CheckCircle2,
  Flag,
  Key,
  Shield,
} from 'lucide-react'
import type { UploadedDocument } from '../types'
import { reviewDocument } from '../apiClient'

interface Props {
  document: UploadedDocument | null
  isOpen: boolean
  onClose: () => void
  mode?: 'employee' | 'manager'
  onFixPassword?: () => void
  onDocReviewed?: (updated: UploadedDocument) => void
}

export const DocumentRiskPopoutModal: React.FC<Props> = ({
  document,
  isOpen,
  onClose,
  mode = 'employee',
  onFixPassword,
  onDocReviewed,
}) => {
  const [reviewing, setReviewing] = useState<string | null>(null)
  const [feedback, setFeedback] = useState<string | null>(null)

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

  const handleReview = async (status: 'VERIFIED_BY_MANAGER' | 'FLAGGED_FOR_SECURITY') => {
    setReviewing(status)
    try {
      const updated = await reviewDocument(
        document.id,
        status,
        status === 'FLAGGED_FOR_SECURITY'
          ? 'Flagged for security quarantine via Pop-Out Inspection'
          : 'Verified & cleared by department manager'
      )
      setFeedback(
        status === 'FLAGGED_FOR_SECURITY'
          ? 'Document flagged for security containment.'
          : 'Document verified and approved.'
      )
      if (onDocReviewed) onDocReviewed(updated)
      setTimeout(() => setFeedback(null), 3000)
    } catch {
      setFeedback('Failed to update review status.')
      setTimeout(() => setFeedback(null), 3000)
    } finally {
      setReviewing(null)
    }
  }

  const formatFileSize = (bytes?: number) => {
    if (!bytes) return '< 1 KB'
    if (bytes < 1024) return `${bytes} B`
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
  }

  return (
    <div className="fixed inset-0 z-50 bg-[#020711]/90 backdrop-blur-md flex items-center justify-center p-4 overflow-y-auto animate-fadeIn">
      <div className="bg-[#071728] border border-[#42e4ff]/40 rounded-2xl max-w-[740px] w-full shadow-[0_0_50px_rgba(66,228,255,0.25)] overflow-hidden flex flex-col my-auto relative">
        {/* Top glowing cyber accent line */}
        <div
          className={`h-1 w-full ${
            isCritical
              ? 'bg-gradient-to-r from-rose-500 via-rose-400 to-amber-500 animate-pulse'
              : isHigh
              ? 'bg-gradient-to-r from-amber-500 via-amber-400 to-cyan-500'
              : 'bg-gradient-to-r from-[#42e4ff] to-[#00f090]'
          }`}
        />

        {/* ── Modal Header ────────────────────────────────────────────── */}
        <div className="p-5 border-b border-[#42e4ff]/15 flex items-center justify-between bg-[#030a15]/90">
          <div className="flex items-center gap-3">
            <div
              className={`w-10 h-10 rounded-xl flex items-center justify-center border shadow-lg ${
                isCritical
                  ? 'bg-rose-500/15 border-rose-500/50 text-rose-400 shadow-rose-950/50'
                  : 'bg-[#42e4ff]/15 border-[#42e4ff]/50 text-[#42e4ff] shadow-cyan-950/50'
              }`}
            >
              <ShieldAlert size={22} />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h3 className="text-[15px] font-bold text-white tracking-wide font-mono">
                  {mode === 'manager'
                    ? 'MANAGER DOCUMENT PRIVACY & RISK POP-OUT'
                    : 'CONFIDENTIAL DOCUMENT RISK SCAN REPORT'}
                </h3>
                <span className="text-[9.5px] font-mono font-extrabold px-2 py-0.5 rounded-full bg-[#42e4ff]/15 border border-[#42e4ff]/40 text-[#42e4ff] uppercase tracking-widest flex items-center gap-1">
                  <span className="w-1.5 h-1.5 rounded-full bg-[#42e4ff] animate-ping" />
                  <span>PROTOCOL 13 AUDIT</span>
                </span>
              </div>
              <div className="text-[11.5px] text-[#85b6d3] mt-0.5">
                Automated employee private-data detection and compound breach risk scanner
              </div>
            </div>
          </div>

          <button
            onClick={onClose}
            className="w-8 h-8 rounded-lg bg-slate-900 border border-slate-700 hover:border-[#42e4ff] text-slate-400 hover:text-white flex items-center justify-center transition-all cursor-pointer"
            type="button"
          >
            <X size={16} />
          </button>
        </div>

        {/* ── Modal Body ──────────────────────────────────────────────── */}
        <div className="p-6 flex flex-col gap-4 max-h-[75vh] overflow-y-auto font-mono text-[12px]">
          {/* File & Identity Summary Bar */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 p-3.5 rounded-xl bg-[#030a15] border border-[#42e4ff]/20">
            <div>
              <div className="text-[10px] uppercase text-[#85b6d3]">Document Name</div>
              <div className="text-[13px] font-bold text-white flex items-center gap-1.5 truncate mt-0.5">
                <FileText size={14} className="text-[#42e4ff] shrink-0" />
                <span className="truncate">{document.filename}</span>
              </div>
              <div className="text-[10.5px] text-slate-400 mt-0.5">
                {formatFileSize(document.file_size_bytes)} &bull; {document.file_extension?.toUpperCase() || 'FILE'}
              </div>
            </div>

            <div>
              <div className="text-[10px] uppercase text-[#85b6d3]">Submitted By</div>
              <div className="text-[13px] font-bold text-[#42e4ff] mt-0.5 truncate">
                @{document.uploaded_by_username}
              </div>
              <div className="text-[10.5px] text-[#85b6d3] mt-0.5">
                {document.employee_full_name || 'NovaCorp Personnel'} ({document.department || 'General'})
              </div>
            </div>

            <div>
              <div className="text-[10px] uppercase text-[#85b6d3]">Vault Status</div>
              <div className="mt-0.5">
                <span
                  className={`inline-block text-[10.5px] font-extrabold px-2.5 py-0.5 rounded border uppercase tracking-wider ${
                    isWeakAuth
                      ? 'bg-rose-950/80 border-rose-500/60 text-rose-300 animate-pulse'
                      : 'bg-emerald-950/80 border-emerald-500/60 text-emerald-300'
                  }`}
                >
                  {document.exposure_status}
                </span>
              </div>
              <div className="text-[10px] text-[#85b6d3] mt-1">
                Risk Score: {Math.round(document.exposure_risk_score)}/100
              </div>
            </div>
          </div>

          {/* Privacy Assessment Card */}
          <div className="p-4 rounded-xl bg-gradient-to-r from-[#040e1b] to-[#030a15] border border-[#42e4ff]/30 flex flex-col gap-3">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#42e4ff]/15 pb-2.5">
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
                    ? 'bg-amber-500/20 border-amber-500/60 text-amber-400'
                    : 'bg-emerald-500/20 border-emerald-500/60 text-emerald-400'
                }`}
              >
                {effectivePrivacyRisk} PRIVACY RISK
              </span>
            </div>

            {/* Risk Flags */}
            <div>
              <div className="text-[10px] uppercase text-[#85b6d3] mb-1.5">Detected Sensitive Indicators:</div>
              <div className="flex flex-wrap gap-1.5">
                {document.risk_flags && document.risk_flags.length > 0 ? (
                  document.risk_flags.map((flag, idx) => (
                    <span
                      key={idx}
                      className="px-2 py-0.5 rounded bg-[#030a15] border border-rose-500/40 text-rose-300 text-[10.5px] font-bold"
                    >
                      &bull; {flag}
                    </span>
                  ))
                ) : (
                  <span className="px-2 py-0.5 rounded bg-[#030a15] border border-emerald-500/40 text-emerald-300 text-[10.5px]">
                    &bull; NO_HIGH_RISK_PII_FLAGS
                  </span>
                )}
                {document.detected_indicators &&
                  document.detected_indicators.map((ind, idx) => (
                    <span
                      key={`ind-${idx}`}
                      className="px-2 py-0.5 rounded bg-[#030a15] border border-[#42e4ff]/40 text-[#42e4ff] text-[10px]"
                    >
                      {ind}
                    </span>
                  ))}
              </div>
            </div>

            {/* Warning Message Box */}
            {mode === 'employee' ? (
              <div
                className={`p-3 rounded-lg border text-[11px] leading-relaxed flex flex-col gap-2 ${
                  isWeakAuth
                    ? 'bg-rose-950/20 border-rose-500/40 text-rose-200'
                    : 'bg-emerald-950/20 border-emerald-500/30 text-emerald-200'
                }`}
              >
                <div className="flex items-center gap-2 font-bold">
                  {isWeakAuth ? (
                    <>
                      <Lock size={13} className="text-rose-400" />
                      <span className="text-rose-300">ATTENTION: DOCUMENT EXPOSURE DETECTED</span>
                    </>
                  ) : (
                    <>
                      <Shield size={13} className="text-emerald-400" />
                      <span className="text-emerald-300">ZERO-LEAK PROTECTION ACTIVE</span>
                    </>
                  )}
                </div>
                <p>
                  {isWeakAuth
                    ? `Your document payload contains private records. Because your account credentials have been flagged by security audits, internal service permissions allow adversaries to pivot into your uploaded documents. Update your password to sever this lateral path.`
                    : `Your document contains private indicators that are automatically sanitized and redacted before storage in NovaCorp databases.`}
                </p>

                {isWeakAuth && onFixPassword && (
                  <button
                    type="button"
                    onClick={() => {
                      onFixPassword()
                      onClose()
                    }}
                    className="self-start mt-1 px-3 py-1.5 rounded-lg bg-rose-500/20 hover:bg-rose-500 border border-rose-500/60 text-white font-mono text-[10.5px] font-bold transition-all flex items-center gap-1.5 cursor-pointer shadow-[0_0_12px_rgba(244,63,94,0.3)] active:scale-95"
                  >
                    <Key size={12} />
                    <span>Fix Password Risk Now &rarr;</span>
                  </button>
                )}
              </div>
            ) : (
              document.manager_exposure_warning && (
                <div className="p-3 rounded-lg bg-rose-950/20 border border-rose-500/30 text-[11px] text-slate-200 leading-relaxed">
                  <span className="text-rose-400 font-bold block mb-0.5">Manager &amp; Workflow Exposure Warning:</span>
                  {document.manager_exposure_warning}
                </div>
              )
            )}
          </div>

          {/* Masked Preview Terminal */}
          <div className="flex flex-col gap-1.5">
            <div className="flex items-center justify-between text-[10.5px] text-[#85b6d3]">
              <span className="text-[#42e4ff] uppercase font-bold flex items-center gap-1.5">
                <Lock size={12} />
                <span>Masked / Sanitized Excerpt (Protocol 13 Certified Zero-Leak)</span>
              </span>
              <span className="text-slate-500">Sensitive tokens redacted</span>
            </div>

            <div className="p-3.5 rounded-xl bg-[#030a15] border border-slate-800 text-slate-300 font-mono text-[11px] leading-relaxed max-h-[170px] overflow-y-auto whitespace-pre-wrap select-all">
              {document.redacted_excerpt ||
                document.redacted_preview ||
                `[Document: ${document.filename} — Clean token preview generated. Sensitive payload masked.]`}
            </div>
          </div>

          {/* Review status feedback */}
          {feedback && (
            <div className="p-2.5 rounded bg-[#00f090]/15 border border-[#00f090]/40 text-[#00f090] text-[11px] flex items-center gap-2">
              <CheckCircle2 size={14} />
              <span>{feedback}</span>
            </div>
          )}
        </div>

        {/* ── Modal Footer ────────────────────────────────────────────── */}
        <div className="p-4 border-t border-[#42e4ff]/15 bg-[#030a15] flex flex-wrap items-center justify-between gap-3">
          <div className="text-[10px] text-slate-500 font-mono">
            Category: <strong className="text-slate-400">{document.doc_category}</strong>
          </div>

          <div className="flex items-center gap-2.5">
            {mode === 'manager' && (
              <>
                <button
                  type="button"
                  onClick={() => handleReview('VERIFIED_BY_MANAGER')}
                  disabled={Boolean(reviewing)}
                  className="px-3.5 py-1.5 rounded-lg bg-[#00f090]/15 hover:bg-[#00f090]/25 border border-[#00f090]/40 text-[#00f090] font-mono text-[11px] font-bold flex items-center gap-1.5 transition-all cursor-pointer disabled:opacity-50"
                >
                  <CheckCircle2 size={12} />
                  <span>Verify &amp; Clear</span>
                </button>

                <button
                  type="button"
                  onClick={() => handleReview('FLAGGED_FOR_SECURITY')}
                  disabled={Boolean(reviewing)}
                  className="px-3.5 py-1.5 rounded-lg bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/40 text-rose-300 font-mono text-[11px] font-bold flex items-center gap-1.5 transition-all cursor-pointer disabled:opacity-50"
                >
                  <Flag size={12} />
                  <span>Flag for Security</span>
                </button>
              </>
            )}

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
