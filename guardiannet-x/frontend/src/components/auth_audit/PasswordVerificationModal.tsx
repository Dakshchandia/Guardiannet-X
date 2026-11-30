import { X, ShieldCheck, ShieldAlert, TrendingDown, ChevronDown, ChevronUp } from 'lucide-react'
import { useState } from 'react'
import type { PasswordChangeVerificationOut } from '../../types/authAudit'

interface Props {
  result:  PasswordChangeVerificationOut
  onClose: () => void
}

const STATUS_LABEL: Record<string, string> = {
  CRACKED_PERSONAL_LINK:  'CRACKED — PERSONAL LINK',
  CRACKED_COMMON_PATTERN: 'CRACKED — COMMON PATTERN',
  WEAK_POLICY:            'WEAK POLICY',
  VERIFIED_SECURE:        'VERIFIED SECURE',
  UNAUDITED:              'UNAUDITED',
}

function StatusBadge({ status }: { status: string }) {
  const isGood = status === 'VERIFIED_SECURE'
  return (
    <span className={`text-[10px] font-bold px-2 py-0.5 rounded-full border ${
      isGood
        ? 'bg-emerald/20 text-emerald border-emerald/40'
        : 'bg-crimson/20 text-crimson border-crimson/40'
    }`}>
      {STATUS_LABEL[status] ?? status}
    </span>
  )
}

export default function PasswordVerificationModal({ result, onClose }: Props) {
  const [showRec, setShowRec] = useState(false)
  const reduction = result.risk_reduction_pct
  const verified  = result.verified_secure

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm">
      <div className="bg-card border border-border rounded-2xl w-full max-w-2xl mx-4 shadow-2xl overflow-hidden">

        {/* Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-border bg-muted/20">
          <div className="flex items-center gap-2">
            {verified
              ? <ShieldCheck className="text-emerald" size={20} />
              : <ShieldAlert className="text-crimson" size={20} />
            }
            <span className="font-bold text-sm">Password Change Verification</span>
            <span className="text-subtext text-xs">· {result.username}</span>
          </div>
          <button onClick={onClose} className="text-subtext hover:text-white"><X size={18} /></button>
        </div>

        {/* Risk reduction banner */}
        <div className={`flex items-center justify-center gap-6 py-5 ${
          verified ? 'bg-emerald/10' : 'bg-crimson/10'
        }`}>
          <div className="text-center">
            <TrendingDown className={verified ? 'text-emerald mx-auto mb-1' : 'text-crimson mx-auto mb-1'} size={28} />
            <p className={`text-5xl font-bold ${verified ? 'text-emerald' : 'text-crimson'}`}>
              -{reduction.toFixed(1)}%
            </p>
            <p className="text-subtext text-xs mt-1">Risk Reduction</p>
          </div>
          <div className={`px-6 py-3 rounded-xl border font-bold text-base ${
            verified
              ? 'bg-emerald/20 border-emerald/40 text-emerald'
              : 'bg-crimson/20 border-crimson/40 text-crimson'
          }`}>
            {verified ? '✓ PASSWORD SECURE' : '✗ STILL VULNERABLE'}
          </div>
        </div>

        {/* Side-by-side cards */}
        <div className="grid grid-cols-2 divide-x divide-border">
          {/* BEFORE */}
          <div className="p-5">
            <div className="flex items-center gap-2 mb-4">
              <ShieldAlert className="text-crimson" size={15} />
              <span className="font-bold text-crimson text-sm">BEFORE</span>
            </div>
            <div className="flex flex-col gap-2.5">
              <Row label="Status"       value={STATUS_LABEL[result.before_status] ?? result.before_status} bad />
              <Row label="Risk Score"   value={`${result.before_risk_score.toFixed(1)}/100`}             bad />
              {result.matched_rule && (
                <Row label="Attack Rule" value={result.matched_rule} bad />
              )}
              {result.masked_pattern && (
                <Row label="Pattern Match" value={result.masked_pattern} bad />
              )}
            </div>
          </div>

          {/* AFTER */}
          <div className="p-5">
            <div className="flex items-center gap-2 mb-4">
              <ShieldCheck className="text-emerald" size={15} />
              <span className="font-bold text-emerald text-sm">AFTER</span>
            </div>
            <div className="flex flex-col gap-2.5">
              <Row label="Status"     value={STATUS_LABEL[result.after_status] ?? result.after_status} bad={!verified} />
              <Row label="Risk Score" value={`${result.after_risk_score.toFixed(1)}/100 (-${reduction.toFixed(1)}%)`} bad={!verified} />
              <Row label="Guesses Tested" value={`${result.candidates_tested.toLocaleString()} candidates`} bad={false} />
              <Row label="Audit Time"     value={`${result.duration_ms} ms`}                             bad={false} />
            </div>
          </div>
        </div>

        {/* Recommendation */}
        <div className="border-t border-border">
          <button
            onClick={() => setShowRec(v => !v)}
            className="w-full flex items-center justify-between px-6 py-3 text-xs text-subtext hover:text-white hover:bg-muted/20 transition-colors"
          >
            <span>💡 Recommendation</span>
            {showRec ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
          </button>
          {showRec && (
            <div className="px-6 pb-4">
              <p className="text-xs text-slate-300 leading-relaxed bg-canvas rounded-lg p-3">
                {result.recommendation}
              </p>
            </div>
          )}
        </div>

        <div className="flex justify-end px-6 py-4 border-t border-border">
          <button onClick={onClose} className="btn-primary">Close</button>
        </div>
      </div>
    </div>
  )
}

function Row({ label, value, bad }: { label: string; value: string; bad: boolean }) {
  return (
    <div className="flex items-center justify-between gap-2">
      <span className="text-subtext text-xs">{label}</span>
      <span className={`text-xs font-bold px-2 py-0.5 rounded-full ${
        bad ? 'bg-crimson/20 text-crimson' : 'bg-emerald/20 text-emerald'
      }`}>{value}</span>
    </div>
  )
}
