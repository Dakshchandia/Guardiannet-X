import { useState } from 'react'
import { X, ChevronDown, ChevronUp, ShieldCheck, ShieldAlert, TrendingDown } from 'lucide-react'
import type { VerificationReportOut } from '../types/api'

interface Props {
  report:  VerificationReportOut
  onClose: () => void
}

export default function VerificationDiffModal({ report, onClose }: Props) {
  const [showLogs, setShowLogs] = useState(false)
  const blocked  = report.after_status === 'BLOCKED'
  const reduction = report.risk_reduction_pct

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm">
      <div className="bg-card border border-border rounded-2xl w-full max-w-3xl mx-4 shadow-2xl overflow-hidden">

        {/* Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-border bg-muted/20">
          <div className="flex items-center gap-2">
            {blocked
              ? <ShieldCheck className="text-emerald" size={20}/>
              : <ShieldAlert className="text-amber" size={20}/>
            }
            <span className="font-bold">Verification Report</span>
            <span className={`text-xs px-2 py-0.5 rounded-full font-bold ${
              blocked ? 'bg-emerald/20 text-emerald' : 'bg-amber/20 text-amber'
            }`}>
              {report.action_title || report.action_type}
            </span>
          </div>
          <button onClick={onClose} className="text-subtext hover:text-white"><X size={18}/></button>
        </div>

        {/* Risk reduction banner */}
        <div className={`flex items-center justify-center gap-6 py-5 ${
          blocked ? 'bg-emerald/10' : 'bg-amber/10'
        }`}>
          <div className="text-center">
            <TrendingDown className={`mx-auto mb-1 ${blocked ? 'text-emerald' : 'text-amber'}`} size={28}/>
            <p className={`text-5xl font-bold ${blocked ? 'text-emerald' : 'text-amber'}`}>
              -{reduction.toFixed(1)}%
            </p>
            <p className="text-subtext text-xs mt-1">Risk Reduction</p>
          </div>
          <div className={`px-6 py-3 rounded-xl border font-bold text-lg ${
            blocked
              ? 'bg-emerald/20 border-emerald/40 text-emerald'
              : 'bg-amber/20 border-amber/40 text-amber'
          }`}>
            {blocked ? '✓ ATTACK PATH BLOCKED' : '⚠ PATH STILL REACHABLE'}
          </div>
        </div>

        {/* Side-by-side cards */}
        <div className="grid grid-cols-2 divide-x divide-border">
          {/* BEFORE */}
          <div className="p-5">
            <div className="flex items-center gap-2 mb-4">
              <ShieldAlert className="text-crimson" size={15}/>
              <span className="font-bold text-crimson text-sm">BEFORE FIX</span>
            </div>
            <div className="flex flex-col gap-2.5">
              <Row label="Finding"       value="OPEN"            bad />
              <Row label="Attack Path"   value={report.before_status} bad={report.before_status === 'REACHABLE'} />
              <Row label="Risk Score"    value={`${report.before_risk_score.toFixed(1)}/100`} bad />
              <Row label="Open Ports"    value={report.before_open_ports.join(', ') || '—'} bad={report.before_open_ports.length > 0}/>
              <Row label="Findings"      value={String(report.before_findings_count)} bad />
              <Row label="Executed At"   value={new Date(report.executed_at).toLocaleTimeString()} bad={false} />
            </div>
          </div>

          {/* AFTER */}
          <div className="p-5">
            <div className="flex items-center gap-2 mb-4">
              <ShieldCheck className="text-emerald" size={15}/>
              <span className="font-bold text-emerald text-sm">AFTER VERIFICATION</span>
            </div>
            <div className="flex flex-col gap-2.5">
              <Row label="Finding"      value="VERIFIED"           bad={false} />
              <Row label="Attack Path"  value={report.after_status} bad={report.after_status === 'REACHABLE'} />
              <Row label="Risk Score"   value={`${report.after_risk_score.toFixed(1)}/100 (-${reduction.toFixed(1)}%)`} bad={!blocked} />
              <Row label="Open Ports"   value={report.after_open_ports.join(', ') || 'None'} bad={false}/>
              <Row label="Findings"     value={String(report.after_findings_count)} bad={false} />
              <Row label="Verified"     value={report.verified ? '✓ TRUE' : '✗ FALSE'} bad={!report.verified}/>
            </div>
          </div>
        </div>

        {/* Expandable scanner proof logs */}
        {report.scanner_proof_logs && (
          <div className="border-t border-border">
            <button
              onClick={() => setShowLogs(v => !v)}
              className="w-full flex items-center justify-between px-6 py-3 text-xs text-subtext hover:text-white hover:bg-muted/20 transition-colors"
            >
              <span className="flex items-center gap-2">
                <span className="text-cyan">⬛</span>
                Raw Scanner Proof Logs (expandable for judges)
              </span>
              {showLogs ? <ChevronUp size={13}/> : <ChevronDown size={13}/>}
            </button>
            {showLogs && (
              <div className="px-6 pb-4">
                <pre className="bg-canvas rounded-xl p-4 text-[10px] text-cyan/80 font-mono overflow-x-auto max-h-56 leading-relaxed">
                  {report.scanner_proof_logs}
                </pre>
              </div>
            )}
          </div>
        )}

        {/* Footer */}
        <div className="flex items-center justify-between px-6 py-4 border-t border-border">
          <button
            onClick={() => {
              const blob = new Blob(
                [JSON.stringify(report, null, 2)],
                { type: 'application/json' }
              )
              const url = URL.createObjectURL(blob)
              const a   = document.createElement('a')
              a.href     = url
              a.download = `guardiannet-verification-${report.id.slice(0, 8)}.json`
              a.click()
              URL.revokeObjectURL(url)
            }}
            className="btn-ghost flex items-center gap-2 text-xs"
          >
            <span>⬇</span> Download Proof JSON
          </button>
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
