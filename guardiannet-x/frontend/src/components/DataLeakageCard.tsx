/**
 * GuardianNet X — Data Leakage Risk Card
 * Shows masked/redacted evidence of sensitive data exposure.
 * Used in AiRemediationDrawer (before fix) and VerificationDiffModal (before vs after).
 */
import { useState } from 'react'
import { Database, ChevronDown, ChevronUp, ShieldOff, ShieldCheck } from 'lucide-react'
import type { DataLeakageSummary, ExposedDataAsset } from '../types/api'

const CLASS_COLORS: Record<string, string> = {
  'FINANCIAL / PII':       'text-crimson',
  'PII / FINANCIAL':       'text-crimson',
  'CREDENTIALS / API_KEYS':'text-orange-400',
  'CREDENTIALS / CONFIG':  'text-orange-400',
  'CONFIG / CREDENTIALS':  'text-orange-400',
  'PII':                   'text-crimson',
  'FINANCIAL':             'text-crimson',
  'CREDENTIALS':           'text-orange-400',
  'CONFIG':                'text-amber',
}

function classColor(dc: string) {
  return CLASS_COLORS[dc] ?? 'text-amber'
}

interface ExposureRowProps {
  exposure: ExposedDataAsset
}

function ExposureRow({ exposure }: ExposureRowProps) {
  const [expanded, setExpanded] = useState(false)
  const color = classColor(exposure.data_class)

  return (
    <div className="border border-border/60 rounded-lg overflow-hidden">
      <button
        className="w-full flex items-center justify-between px-3 py-2 bg-muted/20 hover:bg-muted/30 transition-colors text-left"
        onClick={() => setExpanded(v => !v)}
      >
        <div className="flex items-center gap-2 min-w-0">
          <Database size={12} className={color} />
          <span className="text-xs font-bold text-white truncate">{exposure.asset_hostname}</span>
          <span className={`text-[9px] font-bold px-1.5 py-0.5 rounded-full border shrink-0 ${
            exposure.severity === 'CRITICAL'
              ? 'bg-crimson/20 text-crimson border-crimson/40'
              : 'bg-amber/20 text-amber border-amber/40'
          }`}>
            {exposure.severity}
          </span>
        </div>
        <div className="flex items-center gap-2 shrink-0 ml-2">
          <span className={`text-[9px] font-bold ${color}`}>{exposure.data_class}</span>
          {exposure.record_count > 0 && (
            <span className="text-[9px] text-subtext">{exposure.record_count} exposed</span>
          )}
          {expanded ? <ChevronUp size={12} className="text-subtext" /> : <ChevronDown size={12} className="text-subtext" />}
        </div>
      </button>

      {expanded && (
        <div className="px-3 py-2 bg-canvas/60 border-t border-border/40">
          <p className="text-[9px] text-subtext mb-1.5 leading-relaxed">{exposure.leak_vector}</p>
          <pre className="text-[9px] text-cyan/80 font-mono bg-canvas rounded p-2 overflow-x-auto leading-relaxed whitespace-pre-wrap">
            {exposure.redacted_proof}
          </pre>
        </div>
      )}
    </div>
  )
}

interface Props {
  leakage:  DataLeakageSummary | null
  blocked?: boolean   // true = after remediation (show BLOCKED state)
  compact?: boolean   // compact mode for narrow drawers
}

export default function DataLeakageCard({ leakage, blocked = false, compact = false }: Props) {
  const [expanded, setExpanded] = useState(!compact)

  if (blocked) {
    return (
      <div className="bg-emerald/10 border border-emerald/30 rounded-xl p-3">
        <div className="flex items-center gap-2 mb-1">
          <ShieldCheck className="text-emerald" size={15} />
          <span className="text-sm font-bold text-emerald">0 Records Exposed</span>
          <span className="text-[9px] bg-emerald/20 text-emerald border border-emerald/40 px-1.5 py-0.5 rounded-full font-bold ml-auto">
            BLOCKED
          </span>
        </div>
        <p className="text-[10px] text-subtext">
          Attack path is BLOCKED — data exfiltration route closed.
          No sensitive records accessible from the entry point.
        </p>
      </div>
    )
  }

  if (!leakage || leakage.total_exposures === 0) {
    return (
      <div className="bg-muted/20 border border-border rounded-xl p-3">
        <div className="flex items-center gap-2">
          <ShieldCheck className="text-safe-green" size={13} />
          <span className="text-xs text-subtext">No data leakage detected</span>
        </div>
      </div>
    )
  }

  const severityColor = leakage.severity === 'CRITICAL' ? 'text-crimson border-crimson/40 bg-crimson/10'
    : leakage.severity === 'HIGH' ? 'text-orange-400 border-orange-400/40 bg-orange-400/10'
    : 'text-amber border-amber/40 bg-amber/10'

  return (
    <div className={`border rounded-xl overflow-hidden ${severityColor}`}>
      {/* Header */}
      <button
        className="w-full flex items-center justify-between px-3 py-2.5 hover:brightness-110 transition-all"
        onClick={() => setExpanded(v => !v)}
      >
        <div className="flex items-center gap-2">
          <ShieldOff size={14} />
          <span className="text-xs font-bold">
            Data Leakage Risk
          </span>
          <span className={`text-[9px] font-bold px-1.5 py-0.5 rounded-full border ${severityColor}`}>
            {leakage.severity}
          </span>
        </div>
        <div className="flex items-center gap-2">
          <span className="text-[10px] font-bold">
            {leakage.total_exposures} vector{leakage.total_exposures !== 1 ? 's' : ''}
          </span>
          {expanded ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
        </div>
      </button>

      {expanded && (
        <div className="px-3 pb-3 bg-canvas/40 border-t border-current/20 flex flex-col gap-2">
          {/* Summary */}
          <p className="text-[10px] text-subtext leading-relaxed mt-2">
            {leakage.summary}
          </p>

          {/* Data classes */}
          <div className="flex flex-wrap gap-1">
            {leakage.data_classes.map(dc => (
              <span key={dc} className={`text-[9px] font-bold px-1.5 py-0.5 rounded border ${
                classColor(dc)
              } bg-current/10 border-current/30`}>
                {dc}
              </span>
            ))}
          </div>

          {/* Individual exposures */}
          <div className="flex flex-col gap-1.5 mt-1">
            {leakage.exposures.map((e, i) => (
              <ExposureRow key={i} exposure={e} />
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
