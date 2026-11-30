import { useState } from 'react'
import type { TelemetryEvent } from '../types/guardiannet'
import { TELEMETRY_STREAM_EVENTS } from '../data/mockTelemetry'

interface Props {
  events?: TelemetryEvent[]
  onSelectNode?: (nodeId: string) => void
}

type FilterCategory = 'all' | 'infra' | 'osint_docs'

export default function LiveTelemetryStream({
  events = TELEMETRY_STREAM_EVENTS,
  onSelectNode,
}: Props) {
  const [filter, setFilter] = useState<FilterCategory>('all')

  const filteredEvents = events.filter(e => {
    if (filter === 'all') return true
    if (filter === 'infra') return e.category === 'infra'
    if (filter === 'osint_docs') return e.category === 'identity' || e.category === 'docs'
    return true
  })

  return (
    <div className="bg-[#080f1f]/95 border border-slate-800 rounded-xl p-3.5 shadow-lg flex flex-col backdrop-blur-xl">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 pb-2.5 mb-2 border-b border-slate-800/80">
        <div className="flex items-center gap-2">
          <span className="material-symbols-outlined text-[17px] text-cyan-400">sensors</span>
          <span className="font-headline text-[13px] text-white font-bold tracking-tight">
            Live Telemetry Stream
          </span>
        </div>

        {/* Filter Pills */}
        <div className="flex items-center gap-1 bg-[#060b17] border border-slate-800 p-0.5 rounded-lg">
          <button
            onClick={() => setFilter('all')}
            className={`px-2 py-0.5 rounded font-mono text-[9px] font-bold transition-all ${
              filter === 'all'
                ? 'bg-cyan-950/80 border border-cyan-500/40 text-cyan-300'
                : 'text-slate-400 hover:text-white'
            }`}
            type="button"
          >
            All ({events.length})
          </button>
          <button
            onClick={() => setFilter('infra')}
            className={`px-2 py-0.5 rounded font-mono text-[9px] font-bold transition-all ${
              filter === 'infra'
                ? 'bg-cyan-950/80 border border-cyan-500/40 text-cyan-300'
                : 'text-slate-400 hover:text-white'
            }`}
            type="button"
          >
            Infra &amp; CVEs
          </button>
          <button
            onClick={() => setFilter('osint_docs')}
            className={`px-2 py-0.5 rounded font-mono text-[9px] font-bold transition-all ${
              filter === 'osint_docs'
                ? 'bg-cyan-950/80 border border-cyan-500/40 text-cyan-300'
                : 'text-slate-400 hover:text-white'
            }`}
            type="button"
          >
            OSINT &amp; Docs
          </button>
        </div>
      </div>

      {/* Inset Event List */}
      <div className="flex flex-col gap-1.5 max-h-[220px] overflow-y-auto pr-1">
        {filteredEvents.map((evt, idx) => {
          const isCritical = evt.severity === 'CRITICAL'
          const isHigh = evt.severity === 'HIGH'

          return (
            <div
              key={evt.id}
              onClick={() => evt.nodeId && onSelectNode?.(evt.nodeId)}
              className={`border p-2 rounded-lg flex items-center justify-between gap-2 transition-all cursor-pointer group ${
                isCritical
                  ? 'bg-[#0c162b] border-rose-500/20 hover:border-rose-500/50'
                  : isHigh
                  ? 'bg-[#0c162b] border-amber-500/20 hover:border-amber-500/50'
                  : 'bg-[#0c162b] border-cyan-500/20 hover:border-cyan-500/50'
              }`}
            >
              <div className="flex items-center gap-2 min-w-0">
                <span
                  className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                    isCritical
                      ? 'bg-rose-500' + (idx === 0 ? ' animate-ping' : '')
                      : isHigh
                      ? 'bg-amber-400'
                      : 'bg-cyan-400'
                  }`}
                />
                <span
                  className={`px-1.5 py-0.2 rounded font-mono text-[8px] font-extrabold shrink-0 border ${
                    isCritical
                      ? 'bg-rose-500/20 border-rose-500/40 text-rose-300'
                      : isHigh
                      ? 'bg-amber-500/20 border-amber-500/40 text-amber-300'
                      : 'bg-cyan-500/20 border-cyan-500/40 text-cyan-300'
                  }`}
                >
                  {evt.tag}
                </span>
                <span className="font-mono text-[10px] text-slate-400 shrink-0">{evt.timestamp}</span>
                <span className="font-body text-[11px] text-slate-200 truncate group-hover:text-white">
                  {evt.message}
                </span>
              </div>
              <span className="material-symbols-outlined text-[14px] text-slate-500 group-hover:text-cyan-400 shrink-0 transition-colors">
                chevron_right
              </span>
            </div>
          )
        })}
      </div>
    </div>
  )
}
