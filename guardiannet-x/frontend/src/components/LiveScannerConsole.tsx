import { useEffect, useRef, useState } from 'react'
import { Terminal, Trash2, X, ChevronDown, ChevronUp, Pause, Play, ShieldAlert } from 'lucide-react'
import type { ScanProgressEvent } from '../types/api'

const STAGE_COLORS: Record<string, { text: string; bg: string; border: string }> = {
  DISCOVER: { text: '#22d3ee', bg: 'rgba(34, 211, 238, 0.12)', border: 'rgba(34, 211, 238, 0.4)' },
  ASSESS: { text: '#fbbf24', bg: 'rgba(251, 191, 36, 0.12)', border: 'rgba(251, 191, 36, 0.4)' },
  CORRELATE: { text: '#818cf8', bg: 'rgba(129, 140, 248, 0.12)', border: 'rgba(129, 140, 248, 0.4)' },
  PREDICT: { text: '#f472b6', bg: 'rgba(244, 114, 182, 0.12)', border: 'rgba(244, 114, 182, 0.4)' },
  COMPLETED: { text: '#34d399', bg: 'rgba(52, 211, 153, 0.12)', border: 'rgba(52, 211, 153, 0.4)' },
  FAILED: { text: '#fb7185', bg: 'rgba(251, 113, 133, 0.12)', border: 'rgba(251, 113, 133, 0.4)' },
}

interface Props {
  events: ScanProgressEvent[]
  running: boolean
  activeTarget?: string
  activeEngine?: string
  stage?: string
  pct?: number
  onClose?: () => void
}

export default function LiveScannerConsole({
  events,
  running,
  activeTarget,
  activeEngine,
  stage = 'DISCOVER',
  pct = 0,
  onClose,
}: Props) {
  const bottomRef = useRef<HTMLDivElement>(null)
  const scrollRef = useRef<HTMLDivElement>(null)
  const [pinned, setPinned] = useState(true)
  const [cleared, setCleared] = useState(0)

  // Auto-scroll when pinned and new events arrive
  useEffect(() => {
    if (pinned) {
      bottomRef.current?.scrollIntoView({ behavior: 'smooth' })
    }
  }, [events.length, pinned])

  function handleScroll() {
    const el = scrollRef.current
    if (!el) return
    const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 36
    setPinned(atBottom)
  }

  const visibleEvents = events.slice(cleared)

  return (
    <div className="bg-[#050c1b]/98 border border-cyan-500/30 rounded-xl flex flex-col shadow-2xl backdrop-blur-xl overflow-hidden transition-all duration-200">
      {/* ── Terminal Header ─────────────────────────────────────────── */}
      <div className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2 bg-[#09152b] border-b border-slate-800 shrink-0">
        <div className="flex items-center gap-2.5">
          <div className="flex items-center gap-1.5 px-2 py-0.5 rounded bg-cyan-950/80 border border-cyan-500/40 font-mono text-[10px] font-bold text-cyan-300">
            <Terminal size={13} className="text-cyan-400" />
            <span>LIVE SCANNER TELEMETRY CONSOLE</span>
          </div>

          {running ? (
            <span className="flex items-center gap-1.5 px-2 py-0.5 rounded bg-emerald-950/60 border border-emerald-500/40 font-mono text-[10px] text-emerald-300 font-bold animate-pulse">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 shadow-[0_0_8px_#34d399]" />
              STREAMING ({pct}%)
            </span>
          ) : (
            <span className="font-mono text-[10px] text-slate-500">IDLE / READY</span>
          )}

          {activeTarget && (
            <div className="hidden md:flex items-center gap-1 text-[11px] font-mono">
              <span className="text-slate-500">TARGET:</span>
              <span className="text-amber-300 font-bold">{activeTarget}</span>
            </div>
          )}

          {activeEngine && (
            <div className="hidden lg:flex items-center gap-1 text-[11px] font-mono">
              <span className="text-slate-500">ENGINE:</span>
              <span className="text-cyan-300">{activeEngine}</span>
            </div>
          )}
        </div>

        {/* Right Controls */}
        <div className="flex items-center gap-2">
          {!pinned && (
            <button
              onClick={() => {
                setPinned(true)
                bottomRef.current?.scrollIntoView({ behavior: 'smooth' })
              }}
              className="text-[10px] font-mono text-amber-300 bg-amber-950/60 border border-amber-500/40 px-2 py-0.5 rounded hover:bg-amber-900/60 transition-colors flex items-center gap-1 cursor-pointer"
            >
              <span>↓ Jump to Latest</span>
            </button>
          )}

          {events.length > 0 && (
            <button
              onClick={() => {
                setCleared(events.length)
                setPinned(true)
              }}
              className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700/80 text-slate-400 hover:text-white hover:border-slate-500 font-mono text-[10px] transition-all flex items-center gap-1"
              title="Clear terminal output"
              type="button"
            >
              <Trash2 size={11} />
              <span>Clear</span>
            </button>
          )}

          {onClose && (
            <button
              onClick={onClose}
              className="p-1 rounded text-slate-400 hover:text-white hover:bg-slate-800 transition-colors"
              title="Close terminal"
              type="button"
            >
              <X size={14} />
            </button>
          )}
        </div>
      </div>

      {/* ── Active Target HUD Strip (When Scanning) ──────────────────── */}
      {running && (
        <div className="px-3.5 py-1.5 bg-[#071124] border-b border-cyan-500/20 flex items-center justify-between gap-3 text-[10.5px] font-mono">
          <div className="flex items-center gap-2 text-cyan-200">
            <span className="material-symbols-outlined text-[13px] text-cyan-400 animate-spin">
              radar
            </span>
            <span className="font-bold text-cyan-400 uppercase">Phase: {stage}</span>
            <span className="text-slate-600">•</span>
            <span>Target: <strong className="text-amber-300">{activeTarget || 'Scanning Subnets...'}</strong></span>
          </div>
          <div className="hidden sm:block text-slate-400 truncate text-[10px]">
            Engine: <strong className="text-cyan-300 font-normal">{activeEngine || 'Nmap & Trivy & Web DAST'}</strong>
          </div>
        </div>
      )}

      {/* ── Terminal Event Log Lines ──────────────────────────────────── */}
      <div
        ref={scrollRef}
        onScroll={handleScroll}
        className="overflow-y-auto px-3.5 py-2 font-mono text-[11px] leading-relaxed max-h-[240px] min-h-[120px] bg-[#040814]"
      >
        {visibleEvents.length === 0 ? (
          <div className="py-6 text-center text-slate-500 text-[11px] italic">
            {events.length > 0
              ? 'Console cleared. Running scan output will appear here.'
              : 'Waiting for scan… click "Run Full Scan" in the command bar to inspect live Docker subnets.'}
          </div>
        ) : (
          visibleEvents.map((e, i) => {
            const colors = STAGE_COLORS[e.stage] ?? {
              text: '#94a3b8',
              bg: 'rgba(148, 163, 184, 0.1)',
              border: '#475569',
            }

            return (
              <div
                key={i + cleared}
                className="flex items-start gap-2 py-0.5 border-b border-slate-900/40 hover:bg-[#071328] transition-colors"
              >
                <span className="shrink-0 text-slate-500 text-[10px] tabular-nums select-none mt-0.5">
                  {new Date(e.timestamp).toLocaleTimeString()}
                </span>
                <span
                  className="shrink-0 font-bold text-[9px] px-1.5 py-0.2 rounded text-center tracking-wider uppercase border"
                  style={{
                    color: colors.text,
                    backgroundColor: colors.bg,
                    borderColor: colors.border,
                  }}
                >
                  {e.stage}
                </span>
                <span className="text-slate-200 break-all flex-1 selection:bg-cyan-500 selection:text-black">
                  {e.log_line}
                </span>
                {e.error && (
                  <span className="text-rose-400 font-bold shrink-0 flex items-center gap-1">
                    <ShieldAlert size={12} />
                    <span>[ERR: {e.error}]</span>
                  </span>
                )}
              </div>
            )
          })
        )}
        <div ref={bottomRef} />
      </div>
    </div>
  )
}
