import { Terminal, ShieldAlert, CheckCircle2, ChevronRight, Play } from 'lucide-react'
import type { PipelineStage } from '../types/guardiannet'
import { PIPELINE_STAGES } from '../data/mockTelemetry'

interface Props {
  stages?: PipelineStage[]
  activeStep?: number
  running?: boolean
  stageName?: string
  pct?: number
  activeTarget?: string
  activeEngine?: string
  latestLog?: string
  consoleOpen?: boolean
  onToggleConsole?: () => void
  onSelectStage?: (step: number) => void
}

export default function DefensePipelineBar({
  stages = PIPELINE_STAGES,
  activeStep = 5,
  running = false,
  stageName = 'DISCOVER',
  pct = 0,
  activeTarget = 'Docker Lab Subnets',
  activeEngine = 'Multi-Tier Scanner',
  latestLog = '',
  consoleOpen = false,
  onToggleConsole,
  onSelectStage,
}: Props) {
  return (
    <div className="w-full bg-[#070e1e]/95 border border-cyan-500/25 rounded-xl shadow-[0_4px_20px_rgba(0,0,0,0.5)] backdrop-blur-xl overflow-hidden select-none transition-all duration-200">
      {/* ── Top Strip: 7-Stage Stepper Track ──────────────────────────── */}
      <div className="flex items-center justify-between px-2.5 py-1.5 gap-1 overflow-x-auto scrollbar-none">
        {stages.map((stage, idx) => {
          const isDone = stage.status === 'done' || stage.step < activeStep
          const isActive = stage.step === activeStep
          const isPending = stage.status === 'pending' || stage.step > activeStep

          return (
            <div key={stage.step} className="flex items-center gap-1 flex-1 min-w-0">
              {isActive ? (
                /* Active Stage (Glowing Pulsing Cyan) */
                <div
                  onClick={() => onSelectStage?.(stage.step)}
                  className="flex items-center gap-1.5 flex-1 px-1.5 py-1 rounded-lg bg-cyan-950/90 border border-cyan-400 shadow-[0_0_14px_rgba(34,211,238,0.4)] cursor-pointer transition-all min-w-0"
                >
                  <span className="w-4 h-4 rounded-full bg-cyan-400 text-black flex items-center justify-center font-bold text-[9px] animate-pulse shrink-0 shadow-[0_0_8px_#22d3ee]">
                    <span className="material-symbols-outlined text-[11px] font-black">radar</span>
                  </span>
                  <div className="flex flex-col min-w-0 flex-1">
                    <div className="flex items-center gap-1">
                      <span className="font-mono text-[9.5px] text-cyan-200 font-black tracking-wider truncate">
                        {stage.name}
                      </span>
                      {running && (
                        <span className="w-1.5 h-1.5 rounded-full bg-cyan-300 animate-ping shrink-0" />
                      )}
                    </div>
                    <span className="font-mono text-[7.5px] text-cyan-400 truncate">
                      {running ? `Scanning (${pct}%)` : stage.subtext}
                    </span>
                  </div>
                </div>
              ) : isDone ? (
                /* Completed Stage (Emerald Green) */
                <div
                  onClick={() => onSelectStage?.(stage.step)}
                  className="flex items-center gap-1.5 flex-1 px-1.5 py-1 rounded-lg bg-[#0a1826]/70 border border-emerald-500/30 hover:border-emerald-400/60 cursor-pointer transition-all hover:bg-emerald-950/40 min-w-0"
                >
                  <span className="w-4 h-4 rounded-full bg-emerald-500 text-black flex items-center justify-center font-bold text-[9px] shadow-[0_0_6px_rgba(52,211,153,0.4)] shrink-0">
                    <span className="material-symbols-outlined text-[10px] font-black">check</span>
                  </span>
                  <div className="flex flex-col min-w-0 flex-1">
                    <span className="font-mono text-[9.5px] text-emerald-300 font-bold tracking-wider truncate">
                      {stage.name}
                    </span>
                    <span className="font-mono text-[7.5px] text-slate-400 truncate">
                      {stage.subtext}
                    </span>
                  </div>
                </div>
              ) : (
                /* Pending Stage (Dimmed) */
                <div
                  onClick={() => onSelectStage?.(stage.step)}
                  className="flex items-center gap-1.5 flex-1 px-1.5 py-1 rounded-lg bg-[#070c18]/50 border border-slate-800/80 opacity-60 hover:opacity-90 cursor-pointer transition-all min-w-0"
                >
                  <span className="w-4 h-4 rounded-full bg-slate-800 text-slate-400 flex items-center justify-center font-mono font-bold text-[9px] shrink-0">
                    {stage.step}
                  </span>
                  <div className="flex flex-col min-w-0 flex-1">
                    <span className="font-mono text-[9.5px] text-slate-400 font-bold tracking-wider truncate">
                      {stage.name}
                    </span>
                    <span className="font-mono text-[7.5px] text-slate-500 truncate">
                      {stage.subtext}
                    </span>
                  </div>
                </div>
              )}

              {idx < stages.length - 1 && (
                <span className="material-symbols-outlined text-slate-700 text-[11px] shrink-0 select-none">
                  chevron_right
                </span>
              )}
            </div>
          )
        })}
      </div>

      {/* ── Progress Track (Animated Cyan Bar) ─────────────────────────── */}
      <div className="relative h-1 w-full bg-slate-900 overflow-hidden border-t border-slate-800/80">
        <div
          className="absolute inset-y-0 left-0 bg-gradient-to-r from-cyan-600 via-cyan-400 to-emerald-400 transition-all duration-500 shadow-[0_0_10px_rgba(34,211,238,0.8)]"
          style={{ width: `${running ? Math.max(pct, 5) : 100}%` }}
        />
      </div>

      {/* ── Live Scanner Status HUD Banner (Active During Scan or Toggleable) ── */}
      <div className="px-3.5 py-1.5 bg-[#050a16] border-t border-cyan-500/15 flex flex-wrap items-center justify-between gap-2.5 text-[11px] font-mono">
        <div className="flex items-center gap-2.5 flex-wrap min-w-0">
          {running ? (
            <div className="flex items-center gap-1.5 px-2 py-0.5 rounded bg-cyan-950/80 border border-cyan-400 text-cyan-200 text-[10px] font-bold animate-pulse">
              <span className="w-2 h-2 rounded-full bg-cyan-400 animate-ping" />
              <span>LIVE SCAN IN PROGRESS ({pct}%)</span>
            </div>
          ) : (
            <div className="flex items-center gap-1.5 px-2 py-0.5 rounded bg-emerald-950/60 border border-emerald-500/40 text-emerald-300 text-[10px] font-bold">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
              <span>PIPELINE ARMED &amp; SYNCHRONIZED</span>
            </div>
          )}

          {/* Active Target */}
          <div className="flex items-center gap-1 text-[10.5px]">
            <span className="text-slate-500">TARGET:</span>
            <span className="text-amber-300 font-bold px-1.5 py-0.2 rounded bg-amber-950/40 border border-amber-500/30">
              {activeTarget}
            </span>
          </div>

          {/* Active Engine */}
          <div className="hidden md:flex items-center gap-1 text-[10.5px]">
            <span className="text-slate-500">ENGINE:</span>
            <span className="text-cyan-300 font-semibold px-1.5 py-0.2 rounded bg-cyan-950/40 border border-cyan-500/30">
              {activeEngine}
            </span>
          </div>

          {/* Latest Log Preview */}
          {latestLog && (
            <div className="hidden lg:flex items-center gap-1 text-[10px] text-slate-400 truncate max-w-[500px]">
              <span className="text-slate-600">•</span>
              <span className="truncate text-slate-300 italic">{latestLog}</span>
            </div>
          )}
        </div>

        {/* Console Toggle Button */}
        {onToggleConsole && (
          <button
            onClick={onToggleConsole}
            className={`h-6 px-2.5 rounded font-mono text-[10px] font-bold transition-all flex items-center gap-1.5 cursor-pointer shadow-sm ${
              consoleOpen
                ? 'bg-cyan-950 border border-cyan-400 text-cyan-200 shadow-[0_0_10px_rgba(34,211,238,0.3)]'
                : 'bg-[#09152b] border border-slate-700 hover:border-cyan-500/40 text-slate-300 hover:text-white'
            }`}
            type="button"
            title="Toggle live scanner telemetry terminal drawer"
          >
            <Terminal size={12} className={consoleOpen ? 'text-cyan-400' : 'text-slate-400'} />
            <span>{consoleOpen ? 'Hide Terminal' : 'Live Scanner Console'}</span>
            {running && (
              <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-ping ml-0.5" />
            )}
          </button>
        )}
      </div>
    </div>
  )
}
