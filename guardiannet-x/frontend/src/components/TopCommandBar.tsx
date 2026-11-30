import { useState } from 'react'
import { Play, RotateCcw, FileCheck, Loader2, ChevronDown, FlaskConical, ExternalLink, Terminal } from 'lucide-react'
import type { ScanStage, LabProfileOut, ProfileId } from '../types/api'

interface Props {
  stage?: ScanStage | 'IDLE'
  pct?: number
  running: boolean
  verifCount?: number
  activeProfile?: ProfileId | null
  profiles?: LabProfileOut[]
  switching?: boolean
  isLiveMode?: boolean
  consoleOpen?: boolean
  onToggleConsole?: () => void
  onToggleLiveMode?: (live: boolean) => void
  onRunScan: () => void
  onResetLab: () => void
  onOpenVerif?: () => void
  onSwitchProfile?: (id: ProfileId) => void
  onNavigateHome?: () => void
}

export default function TopCommandBar({
  stage = 'DISCOVER',
  pct = 0,
  running,
  verifCount = 0,
  activeProfile = null,
  profiles = [],
  switching = false,
  isLiveMode = true,
  consoleOpen = false,
  onToggleConsole,
  onToggleLiveMode,
  onRunScan,
  onResetLab,
  onOpenVerif,
  onSwitchProfile,
  onNavigateHome,
}: Props) {
  const [profileOpen, setProfileOpen] = useState(false)
  const active = profiles.find(p => p.id === activeProfile) ?? profiles[0]

  return (
    <header className="sticky top-0 z-50 h-[54px] bg-[#070d1d]/90 border-b border-cyan-500/20 flex items-center justify-between px-4 select-none backdrop-blur-xl shadow-[0_4px_24px_rgba(0,0,0,0.6)]">
      {/* Left: Emblem, Brand & Subnet Strip */}
      <div className="flex items-center gap-3">
        {/* Back to Opening Page Button */}
        {onNavigateHome && (
          <button
            onClick={onNavigateHome}
            className="h-7 px-2.5 rounded-lg bg-[#071328] border border-cyan-500/40 text-cyan-300 hover:text-white hover:bg-cyan-950/70 hover:border-cyan-300 font-mono text-[10px] font-bold transition-all flex items-center gap-1.5 shadow-[0_0_10px_rgba(34,211,238,0.25)] active:scale-95"
            title="Return to Opening Page (/)"
            type="button"
          >
            <span className="material-symbols-outlined text-[14px]">arrow_back</span>
            <span className="hidden sm:inline">Opening Page</span>
          </button>
        )}

        {/* Glowing Hex-Shield Emblem & Title */}
        <div className="flex items-center gap-3">
          <div className="relative w-8 h-8 flex items-center justify-center">
            <svg
              className="w-8 h-8 text-cyan-400 drop-shadow-[0_0_8px_rgba(34,211,238,0.6)]"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.8"
              viewBox="0 0 24 24"
            >
              <path
                d="M12 2L3 7v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V7l-9-5z"
                fill="#081428"
              />
              <path
                d="M12 2L3 7v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V7l-9-5z"
                stroke="#22d3ee"
                strokeWidth="1.6"
              />
              <path
                d="M12 7l4 4-4 4-4-4 4-4z"
                fill="#22d3ee"
                fillOpacity="0.3"
                stroke="#22d3ee"
                strokeWidth="1.2"
              />
            </svg>
            <span className="absolute w-2 h-2 rounded-full bg-cyan-300 animate-ping" />
          </div>
          <div className="flex flex-col">
            <div className="flex items-center gap-1.5">
              <span className="font-headline text-[15px] font-extrabold tracking-wider text-white drop-shadow-[0_0_12px_rgba(34,211,238,0.4)]">
                GUARDIANNET
              </span>
              <span className="font-mono text-[13px] font-bold text-cyan-400 px-1 py-0.2 rounded bg-cyan-950/60 border border-cyan-500/40">
                X
              </span>
            </div>
            <span className="font-mono text-[8px] text-slate-400 tracking-widest uppercase">
              Predict · Simulate · Stop
            </span>
          </div>
        </div>

        {/* Hackathon & Lab Telemetry Subnet Strip */}
        <div className="hidden lg:flex items-center gap-2 pl-3 border-l border-slate-800 shrink-0">
          <span className="px-2 py-0.5 rounded bg-slate-900/90 border border-slate-700/60 font-mono text-[10px] text-cyan-300/90 font-semibold tracking-widest uppercase shadow-inner whitespace-nowrap shrink-0">
            TEAM HASH • 13TH PROTOCOL
          </span>
          <div className="flex items-center gap-1.5 px-2.5 py-0.5 rounded bg-[#091122] border border-cyan-500/20 whitespace-nowrap shrink-0">
            <span className="material-symbols-outlined text-[13px] text-cyan-400">hub</span>
            <span className="font-mono text-[10px] text-slate-400">3-TIER LAB:</span>
            <span className="font-mono text-[10px] text-cyan-400 font-medium">dmz_net</span>
            <span className="text-slate-600 text-[9px]">•</span>
            <span className="font-mono text-[10px] text-emerald-400 font-medium">internal_net</span>
            <span className="text-slate-600 text-[9px]">•</span>
            <span className="font-mono text-[10px] text-amber-400 font-medium">mgmt_net</span>
          </div>
        </div>

        {/* Profile Selector (if available) */}
        {profiles.length > 0 && active && onSwitchProfile && (
          <div className="relative hidden xl:block">
            <button
              onClick={() => setProfileOpen(prev => !prev)}
              disabled={running || switching}
              className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#091122] border border-slate-800 text-[10px] font-mono text-slate-300 hover:border-cyan-500/40 transition-colors"
            >
              <FlaskConical size={12} className="text-cyan-400" />
              <span>{active.name}</span>
              <ChevronDown size={11} className="text-slate-500" />
            </button>
            {profileOpen && (
              <div className="absolute left-0 top-full mt-1 w-64 bg-[#0a1428] border border-cyan-500/30 rounded-lg shadow-xl z-50 p-1">
                {profiles.map(p => (
                  <button
                    key={p.id}
                    onClick={() => {
                      onSwitchProfile(p.id)
                      setProfileOpen(false)
                    }}
                    className={`w-full text-left px-2.5 py-1.5 rounded text-[11px] font-mono flex items-center justify-between transition-colors ${
                      p.id === activeProfile
                        ? 'bg-cyan-950/80 text-cyan-300 border border-cyan-500/40'
                        : 'text-slate-400 hover:text-white hover:bg-slate-800'
                    }`}
                  >
                    <span>{p.name}</span>
                    <span className="text-[9px] px-1 rounded bg-slate-900 border border-slate-800 text-slate-400">
                      {p.risk_level}
                    </span>
                  </button>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Right Command Controls */}
      <div className="flex items-center gap-3">
        {/* SSE Pill */}
        <div className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#09152a] border border-emerald-500/40 shadow-[0_0_12px_rgba(52,211,153,0.15)]">
          <span className="relative flex h-2 w-2">
            <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75" />
            <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-400" />
          </span>
          <span className="font-mono text-[10px] font-bold tracking-wider text-emerald-400 uppercase">
            SSE :8000 LIVE
          </span>
        </div>

        {/* Segmented Live/Replay Switcher */}
        <div className="hidden sm:flex items-center p-0.5 rounded-lg bg-[#091224] border border-slate-800">
          <button
            onClick={() => onToggleLiveMode?.(true)}
            className={`px-2.5 py-1 rounded font-mono text-[10px] font-bold transition-all ${
              isLiveMode
                ? 'text-cyan-200 bg-cyan-950/80 border border-cyan-500/40 shadow-[0_0_10px_rgba(34,211,238,0.25)]'
                : 'text-slate-400 hover:text-white'
            }`}
            type="button"
          >
            Live Stream
          </button>
          <button
            onClick={() => onToggleLiveMode?.(false)}
            className={`px-2.5 py-1 rounded font-mono text-[10px] font-bold transition-all ${
              !isLiveMode
                ? 'text-cyan-200 bg-cyan-950/80 border border-cyan-500/40 shadow-[0_0_10px_rgba(34,211,238,0.25)]'
                : 'text-slate-400 hover:text-white'
            }`}
            type="button"
          >
            Demo Replay
          </button>
        </div>

        {/* Verification Report Pill if available */}
        {verifCount > 0 && onOpenVerif && (
          <button
            onClick={onOpenVerif}
            className="h-7 px-2.5 rounded bg-emerald-950/60 border border-emerald-500/40 text-emerald-300 font-mono text-[11px] font-bold transition-all flex items-center gap-1.5 hover:bg-emerald-900/60"
            title="Open verified remediation proof diff"
          >
            <FileCheck size={13} className="text-emerald-400" />
            <span>Proof ({verifCount})</span>
          </button>
        )}

        {/* Action Buttons */}
        <div className="flex items-center gap-2">
          {onToggleConsole && (
            <button
              onClick={onToggleConsole}
              className={`h-7 px-2.5 rounded font-mono text-[11px] font-bold transition-all flex items-center gap-1.5 shadow-sm active:scale-95 ${
                consoleOpen
                  ? 'bg-cyan-950 border border-cyan-400 text-cyan-200 shadow-[0_0_10px_rgba(34,211,238,0.3)]'
                  : 'bg-[#0b162c] border border-slate-700/80 hover:border-cyan-500/40 text-slate-300 hover:text-white'
              }`}
              type="button"
              title="Toggle Live Scanner Console"
            >
              <Terminal size={12} className={consoleOpen ? 'text-cyan-400' : 'text-slate-400'} />
              <span className="hidden sm:inline">Terminal</span>
              {running && <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-ping" />}
            </button>
          )}

          <button
            onClick={onResetLab}
            className="h-7 px-2.5 rounded bg-[#0b162c] border border-slate-700/80 hover:border-slate-500 text-slate-300 hover:text-white font-mono text-[11px] transition-all flex items-center gap-1.5 shadow-sm active:scale-95"
            type="button"
            title="Reset lab to vulnerable baseline state"
          >
            <RotateCcw size={13} className="text-cyan-400" />
            <span className="hidden sm:inline">Reset Lab</span>
          </button>

          <button
            onClick={onRunScan}
            disabled={running}
            style={{ backgroundColor: '#22d3ee', color: '#030712' }}
            className="h-7 px-3 rounded font-mono text-[11px] font-black transition-all shadow-[0_0_16px_rgba(34,211,238,0.6)] flex items-center gap-1.5 active:scale-95 disabled:opacity-50"
            type="button"
          >
            {running ? (
              <>
                <Loader2 size={13} className="animate-spin text-[#030712]" />
                <span>Scanning {pct}%</span>
              </>
            ) : (
              <>
                <span className="material-symbols-outlined text-[15px] animate-spin text-[#030712]" style={{ animationDuration: '4s' }}>
                  radar
                </span>
                <span>Run Full Scan</span>
              </>
            )}
          </button>
        </div>

        {/* NovaCorp Portal Link */}
        <a
          href="http://localhost:3000"
          target="_blank"
          rel="noopener noreferrer"
          className="h-7 px-2.5 rounded bg-amber-950/40 border border-amber-500/40 text-amber-300 hover:text-white hover:bg-amber-900/50 font-mono text-[11px] font-bold transition-all flex items-center gap-1.5 shadow-sm"
          title="Open NovaCorp Employee Hub on port 3000"
        >
          <ExternalLink size={12} className="text-amber-400" />
          <span className="hidden sm:inline">NovaCorp (:3000)</span>
        </a>
      </div>
    </header>
  )
}
