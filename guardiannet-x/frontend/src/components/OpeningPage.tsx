import React from 'react'
import { Shield, ExternalLink, Activity, Terminal, KeyRound, FileSpreadsheet, Network } from 'lucide-react'

interface Props {
  onEnterWarRoom: () => void
  onNavigateToTab?: (tab: 'topology' | 'credentials' | 'documents') => void
  isBackendConnected?: boolean
}

export default function OpeningPage({
  onEnterWarRoom,
  onNavigateToTab,
  isBackendConnected = true,
}: Props) {
  return (
    <div className="relative w-screen h-screen min-h-[640px] overflow-hidden select-none bg-[#030a15] text-[#eaf8ff] font-sans flex flex-col justify-between">
      {/* ── Background Tactical Canvas ───────────────────────────────── */}
      <div
        className="absolute inset-0 pointer-events-none"
        style={{
          background:
            'radial-gradient(ellipse at 50% 32%, rgba(0, 133, 220, 0.24) 0%, rgba(0, 65, 120, 0.12) 36%, transparent 68%), radial-gradient(ellipse at 50% 100%, rgba(0, 87, 150, 0.16), transparent 50%), linear-gradient(180deg, #020711 0%, #06182a 52%, #020914 100%)',
        }}
      />

      {/* Grid Animation */}
      <div className="opening-grid" />

      {/* Scanline Animation */}
      <div className="opening-scan" />

      {/* Floating Twinkle Particles */}
      <div className="absolute inset-0 pointer-events-none z-[3]">
        <span className="particle" style={{ left: '12%', top: '24%', animationDelay: '-0.5s' }} />
        <span className="particle" style={{ left: '20%', top: '65%', animationDelay: '-1.8s' }} />
        <span className="particle" style={{ right: '14%', top: '22%', animationDelay: '-2.2s' }} />
        <span className="particle" style={{ right: '22%', top: '70%', animationDelay: '-0.9s' }} />
        <span className="particle" style={{ left: '35%', top: '15%', animationDelay: '-1.2s' }} />
        <span className="particle" style={{ right: '36%', top: '18%', animationDelay: '-2.5s' }} />
        <span className="particle" style={{ left: '8%', top: '48%', animationDelay: '-0.3s' }} />
        <span className="particle" style={{ right: '9%', top: '50%', animationDelay: '-1.5s' }} />
      </div>

      {/* Corner Sci-Fi HUD Brackets */}
      <div
        className="corner tl"
        style={{
          position: 'absolute',
          zIndex: 5,
          width: 26,
          height: 26,
          top: '4.5rem',
          left: '2rem',
          borderTop: '1px solid rgba(65,195,255,0.4)',
          borderLeft: '1px solid rgba(65,195,255,0.4)',
        }}
      />
      <div
        className="corner tr"
        style={{
          position: 'absolute',
          zIndex: 5,
          width: 26,
          height: 26,
          top: '4.5rem',
          right: '2rem',
          borderTop: '1px solid rgba(65,195,255,0.4)',
          borderRight: '1px solid rgba(65,195,255,0.4)',
        }}
      />
      <div
        className="corner bl"
        style={{
          position: 'absolute',
          zIndex: 5,
          width: 26,
          height: 26,
          bottom: '3.5rem',
          left: '2rem',
          borderBottom: '1px solid rgba(65,195,255,0.4)',
          borderLeft: '1px solid rgba(65,195,255,0.4)',
        }}
      />
      <div
        className="corner br"
        style={{
          position: 'absolute',
          zIndex: 5,
          width: 26,
          height: 26,
          bottom: '3.5rem',
          right: '2rem',
          borderBottom: '1px solid rgba(65,195,255,0.4)',
          borderRight: '1px solid rgba(65,195,255,0.4)',
        }}
      />

      {/* ── Top HUD Navigation Strip ─────────────────────────────────── */}
      <header className="relative z-20 flex items-center justify-between px-6 py-3.5 md:px-10 md:py-4 text-[10px] tracking-[2.2px] uppercase font-mono text-[#85b6d3]">
        <div className="flex items-center gap-3">
          <span className="w-2 h-2 rounded-full bg-[#42e4ff] shadow-[0_0_12px_#42e4ff] animate-ping" />
          <span className="font-bold text-white tracking-[2.5px]">CYBER DEFENCE SYSTEM</span>
          <span className="hidden md:inline-block text-slate-500">•</span>
          <span className="hidden md:inline-block px-2 py-0.5 rounded bg-[#09152a] border border-cyan-500/30 text-cyan-300 text-[9px] font-bold">
            TEAM HASH • 13TH PROTOCOL
          </span>
        </div>

        <div className="flex items-center gap-4">
          <div className="hidden sm:flex items-center gap-2 px-2.5 py-1 rounded bg-[#071122]/80 border border-slate-800 text-[9px]">
            <span className="text-slate-400">LAB:</span>
            <span className="text-cyan-400 font-semibold">dmz_net</span>
            <span className="text-slate-600">•</span>
            <span className="text-emerald-400 font-semibold">internal_net</span>
            <span className="text-slate-600">•</span>
            <span className="text-amber-400 font-semibold">mgmt_net</span>
          </div>
          <div className="flex items-center gap-2">
            <span className="font-semibold text-slate-300">SECURE NETWORK</span>
            <span className="w-2 h-2 rounded-full bg-[#42e4ff] shadow-[0_0_12px_#42e4ff] inline-block" />
          </div>
        </div>
      </header>

      {/* ── Main Hero Area: Clean Vertical Flow (Logo Above, Name Below) ─ */}
      <main className="relative z-20 flex-1 flex flex-col items-center justify-center px-4 py-2 my-auto">
        {/* 1. TOP: Majestic Cybersecurity Shield with Orbital Rings */}
        <div className="relative flex items-center justify-center mb-3 sm:mb-4">
          {/* Radial Halo Glow */}
          <div
            className="absolute rounded-full pointer-events-none"
            style={{
              width: 'min(450px, 50vw)',
              height: 'min(450px, 50vw)',
              background: 'radial-gradient(circle, rgba(0,166,255,0.26), rgba(0,111,215,0.08) 50%, transparent 72%)',
              filter: 'blur(24px)',
              animation: 'halopulse 5s ease-in-out infinite',
            }}
          />

          {/* Outer Pulse Ring */}
          <div
            className="absolute rounded-full border border-cyan-400/20 pointer-events-none"
            style={{
              width: 'min(410px, 46vw)',
              height: 'min(410px, 46vw)',
              boxShadow: 'inset 0 0 35px rgba(0,136,255,0.05), 0 0 30px rgba(0,145,255,0.05)',
              animation: 'ringpulse 5s ease-in-out infinite',
            }}
          >
            <span
              className="absolute w-[7px] h-[7px] rounded-full bg-[#65eaff] shadow-[0_0_14px_3px_rgba(42,192,255,0.9)]"
              style={{ top: '12%', left: '16%' }}
            />
            <span
              className="absolute w-[6px] h-[6px] rounded-full bg-[#65eaff] shadow-[0_0_12px_2px_rgba(42,192,255,0.9)]"
              style={{ right: '14%', bottom: '16%' }}
            />
          </div>

          {/* Inner Rotating Dashed Ring */}
          <div
            className="absolute rounded-full border border-dashed border-cyan-400/35 pointer-events-none"
            style={{
              width: 'min(330px, 37vw)',
              height: 'min(330px, 37vw)',
              animation: 'ringrotate 48s linear infinite',
            }}
          />

          {/* Central Luminous Shield Image — Increased Size for Prominence */}
          <img
            className="relative z-10 w-auto h-[210px] sm:h-[250px] md:h-[285px] lg:h-[310px] object-contain drop-shadow-[0_0_28px_rgba(25,177,255,0.5)] drop-shadow-[0_0_60px_rgba(0,107,255,0.25)] hover:scale-105 transition-transform duration-300 pointer-events-none"
            src="/assets/guardiannet-shield.png"
            alt="Luminous blue GuardianNet X cybersecurity shield"
            style={{
              animation: 'shieldfloat 7s ease-in-out infinite',
            }}
          />
        </div>

        {/* 2. BELOW THE LOGO: Brand Name, Tagline, Quote & Actions */}
        <div className="flex flex-col items-center text-center max-w-3xl">
          {/* Main Brand Title — Positioned cleanly BELOW the logo */}
          <h1
            className="font-extrabold tracking-[0.16em] leading-none text-[#f3faff] drop-shadow-[0_0_26px_rgba(39,186,255,0.35)] text-3xl sm:text-4xl md:text-5xl lg:text-[54px]"
            style={{ animation: 'brandreveal 1s 0.2s both' }}
          >
            GUARDIAN<span className="text-[#42e4ff] drop-shadow-[0_0_22px_rgba(50,220,255,0.55)]">NET</span> X
          </h1>

          {/* Tagline */}
          <div
            className="mt-2 text-[10px] sm:text-[11px] md:text-[12px] font-semibold tracking-[0.38em] uppercase text-[#b5e8fb] drop-shadow-[0_0_10px_rgba(66,228,255,0.35)]"
            style={{ animation: 'brandreveal 1s 0.3s both' }}
          >
            PREDICT. SIMULATE. STOP.
          </div>

          {/* Hero Quote */}
          <div
            className="max-w-[660px] mt-2.5 text-[11px] sm:text-[12px] md:text-[13px] leading-relaxed text-[#e1f5ff]/85 font-normal tracking-wide px-3"
            style={{
              animation: 'brandreveal 1s 0.4s both',
              textShadow: '0 0 12px rgba(65, 205, 255, 0.3)',
            }}
          >
            <span className="text-[#42e4ff] font-bold text-base mr-1">“</span>
            The strongest defense is the threat you never let become an attack.
            <span className="text-[#42e4ff] font-bold text-base ml-1">”</span>
          </div>

          {/* Animated Laser Underline */}
          <div className="opening-underline my-2.5 sm:my-3" />

          {/* ── Primary Entry CTAs ────────────────────────────────────── */}
          <div
            className="flex flex-wrap items-center justify-center gap-3 mt-1 sm:mt-2 max-w-2xl px-2"
            style={{ animation: 'brandreveal 1s 0.5s both' }}
          >
            {/* Main Action: Enter War Room */}
            <button
              onClick={onEnterWarRoom}
              type="button"
              className="group relative flex items-center gap-2.5 px-6 py-2.5 rounded-xl bg-[#22d3ee] text-[#030712] font-mono text-[12px] sm:text-[13px] font-black tracking-wider uppercase transition-all duration-200 shadow-[0_0_26px_rgba(34,211,238,0.5)] hover:bg-[#67e8f9] hover:shadow-[0_0_36px_rgba(34,211,238,0.85)] hover:scale-[1.03] active:scale-[0.98] cursor-pointer"
            >
              <Shield size={17} className="fill-[#030712] text-[#030712]" />
              <span>Launch Cyber-Defense War Room</span>
              <span className="material-symbols-outlined text-[16px] group-hover:translate-x-1 transition-transform">
                arrow_forward
              </span>
            </button>

            {/* Secondary Action: NovaCorp Hub (:3000) */}
            <a
              href="http://localhost:3000"
              target="_blank"
              rel="noopener noreferrer"
              className="flex items-center gap-2 px-4 py-2.5 rounded-xl bg-[#09152a]/90 hover:bg-[#0d1d3a] border border-cyan-500/40 hover:border-cyan-400 text-cyan-200 font-mono text-[11px] sm:text-[12px] font-bold tracking-wide transition-all shadow-[0_0_16px_rgba(0,0,0,0.5)] hover:shadow-[0_0_20px_rgba(34,211,238,0.3)] hover:scale-[1.02]"
            >
              <span>NovaCorp Employee Hub (:3000)</span>
              <ExternalLink size={13} className="text-cyan-400" />
              <span className="px-1.5 py-0.2 rounded bg-cyan-950/80 border border-cyan-500/50 text-[9px] text-cyan-300 font-mono uppercase">
                Dual-Sync
              </span>
            </a>
          </div>

          {/* ── Quick Module Jump Tiles ──────────────────────────────── */}
          <div
            className="grid grid-cols-1 sm:grid-cols-3 gap-2 mt-3 w-full max-w-xl px-2"
            style={{ animation: 'brandreveal 1s 0.65s both' }}
          >
            <button
              onClick={() => {
                if (onNavigateToTab) onNavigateToTab('topology')
                onEnterWarRoom()
              }}
              type="button"
              className="flex items-center justify-center gap-1.5 p-1.5 rounded-lg bg-[#071328]/85 hover:bg-[#0b1c3b] border border-slate-800 hover:border-cyan-500/50 transition-all text-[10.5px] font-mono text-slate-300 hover:text-white"
            >
              <Network size={13} className="text-cyan-400" />
              <span>3-Tier Attack Graph</span>
            </button>

            <button
              onClick={() => {
                if (onNavigateToTab) onNavigateToTab('credentials')
                onEnterWarRoom()
              }}
              type="button"
              className="flex items-center justify-center gap-1.5 p-1.5 rounded-lg bg-[#071328]/85 hover:bg-[#0b1c3b] border border-slate-800 hover:border-cyan-500/50 transition-all text-[10.5px] font-mono text-slate-300 hover:text-white"
            >
              <KeyRound size={13} className="text-amber-400" />
              <span>OSINT Credential Audit</span>
            </button>

            <button
              onClick={() => {
                if (onNavigateToTab) onNavigateToTab('documents')
                onEnterWarRoom()
              }}
              type="button"
              className="flex items-center justify-center gap-1.5 p-1.5 rounded-lg bg-[#071328]/85 hover:bg-[#0b1c3b] border border-slate-800 hover:border-cyan-500/50 transition-all text-[10.5px] font-mono text-slate-300 hover:text-white"
            >
              <FileSpreadsheet size={13} className="text-rose-400" />
              <span>Sensitive Doc Exposure</span>
            </button>
          </div>
        </div>
      </main>

      {/* ── Footer Telemetry & System Status ─────────────────────────── */}
      <footer className="relative z-20 px-6 py-2.5 md:px-10 border-t border-cyan-500/10 bg-[#020713]/85 backdrop-blur-sm flex flex-wrap items-center justify-between gap-3 text-[9.5px] font-mono text-slate-400">
        <div className="flex items-center gap-3">
          <span className="flex items-center gap-1.5 text-cyan-300 font-bold">
            <Activity size={12} className="text-cyan-400" />
            <span>FASTAPI :8000 LIVE</span>
          </span>
          <span className="text-slate-600">•</span>
          <span>POSTGRESQL 15 + NEO4J ACTIVE</span>
        </div>

        <div className="flex items-center gap-3">
          <span>DOCKER MULTI-TIER LAB: 3 CONTAINERS ISOLATED</span>
          <button
            onClick={onEnterWarRoom}
            type="button"
            className="text-cyan-400 hover:underline flex items-center gap-1 cursor-pointer"
          >
            <Terminal size={12} />
            <span>Enter SOC Console →</span>
          </button>
        </div>
      </footer>
    </div>
  )
}
