import React from 'react'
import type { PortalPageId } from '../types/portal'
import { Shield, ExternalLink, Home, ArrowLeft } from 'lucide-react'

interface Props {
  activePage: PortalPageId
  roleIndicatorText: string
  onNavigate: (page: PortalPageId) => void
  onReturnHome: () => void
}

export const SiteHeader: React.FC<Props> = ({
  activePage,
  roleIndicatorText,
  onNavigate,
  onReturnHome,
}) => {
  return (
    <header className="bg-[#030a15]/90 border-b border-[#42e4ff]/20 backdrop-blur-md sticky top-0 z-50 px-6 py-3.5 flex items-center justify-between select-none shadow-[0_4px_24px_rgba(0,0,0,0.6)]">
      {/* Brand Title */}
      <div
        onClick={() => onNavigate('page-role')}
        className="flex items-center gap-2 cursor-pointer group"
      >
        <div className="w-8 h-8 rounded-lg bg-[#42e4ff]/10 border border-[#42e4ff]/30 flex items-center justify-center text-[#42e4ff] shadow-[0_0_12px_rgba(66,228,255,0.3)] group-hover:scale-105 transition-transform">
          <Shield size={18} />
        </div>
        <div className="flex items-center gap-2">
          <span className="font-extrabold text-[16px] tracking-wider text-white">
            GUARDIA<span className="text-[#42e4ff] drop-shadow-[0_0_12px_rgba(66,228,255,0.6)]">NNET</span> X
          </span>
          <span className="text-[9.5px] px-2 py-0.5 rounded bg-[#42e4ff]/10 border border-[#42e4ff]/30 text-[#42e4ff] font-mono font-bold tracking-widest uppercase">
            PORTAL
          </span>
        </div>
      </div>

      {/* Nav Status & Action Buttons */}
      <div className="flex items-center gap-4">
        {/* Role Pill */}
        <div className="flex items-center gap-2 px-3 py-1 rounded-full bg-[#071728]/80 border border-[#42e4ff]/25 text-[10.5px] font-mono tracking-widest text-[#85b6d3] uppercase">
          <span className="w-1.5 h-1.5 rounded-full bg-[#42e4ff] animate-ping" />
          <span>{roleIndicatorText}</span>
        </div>

        {/* Role Switcher Button */}
        {activePage !== 'page-role' && (
          <button
            onClick={() => onNavigate('page-role')}
            className="px-2.5 py-1 rounded-md bg-[#071728] border border-[#42e4ff]/25 text-[#85b6d3] hover:text-[#42e4ff] font-mono text-[11px] font-semibold transition-all flex items-center gap-1.5"
            title="Switch Access Role"
            type="button"
          >
            <ArrowLeft size={11} />
            <span className="hidden sm:inline">Role Select</span>
          </button>
        )}

        {/* Home Button */}
        <button
          onClick={onReturnHome}
          className="px-3 py-1 rounded-md bg-[#42e4ff]/10 border border-[#42e4ff]/25 text-[#eaf8ff] hover:text-white hover:bg-[#42e4ff]/20 hover:border-[#42e4ff]/50 font-mono text-[11px] font-semibold transition-all flex items-center gap-1.5"
          title="Return to System Access Landing"
          type="button"
        >
          <Home size={12} className="text-[#42e4ff]" />
          <span>Home</span>
        </button>

        {/* Link to SOC War Room :5173 */}
        <a
          href="http://localhost:5173/war-room"
          target="_blank"
          rel="noopener noreferrer"
          className="hidden sm:flex items-center gap-1.5 px-3 py-1 rounded-md bg-gradient-to-r from-[#168fff]/30 to-[#42e4ff]/30 border border-[#42e4ff]/40 text-[#42e4ff] hover:text-white hover:border-[#42e4ff] font-mono text-[11px] font-bold transition-all shadow-[0_0_12px_rgba(66,228,255,0.2)]"
          title="Open GuardianNet X SOC War Room on port 5173"
        >
          <span>War Room (:5173)</span>
          <ExternalLink size={12} />
        </a>
      </div>
    </header>
  )
}
