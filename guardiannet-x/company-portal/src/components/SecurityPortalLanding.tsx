import React from 'react'
import { ArrowRight } from 'lucide-react'

interface Props {
  onEnter: () => void
}

export const SecurityPortalLanding: React.FC<Props> = ({ onEnter }) => {
  return (
    <div className="fixed inset-0 z-50 bg-[#030a15] overflow-hidden flex flex-col items-center justify-center select-none">
      {/* Background Cyber Grid & Glow */}
      <div className="cyber-bg" />
      <div className="cyber-glow" />

      {/* Top HUD Frame Header */}
      <div className="absolute top-5 left-6 right-6 flex items-center justify-between text-[10px] tracking-[2.5px] font-mono text-[#85b6d3] uppercase z-10">
        <div className="flex items-center gap-2">
          <span className="w-1.5 h-1.5 rounded-full bg-[#42e4ff] animate-ping" />
          <span>CYBER DEFENCE SYSTEM</span>
        </div>
        <div className="flex items-center gap-2">
          <span>SECURE NETWORK</span>
          <span className="w-1.5 h-1.5 rounded-full bg-[#42e4ff] animate-ping" />
        </div>
      </div>

      {/* Central Hero Container */}
      <div className="relative z-10 text-center max-w-[850px] px-6 flex flex-col items-center">
        {/* Shield Emblem with Rotating Orbital Circle */}
        <div className="w-[160px] h-[160px] mb-6 relative flex items-center justify-center">
          <div className="shield-circle absolute inset-0 border border-dashed border-[#42e4ff]/40 rounded-full" />
          <div className="absolute inset-[18px] bg-[radial-gradient(circle,rgba(66,228,255,0.25),transparent_70%)] filter blur-md rounded-full" />
          <div className="relative z-10 drop-shadow-[0_0_24px_rgba(66,228,255,0.8)]">
            <svg
              className="w-20 h-20 text-[#42e4ff]"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.8"
              viewBox="0 0 24 24"
            >
              <path
                d="M12 2L3 7v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V7l-9-5z"
                fill="#071728"
                stroke="#42e4ff"
              />
              <path
                d="M12 2L3 7v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V7l-9-5z"
                stroke="#168fff"
                strokeWidth="1.2"
              />
              <path
                d="M12 8l3 3-3 3-3-3 3-3z"
                fill="#42e4ff"
                fillOpacity="0.4"
                stroke="#42e4ff"
              />
            </svg>
          </div>
        </div>

        {/* Brand Display: NEXORA TECHNOLOGIES / GUARDIANNET X */}
        <div className="mt-2 mb-8 text-center">
          <h1 className="text-[52px] sm:text-[72px] font-black tracking-[0.24em] text-white uppercase drop-shadow-[0_0_25px_rgba(255,255,255,0.8)] leading-none mb-3">
            NEXORA
          </h1>
          <div className="text-[13px] sm:text-[15px] font-bold tracking-[0.58em] text-[#85d8ff] uppercase drop-shadow-[0_0_16px_rgba(66,228,255,0.6)]">
            TECHNOLOGIES
          </div>
          <div className="mt-3 text-[11px] font-mono tracking-widest text-[#85b6d3] uppercase">
            NovaCorp Enterprise Security &amp; Credential Directory
          </div>
        </div>

        {/* Primary CTA Button */}
        <button
          onClick={onEnter}
          className="group inline-flex items-center gap-3 bg-gradient-to-r from-[#42e4ff]/20 to-[#168fff]/30 hover:from-[#42e4ff] hover:to-[#168fff] border border-[#42e4ff] text-white hover:text-[#030a15] font-bold tracking-[2px] text-[13px] px-9 py-3.5 rounded-md cursor-pointer shadow-[0_0_28px_rgba(66,228,255,0.35)] hover:shadow-[0_0_45px_#42e4ff] hover:-translate-y-0.5 transition-all uppercase"
          type="button"
        >
          <span>ENTER SYSTEM ACCESS</span>
          <ArrowRight size={16} className="group-hover:translate-x-1 transition-transform" />
        </button>
      </div>

      {/* Footer System Meta */}
      <div className="absolute bottom-5 text-[10px] font-mono text-[#85b6d3]/60 tracking-wider">
        GUARDIANNET X • TEAM HASH • 13TH PROTOCOL HACKATHON
      </div>
    </div>
  )
}
