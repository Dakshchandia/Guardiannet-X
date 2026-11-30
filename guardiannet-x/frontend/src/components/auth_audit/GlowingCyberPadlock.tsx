import React from 'react'

interface GlowingCyberPadlockProps {
  isCracked?: boolean
  size?: number
  className?: string
  showBadge?: boolean
}

export default function GlowingCyberPadlock({
  isCracked = false,
  size = 80,
  className = '',
  showBadge = false,
}: GlowingCyberPadlockProps) {
  const primaryColor = isCracked ? '#F43F5E' : '#22D3EE'
  const secondaryColor = isCracked ? '#FB7185' : '#38BDF8'
  const glowFilterId = isCracked ? 'crimson-neon-glow' : 'cyan-neon-glow'

  return (
    <div
      className={`relative inline-flex items-center justify-center select-none ${className}`}
      style={{ width: size, height: size }}
    >
      {/* Outer ambient pulse halo */}
      <div
        className={`absolute inset-0 rounded-2xl filter blur-xl opacity-60 transition-all duration-700 pointer-events-none ${
          isCracked
            ? 'bg-gradient-to-tr from-rose-600/40 via-red-500/30 to-amber-500/20 animate-pulse'
            : 'bg-gradient-to-tr from-cyan-500/30 via-sky-400/25 to-blue-600/20'
        }`}
      />

      <svg
        viewBox="0 0 100 100"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        className="w-full h-full relative z-10 transition-transform duration-300"
      >
        <defs>
          {/* Cyan Glow Filter */}
          <filter id="cyan-neon-glow" x="-20%" y="-20%" width="140%" height="140%">
            <feGaussianBlur stdDeviation="2.5" result="blur1" />
            <feGaussianBlur stdDeviation="5" result="blur2" />
            <feMerge>
              <feMergeNode in="blur2" />
              <feMergeNode in="blur1" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>

          {/* Crimson Breach Glow Filter */}
          <filter id="crimson-neon-glow" x="-25%" y="-25%" width="150%" height="150%">
            <feGaussianBlur stdDeviation="3" result="blur1" />
            <feGaussianBlur stdDeviation="6" result="blur2" />
            <feMerge>
              <feMergeNode in="blur2" />
              <feMergeNode in="blur1" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>

          {/* Body Gradient */}
          <linearGradient id="cyber-padlock-body-grad" x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stopColor="#040b17" />
            <stop offset="60%" stopColor="#07192f" />
            <stop offset="100%" stopColor={isCracked ? '#290710' : '#0a2342'} />
          </linearGradient>

          {/* Shackle Gradient */}
          <linearGradient id="shackle-grad" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor={secondaryColor} />
            <stop offset="50%" stopColor="#ffffff" />
            <stop offset="100%" stopColor={primaryColor} />
          </linearGradient>

          {/* Clip path for digital matrix inside body */}
          <clipPath id="body-matrix-clip">
            <rect x="22" y="44" width="56" height="46" rx="10" ry="10" />
          </clipPath>
        </defs>

        {/* --- Background World Map / Grid Mesh Lines --- */}
        <g opacity="0.18">
          <circle cx="50" cy="50" r="48" stroke={primaryColor} strokeWidth="0.75" strokeDasharray="3 3" />
          <line x1="10" y1="50" x2="90" y2="50" stroke={primaryColor} strokeWidth="0.5" strokeDasharray="2 4" />
          <line x1="50" y1="10" x2="50" y2="90" stroke={primaryColor} strokeWidth="0.5" strokeDasharray="2 4" />
        </g>

        {/* --- Padlock Shackle (U-bar) --- */}
        {isCracked ? (
          /* Unlocked / Breached Shackle slightly rotated and lifted */
          <g
            transform="translate(4, -5) rotate(-12 50 44)"
            filter={`url(#${glowFilterId})`}
            className="transition-transform duration-500"
          >
            {/* Shackle shadow/core */}
            <path
              d="M 32 44 V 26 C 32 15 68 15 68 26 V 38"
              stroke={primaryColor}
              strokeWidth="7"
              strokeLinecap="round"
              fill="none"
              opacity="0.9"
            />
            <path
              d="M 32 44 V 26 C 32 15 68 15 68 26 V 38"
              stroke="#ffffff"
              strokeWidth="2.5"
              strokeLinecap="round"
              fill="none"
            />
          </g>
        ) : (
          /* Secured Shackle */
          <g filter={`url(#${glowFilterId})`}>
            {/* Shackle outer glow */}
            <path
              d="M 32 44 V 25 C 32 14.5 68 14.5 68 25 V 44"
              stroke={primaryColor}
              strokeWidth="7"
              strokeLinecap="round"
              fill="none"
              opacity="0.95"
            />
            {/* Shackle crisp inner highlight */}
            <path
              d="M 32 44 V 25 C 32 14.5 68 14.5 68 25 V 44"
              stroke="#ffffff"
              strokeWidth="2.5"
              strokeLinecap="round"
              fill="none"
            />
          </g>
        )}

        {/* --- Padlock Body --- */}
        <g filter={`url(#${glowFilterId})`}>
          {/* Main solid body */}
          <rect
            x="22"
            y="44"
            width="56"
            height="46"
            rx="10"
            ry="10"
            fill="url(#cyber-padlock-body-grad)"
            stroke={primaryColor}
            strokeWidth="3.5"
          />

          {/* Inner thin border outline */}
          <rect
            x="25.5"
            y="47.5"
            width="49"
            height="39"
            rx="7"
            ry="7"
            fill="none"
            stroke={secondaryColor}
            strokeWidth="1"
            opacity="0.6"
          />
        </g>

        {/* --- Matrix Binary Texture inside Body --- */}
        <g clipPath="url(#body-matrix-clip)" opacity={isCracked ? 0.75 : 0.65}>
          {/* Column 1 */}
          <text x="27" y="56" fill={primaryColor} fontSize="5" fontFamily="monospace" fontWeight="bold">0</text>
          <text x="27" y="63" fill={primaryColor} fontSize="5" fontFamily="monospace" fontWeight="bold">1</text>
          <text x="27" y="70" fill={primaryColor} fontSize="5" fontFamily="monospace" fontWeight="bold">1</text>
          <text x="27" y="77" fill={primaryColor} fontSize="5" fontFamily="monospace" fontWeight="bold">0</text>
          <text x="27" y="84" fill={primaryColor} fontSize="5" fontFamily="monospace" fontWeight="bold">1</text>

          {/* Column 2 */}
          <text x="34" y="54" fill={secondaryColor} fontSize="4.5" fontFamily="monospace">1</text>
          <text x="34" y="61" fill={secondaryColor} fontSize="4.5" fontFamily="monospace">0</text>
          <text x="34" y="68" fill={secondaryColor} fontSize="4.5" fontFamily="monospace">1</text>
          <text x="34" y="75" fill={secondaryColor} fontSize="4.5" fontFamily="monospace">0</text>
          <text x="34" y="82" fill={secondaryColor} fontSize="4.5" fontFamily="monospace">1</text>

          {/* Column 3 (Right of keyhole) */}
          <text x="62" y="55" fill={secondaryColor} fontSize="4.5" fontFamily="monospace">0</text>
          <text x="62" y="62" fill={secondaryColor} fontSize="4.5" fontFamily="monospace">1</text>
          <text x="62" y="69" fill={secondaryColor} fontSize="4.5" fontFamily="monospace">0</text>
          <text x="62" y="76" fill={secondaryColor} fontSize="4.5" fontFamily="monospace">1</text>
          <text x="62" y="83" fill={secondaryColor} fontSize="4.5" fontFamily="monospace">0</text>

          {/* Column 4 */}
          <text x="69" y="57" fill={primaryColor} fontSize="5" fontFamily="monospace" fontWeight="bold">1</text>
          <text x="69" y="64" fill={primaryColor} fontSize="5" fontFamily="monospace" fontWeight="bold">0</text>
          <text x="69" y="71" fill={primaryColor} fontSize="5" fontFamily="monospace" fontWeight="bold">1</text>
          <text x="69" y="78" fill={primaryColor} fontSize="5" fontFamily="monospace" fontWeight="bold">0</text>
          <text x="69" y="85" fill={primaryColor} fontSize="5" fontFamily="monospace" fontWeight="bold">1</text>

          {/* Subtle horizontal scanline */}
          <line
            x1="22"
            y1={isCracked ? 66 : 62}
            x2="78"
            y2={isCracked ? 66 : 62}
            stroke={secondaryColor}
            strokeWidth="1.5"
            strokeDasharray="4 2"
            opacity="0.8"
          />
        </g>

        {/* --- Cyber Keyhole Cutout --- */}
        <g filter={`url(#${glowFilterId})`}>
          {/* Keyhole Glow & Shape */}
          <path
            d="M 50 58 A 5.5 5.5 0 0 0 45.5 65.5 L 44 76 A 1 1 0 0 0 45 77.2 L 55 77.2 A 1 1 0 0 0 56 76 L 54.5 65.5 A 5.5 5.5 0 0 0 50 58 Z"
            fill={isCracked ? '#180408' : '#030811'}
            stroke={primaryColor}
            strokeWidth="2"
          />
          {/* Keyhole Bright Core Cutout */}
          <circle cx="50" cy="64.5" r="3.2" fill={isCracked ? '#FB7185' : '#E0F2FE'} />
          <polygon points="48.5,65.5 51.5,65.5 52.5,74.5 47.5,74.5" fill={isCracked ? '#FB7185' : '#E0F2FE'} />
        </g>

        {/* --- Corner Tech brackets --- */}
        <g stroke={primaryColor} strokeWidth="1.5" opacity="0.8">
          <path d="M 24 50 L 24 46 L 28 46" fill="none" />
          <path d="M 76 50 L 76 46 L 72 46" fill="none" />
          <path d="M 24 84 L 24 88 L 28 88" fill="none" />
          <path d="M 76 84 L 76 88 L 72 88" fill="none" />
        </g>
      </svg>

      {/* Floating status badge if requested */}
      {showBadge && (
        <span
          className={`absolute -bottom-2 px-2 py-0.5 rounded text-[9px] font-mono font-black uppercase tracking-wider border shadow-lg ${
            isCracked
              ? 'bg-rose-950/90 text-rose-300 border-rose-500 animate-pulse'
              : 'bg-cyan-950/90 text-cyan-300 border-cyan-500'
          }`}
        >
          {isCracked ? 'CRACKED' : 'ARMED'}
        </span>
      )}
    </div>
  )
}
