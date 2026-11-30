import { useState, useEffect } from 'react'
import type { GraphNode, AttackStep } from '../types/guardiannet'
import { LAB_NODES, BREACH_REPLAY_STEPS } from '../data/mockTelemetry'

interface Props {
  nodes?: GraphNode[]
  selectedNodeId?: string | null
  onSelectNode?: (nodeId: string) => void
  onNavigateToAudit?: () => void
  scanningNodeId?: string | null
  isScanning?: boolean
}

export interface CompromisedAccount {
  id: string
  code: string
  name: string
  shortName: string
  role: string
  dept: string
  riskScore: number
  status: 'BREACHED' | 'AT RISK'
  pattern: string
  vectorSummary: string
  crackTime: string
  hibpCount?: string
  docsExposed: number
}

export const COMPROMISED_ACCOUNTS: CompromisedAccount[] = [
  {
    id: 'aarav-identity',
    code: 'NOVA-042',
    name: 'Aarav Mehta',
    shortName: 'Aarav M.',
    role: 'Platform & DevOps Engineer',
    dept: 'Engineering',
    riskScore: 94,
    status: 'BREACHED',
    pattern: 'aarav1999_bruno',
    vectorSummary: 'OSINT: DOB (1999) + Pet ("Bruno")',
    crackTime: '0.4s (bcrypt)',
    docsExposed: 3,
  },
  {
    id: 'rohan-identity',
    code: 'NOVA-027',
    name: 'Rohan Das',
    shortName: 'Rohan D.',
    role: 'Operations Manager',
    dept: 'Operations',
    riskScore: 88,
    status: 'BREACHED',
    pattern: 'Password@123',
    vectorSummary: 'HIBP: 922,481 public leak matches',
    crackTime: 'Instant (Stuffing)',
    hibpCount: '922,481 dumps',
    docsExposed: 2,
  },
  {
    id: 'ananya-identity',
    code: 'NOVA-003',
    name: 'Ananya Singh',
    shortName: 'Ananya S.',
    role: 'HR Executive',
    dept: 'Human Resources',
    riskScore: 82,
    status: 'BREACHED',
    pattern: 'milo_hr2024',
    vectorSummary: 'OSINT: Pet ("Milo") dictionary match',
    crackTime: '1.2s (bcrypt)',
    docsExposed: 2,
  },
  {
    id: 'riya-identity',
    code: 'NOVA-019',
    name: 'Riya Verma',
    shortName: 'Riya V.',
    role: 'UI Designer',
    dept: 'Product & Design',
    riskScore: 48,
    status: 'AT RISK',
    pattern: 'riya_design#',
    vectorSummary: 'Forum Leak: Canva 2019 credential dump',
    crackTime: '4.8s (zxcvbn)',
    docsExposed: 2,
  },
]

type ViewMode = 'topology' | 'whatif' | 'replay'

export default function AttackIdentityGraph({
  nodes = LAB_NODES,
  selectedNodeId,
  onSelectNode,
  onNavigateToAudit,
  scanningNodeId,
  isScanning = false,
}: Props) {
  const [viewMode, setViewMode] = useState<ViewMode>('topology')
  const [activeStepIndex, setActiveStepIndex] = useState(2) // Default step 3 (0-indexed 2: Lateral Pivot)
  const [isPlaying, setIsPlaying] = useState(false)
  const [focusedNodeId, setFocusedNodeId] = useState<string>('aarav-identity')
  const [activeAccountId, setActiveAccountId] = useState<string>('aarav-identity')

  useEffect(() => {
    if (selectedNodeId && COMPROMISED_ACCOUNTS.some(a => a.id === selectedNodeId)) {
      setActiveAccountId(selectedNodeId)
    }
  }, [selectedNodeId])

  const activeAccount = COMPROMISED_ACCOUNTS.find(a => a.id === activeAccountId) || COMPROMISED_ACCOUNTS[0]
  const activeNodeId = selectedNodeId || focusedNodeId
  const focusedNode = nodes.find(n => n.id === activeNodeId) || nodes[1]
  const currentStep: AttackStep = BREACH_REPLAY_STEPS[activeStepIndex] || BREACH_REPLAY_STEPS[2]

  // Auto-play replay step progression
  useEffect(() => {
    if (!isPlaying) return
    const timer = setInterval(() => {
      setActiveStepIndex(prev => {
        const next = (prev + 1) % BREACH_REPLAY_STEPS.length
        const nextStep = BREACH_REPLAY_STEPS[next]
        if (nextStep) {
          setFocusedNodeId(nextStep.targetNodeId)
          onSelectNode?.(nextStep.targetNodeId)
        }
        return next
      })
    }, 2800)
    return () => clearInterval(timer)
  }, [isPlaying, onSelectNode])

  const handleNodeClick = (nodeId: string) => {
    setFocusedNodeId(nodeId)
    onSelectNode?.(nodeId)
  }

  const handlePrevStep = () => {
    setActiveStepIndex(prev => {
      const next = prev > 0 ? prev - 1 : BREACH_REPLAY_STEPS.length - 1
      const targetId = BREACH_REPLAY_STEPS[next].targetNodeId
      setFocusedNodeId(targetId)
      onSelectNode?.(targetId)
      return next
    })
  }

  const handleNextStep = () => {
    setActiveStepIndex(prev => {
      const next = (prev + 1) % BREACH_REPLAY_STEPS.length
      const targetId = BREACH_REPLAY_STEPS[next].targetNodeId
      setFocusedNodeId(targetId)
      onSelectNode?.(targetId)
      return next
    })
  }

  // Filter nodes by 3 subnets
  const dmzNodes = nodes.filter(n => n.zone === 'DMZ_NET')
  const internalNodes = nodes.filter(n => n.zone === 'INTERNAL_NET')
  const mgmtNodes = nodes.filter(n => n.zone === 'MGMT_NET')

  return (
    <div className="bg-[#080f1f]/95 border border-cyan-500/30 rounded-xl overflow-hidden shadow-[0_8px_32px_rgba(0,0,0,0.6)] flex flex-col relative backdrop-blur-xl">
      {/* Sci-Fi HUD Corner Brackets */}
      <div className="hud-corner-tl" />
      <div className="hud-corner-tr" />
      <div className="hud-corner-bl" />
      <div className="hud-corner-br" />

      {/* Top Specular Shimmer */}
      <div className="absolute top-0 left-8 right-8 h-[1px] bg-gradient-to-r from-transparent via-cyan-400/60 to-transparent" />

      {/* Graph Header & View Switcher */}
      <div className="px-4 py-2.5 bg-[#0a1326] border-b border-slate-800/80 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2.5">
          <div className="relative w-2.5 h-2.5 flex items-center justify-center">
            <span className="w-2.5 h-2.5 rounded-full bg-cyan-400 animate-ping absolute" />
            <span className="w-2 h-2 rounded-full bg-cyan-400" />
          </div>
          <span className="font-headline text-[14px] font-bold text-white tracking-tight">
            Multi-Tier Attack &amp; Identity Graph
          </span>
          <span className="px-1.5 py-0.5 rounded bg-cyan-950/80 border border-cyan-500/40 text-cyan-300 font-mono text-[9px] font-semibold tracking-wider uppercase">
            {viewMode === 'topology' ? 'LIVE TOPOLOGY' : viewMode === 'whatif' ? 'BLAST RADIUS' : 'BREACH REPLAY'}
          </span>
        </div>

        {/* View Modes Switcher */}
        <div className="flex items-center gap-2">
          <div className="flex items-center p-0.5 rounded-lg bg-[#060b17] border border-slate-800">
            <button
              onClick={() => setViewMode('topology')}
              style={viewMode === 'topology' ? { backgroundColor: '#22d3ee', color: '#030712' } : {}}
              className={`px-2.5 py-0.5 rounded font-mono text-[10px] font-black transition-all ${
                viewMode === 'topology'
                  ? 'shadow-[0_0_12px_rgba(34,211,238,0.6)]'
                  : 'text-slate-400 hover:text-white'
              }`}
              type="button"
            >
              Topology
            </button>
            <button
              onClick={() => setViewMode('whatif')}
              style={viewMode === 'whatif' ? { backgroundColor: '#22d3ee', color: '#030712' } : {}}
              className={`px-2.5 py-0.5 rounded font-mono text-[10px] font-black transition-all ${
                viewMode === 'whatif'
                  ? 'shadow-[0_0_12px_rgba(34,211,238,0.6)]'
                  : 'text-slate-400 hover:text-white'
              }`}
              type="button"
            >
              What-If Blast Radius
            </button>
            <button
              onClick={() => {
                setViewMode('replay')
                setIsPlaying(true)
              }}
              style={viewMode === 'replay' ? { backgroundColor: '#22d3ee', color: '#030712' } : {}}
              className={`px-2.5 py-0.5 rounded font-mono text-[10px] font-black transition-all ${
                viewMode === 'replay'
                  ? 'shadow-[0_0_12px_rgba(34,211,238,0.6)]'
                  : 'text-slate-400 hover:text-white'
              }`}
              type="button"
            >
              Breach Replay
            </button>
          </div>
        </div>
      </div>

      {/* Tactical Graph Legend Sub-bar */}
      <div className="px-4 py-1.5 bg-[#060c18] border-b border-slate-800/60 flex items-center justify-between text-[10px] font-mono text-slate-400">
        <div className="flex items-center gap-4 flex-wrap">
          <div className="flex items-center gap-1.5">
            <span className="w-4 h-0.5 bg-rose-400 shadow-[0_0_6px_rgba(251,113,133,0.8)] inline-block" />
            <span>Active Kill-Chain</span>
          </div>
          <div className="flex items-center gap-1.5">
            <span className="w-4 h-0.5 border-t border-dashed border-amber-400 inline-block" />
            <span>Lateral SSRF Hop</span>
          </div>
          <div className="flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full bg-rose-500 inline-block" />
            <span>Breached Asset</span>
          </div>
        </div>
        <div className="hidden sm:flex items-center gap-1 text-slate-500">
          <span className="material-symbols-outlined text-[13px]">mouse</span>
          <span>Click node to inspect blast radius</span>
        </div>
      </div>

      {/* Canvas Viewport with Clean Zones & SVG Vectors */}
      <div
        className="relative w-full min-h-[460px] p-3 bg-[#050a16] overflow-hidden"
        style={{
          backgroundImage: 'radial-gradient(rgba(34, 211, 238, 0.08) 1px, transparent 1px)',
          backgroundSize: '20px 20px',
        }}
      >
        {/* SVG Connectors Layer (Scales dynamically across 1000x480 coordinate space) */}
        <svg
          className="absolute inset-0 w-full h-full pointer-events-none z-10"
          xmlns="http://www.w3.org/2000/svg"
          viewBox="0 0 1000 480"
          preserveAspectRatio="none"
        >
          <defs>
            <filter id="glow-rose-strong" x="-40%" y="-40%" width="180%" height="180%">
              <feDropShadow dx="0" dy="0" stdDeviation="3" floodColor="#ff4365" floodOpacity="1" />
              <feDropShadow dx="0" dy="0" stdDeviation="7" floodColor="#fb7185" floodOpacity="0.95" />
              <feDropShadow dx="0" dy="0" stdDeviation="14" floodColor="#fb7185" floodOpacity="0.6" />
            </filter>
            <filter id="glow-amber" x="-40%" y="-40%" width="180%" height="180%">
              <feDropShadow dx="0" dy="0" stdDeviation="3" floodColor="#ffd166" floodOpacity="1" />
              <feDropShadow dx="0" dy="0" stdDeviation="6" floodColor="#fbbf24" floodOpacity="0.9" />
              <feDropShadow dx="0" dy="0" stdDeviation="12" floodColor="#f59e0b" floodOpacity="0.55" />
            </filter>
            <marker
              id="arrow-rose"
              viewBox="0 0 10 10"
              refX="6"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 1 L 8 5 L 0 9 z" fill="#ff4365" />
            </marker>
            <marker
              id="arrow-amber"
              viewBox="0 0 10 10"
              refX="6"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 1 L 8 5 L 0 9 z" fill="#ffd166" />
            </marker>
          </defs>

          {/* Path 1: DMZ exposed-web -> Aarav M. (Identity) */}
          <path
            d="M 305 200 C 330 200, 330 92, 355 92"
            fill="none"
            opacity="0.55"
            stroke="#fbbf24"
            strokeWidth="2"
          />
          <path
            className="anim-attack-amber"
            d="M 305 200 C 330 200, 330 92, 355 92"
            fill="none"
            filter="url(#glow-amber)"
            markerEnd="url(#arrow-amber)"
            stroke="#fffbeb"
            strokeWidth="3"
          />

          {/* Path 2: Aarav Identity -> Sensitive Vault Docs (Out-curving bypass) */}
          <path
            d="M 355 120 C 322 170, 322 260, 355 310"
            fill="none"
            opacity="0.5"
            stroke="#fb7185"
            strokeWidth="2"
          />
          <path
            className="anim-attack-rose anim-laser-glow"
            d="M 355 120 C 322 170, 322 260, 355 310"
            fill="none"
            filter="url(#glow-rose-strong)"
            markerEnd="url(#arrow-rose)"
            stroke="#ffe4e6"
            strokeWidth="3"
          />

          {/* Path 3: internal-app -> critical-db (SSRF Lateral Hop to Crown Jewel) */}
          <path
            d="M 645 207 C 670 207, 670 220, 695 220"
            fill="none"
            opacity="0.55"
            stroke="#ff4365"
            strokeWidth="2.5"
          />
          <path
            className="anim-attack-rose anim-laser-glow"
            d="M 645 207 C 670 207, 670 220, 695 220"
            fill="none"
            filter="url(#glow-rose-strong)"
            markerEnd="url(#arrow-rose)"
            stroke="#ffffff"
            strokeWidth="3.5"
          />

          {/* Path 4: internal-app -> Sensitive Vault Docs */}
          <path
            d="M 645 245 C 672 265, 672 290, 645 310"
            fill="none"
            opacity="0.5"
            stroke="#fb7185"
            strokeWidth="2"
          />
          <path
            className="anim-attack-rose anim-laser-glow"
            d="M 645 245 C 672 265, 672 290, 645 310"
            fill="none"
            filter="url(#glow-rose-strong)"
            markerEnd="url(#arrow-rose)"
            stroke="#ffe4e6"
            strokeWidth="3"
          />
        </svg>

        {/* Floating Non-Colliding Tactical Annotation Pills (Safely Centered in Dedicated Open Space) */}
        <div className="absolute inset-0 z-20 pointer-events-none hidden md:block">
          {/* Label 1: DMZ to Identity Pivot */}
          <div className="absolute top-[20%] left-[23%] -translate-x-1/2 -translate-y-1/2 bg-[#0c162d]/95 border border-amber-500/70 px-2 py-0.5 rounded shadow-[0_0_12px_rgba(251,191,36,0.4)] whitespace-nowrap anim-badge-amber">
            <span className="font-mono text-[8.5px] text-amber-300 uppercase tracking-widest font-bold flex items-center gap-1">
              <span className="w-1.5 h-1.5 rounded-full bg-amber-400 animate-ping inline-block" />
              CVE-2024-3094 PIVOT
            </span>
          </div>

          {/* Label 2: Identity to Vault Docs bypass channel */}
          <div className="absolute top-[33%] left-[24%] -translate-x-1/2 -translate-y-1/2 bg-[#170915]/95 border border-rose-500/80 px-2 py-0.5 rounded shadow-[0_0_12px_rgba(251,113,133,0.5)] whitespace-nowrap anim-badge-rose">
            <span className="font-mono text-[8.5px] text-rose-300 uppercase tracking-widest font-bold flex items-center gap-1">
              <span className="w-1.5 h-1.5 rounded-full bg-rose-400 animate-ping inline-block" />
              OSINT PASSWORD MATCH
            </span>
          </div>

          {/* Label 3: internal-app to critical-db lateral SSRF hop (Centered above critical-db in MGMT_NET) */}
          <div className="absolute top-[22%] left-[83%] -translate-x-1/2 -translate-y-1/2 bg-[#170915]/95 border border-rose-500/80 px-2 py-0.5 rounded shadow-[0_0_12px_rgba(251,113,133,0.5)] whitespace-nowrap anim-badge-rose">
            <span className="font-mono text-[8.5px] text-rose-300 uppercase tracking-widest font-bold flex items-center gap-1">
              <span className="w-1.5 h-1.5 rounded-full bg-rose-400 animate-ping inline-block" />
              SSRF LATERAL HOP
            </span>
          </div>

          {/* Label 4: Worker to sensitive docs gap (Centered below critical-db in MGMT_NET) */}
          <div className="absolute top-[75%] left-[83%] -translate-x-1/2 -translate-y-1/2 bg-[#170915]/95 border border-rose-500/80 px-2 py-0.5 rounded shadow-[0_0_12px_rgba(251,113,133,0.5)] whitespace-nowrap anim-badge-rose">
            <span className="font-mono text-[8.5px] text-rose-300 uppercase tracking-widest font-bold flex items-center gap-1">
              <span className="w-1.5 h-1.5 rounded-full bg-rose-400 animate-ping inline-block" />
              UNAUTHENTICATED READ
            </span>
          </div>
        </div>

        {/* 3 Network Columns Layout */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 h-full relative z-0">
          {/* ZONE 1: DMZ_NET (172.20.1.0/24) */}
          <div className="rounded-lg p-2.5 bg-[#070e1c]/80 border border-cyan-500/20 flex flex-col justify-between">
            <div className="flex items-center justify-between pb-1.5 border-b border-cyan-500/20 mb-2">
              <div className="flex items-center gap-1.5">
                <span className="material-symbols-outlined text-[14px] text-cyan-400">public</span>
                <span className="font-mono text-[10px] text-cyan-300 font-bold tracking-wider">DMZ_NET</span>
              </div>
              <span className="font-mono text-[9px] text-slate-500">172.20.1.0/24</span>
            </div>

            {/* Node 1: exposed-web */}
            {dmzNodes.map(node => {
              const isTargetScanning = isScanning && (scanningNodeId === node.id || scanningNodeId === 'exposed-web')
              return (
                <div
                  key={node.id}
                  onClick={() => handleNodeClick(node.id)}
                  className={`my-auto bg-[#0a1428] border rounded-lg p-3 shadow-lg transition-all cursor-pointer relative group ${
                    isTargetScanning
                      ? 'border-cyan-400 ring-2 ring-cyan-400 shadow-[0_0_24px_rgba(34,211,238,0.7)] animate-pulse'
                      : activeNodeId === node.id
                      ? 'border-cyan-400 ring-2 ring-cyan-500/30 shadow-[0_0_16px_rgba(34,211,238,0.3)]'
                      : 'border-amber-500/40 hover:border-amber-400'
                  }`}
                >
                  {isTargetScanning && (
                    <div className="absolute -top-2.5 -right-2 px-2 py-0.5 rounded-full bg-cyan-400 text-black font-mono text-[8.5px] font-black tracking-wider uppercase shadow-[0_0_10px_#22d3ee] flex items-center gap-1 z-30 animate-bounce">
                      <span className="material-symbols-outlined text-[11px] animate-spin">radar</span>
                      <span>SCANNING: NMAP &amp; TRIVY</span>
                    </div>
                  )}
                  <div className="flex items-center justify-between mb-1.5">
                    <div className="flex items-center gap-1.5">
                      <span className="material-symbols-outlined text-[15px] text-amber-400">router</span>
                      <span className="font-mono text-[12px] text-white font-bold">{node.label}</span>
                    </div>
                    <span className="px-1.5 py-0.2 rounded bg-amber-500/20 border border-amber-500/40 text-amber-300 font-mono text-[9px] font-bold">
                      {node.badgeText}
                    </span>
                  </div>
                  <p className="font-body text-[11px] text-slate-300 mb-2">{node.role}</p>
                  <div className="flex items-center gap-1.5 flex-wrap">
                    {node.ports.map((p, idx) => (
                      <span
                        key={idx}
                        className={`px-1.5 py-0.5 rounded font-mono text-[9px] ${
                          p.includes('api')
                            ? 'bg-rose-950/70 border border-rose-500/40 text-rose-300 font-semibold'
                            : 'bg-black/60 border border-slate-700 text-slate-300'
                        }`}
                      >
                        {p}
                      </span>
                    ))}
                  </div>
                </div>
              )
            })}

            <div className="text-[9px] font-mono text-slate-500 flex items-center justify-between pt-1">
              <span>Perimeter Ingress</span>
              <span className="text-cyan-400 font-medium">Online</span>
            </div>
          </div>

          {/* ZONE 2: INTERNAL_NET (172.20.2.0/24) */}
          <div className="rounded-lg p-2.5 bg-[#070e1c]/80 border border-emerald-500/20 flex flex-col justify-between gap-2.5">
            <div className="flex items-center justify-between pb-1.5 border-b border-emerald-500/20 mb-1">
              <div className="flex items-center gap-1.5">
                <span className="material-symbols-outlined text-[14px] text-emerald-400">lan</span>
                <span className="font-mono text-[10px] text-emerald-300 font-bold tracking-wider">INTERNAL_NET</span>
              </div>
              <span className="font-mono text-[9px] text-slate-500">172.20.2.0/24</span>
            </div>

            {/* Nodes in internal_net */}
            {internalNodes.map(node => {
              const isIdentityNode = node.id === 'aarav-identity'
              const isBreached = isIdentityNode ? activeAccount.status === 'BREACHED' : node.status === 'BREACHED'
              const isSelected = isIdentityNode
                ? activeNodeId === 'aarav-identity' || activeNodeId === 'rohan-identity' || activeNodeId === 'ananya-identity' || activeNodeId === 'riya-identity'
                : activeNodeId === node.id

              const isTargetScanning = isScanning && (
                scanningNodeId === node.id ||
                (isIdentityNode && (scanningNodeId === 'identity' || scanningNodeId === 'aarav' || scanningNodeId === activeAccountId)) ||
                (node.id === 'vault-docs' && (scanningNodeId === 'vault' || scanningNodeId === 'docs')) ||
                (node.id === 'internal-app' && scanningNodeId === 'internal-app')
              )

              if (isIdentityNode) {
                return (
                  <div
                    key={node.id}
                    onClick={() => handleNodeClick(activeAccountId)}
                    className={`rounded-lg p-2.5 shadow-md transition-all cursor-pointer relative ${
                      isTargetScanning
                        ? 'bg-[#151224] border-2 border-amber-400 ring-2 ring-amber-400 shadow-[0_0_24px_rgba(251,191,36,0.7)] animate-pulse'
                        : isBreached
                        ? 'bg-[#140b18] border-2 border-rose-500/90 hover:border-rose-400 shadow-[0_0_20px_rgba(251,113,133,0.3)]'
                        : 'bg-[#120a16] border border-amber-500/60 hover:border-amber-400'
                    } ${isSelected && !isTargetScanning ? 'ring-2 ring-cyan-400/80 shadow-[0_0_18px_rgba(34,211,238,0.4)]' : ''}`}
                  >
                    {isTargetScanning && (
                      <div className="absolute -top-2.5 -right-2 px-2 py-0.5 rounded-full bg-amber-400 text-black font-mono text-[8.5px] font-black tracking-wider uppercase shadow-[0_0_10px_#fbbf24] flex items-center gap-1 z-30 animate-bounce">
                        <span className="material-symbols-outlined text-[11px] animate-spin">radar</span>
                        <span>SCANNING: OSINT AUDIT</span>
                      </div>
                    )}
                    {isBreached && !isTargetScanning && (
                      <span className="absolute -inset-1 rounded-lg border border-rose-500/40 animate-ping pointer-events-none" />
                    )}

                    {/* Section Header */}
                    <div className="flex items-center justify-between mb-1.5 pb-1 border-b border-rose-500/20">
                      <div className="flex items-center gap-1.5">
                        <span className="material-symbols-outlined text-[15px] text-rose-400">fingerprint</span>
                        <span className="font-mono text-[11px] font-bold text-rose-300">
                          Compromised Identities
                        </span>
                      </div>
                      <span className="px-1.5 py-0.2 rounded font-mono text-[8px] font-black uppercase tracking-wider bg-rose-500 text-black animate-pulse flex items-center gap-1">
                        <span className="w-1.5 h-1.5 rounded-full bg-black animate-ping" />
                        3 CRACKED · 1 AT RISK
                      </span>
                    </div>

                    {/* 4 Interactive Account Switcher Tabs */}
                    <div className="grid grid-cols-4 gap-1 p-0.5 bg-black/50 rounded border border-slate-800 mb-2">
                      {COMPROMISED_ACCOUNTS.map(acc => {
                        const isAccActive = activeAccountId === acc.id
                        const isCracked = acc.status === 'BREACHED'
                        return (
                          <button
                            key={acc.id}
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation()
                              setActiveAccountId(acc.id)
                              handleNodeClick(acc.id)
                            }}
                            className={`flex flex-col items-center py-1 px-1 rounded transition-all text-center relative ${
                              isAccActive
                                ? 'bg-rose-500/30 border border-rose-400 text-white shadow-[0_0_10px_rgba(244,63,94,0.4)]'
                                : 'bg-black/30 hover:bg-slate-800/60 border border-transparent text-slate-400 hover:text-slate-200'
                            }`}
                            title={`${acc.name} (${acc.code}) - ${acc.vectorSummary} - Crack time: ${acc.crackTime}`}
                          >
                            <div className="flex items-center gap-1">
                              <span className={`w-1.5 h-1.5 rounded-full ${isCracked ? 'bg-rose-400 animate-pulse' : 'bg-amber-400'}`} />
                              <span className="font-mono text-[9px] font-bold whitespace-nowrap">{acc.name.split(' ')[0]}</span>
                            </div>
                            <span className="font-mono text-[7.5px] text-slate-400">{acc.code}</span>
                          </button>
                        )
                      })}
                    </div>

                    {/* Active Selected Identity Details */}
                    <div className="bg-black/40 border border-rose-500/30 rounded p-2 mb-2">
                      <div className="flex items-center justify-between mb-1 gap-1">
                        <div className="flex items-center gap-1 min-w-0">
                          <span className="material-symbols-outlined text-[13px] text-rose-400 shrink-0">badge</span>
                          <span className="font-mono text-[10.5px] font-bold text-white truncate">
                            {activeAccount.name}
                          </span>
                          <span className="font-mono text-[8px] text-slate-400 shrink-0">({activeAccount.code})</span>
                        </div>
                        <span
                          className={`px-1.5 py-0.2 rounded font-mono text-[7px] font-black uppercase tracking-wider shrink-0 ${
                            activeAccount.status === 'BREACHED'
                              ? 'bg-rose-500 text-black animate-pulse'
                              : 'bg-amber-500/20 border border-amber-500/40 text-amber-300'
                          }`}
                        >
                          {activeAccount.status === 'BREACHED' ? 'CRACKED' : 'AT RISK'}
                        </span>
                      </div>

                      <p className="font-body text-[10px] text-slate-300 mb-1.5">
                        {activeAccount.role} • <span className="text-slate-400">{activeAccount.dept}</span>
                      </p>

                      <div className="bg-[#180914] border border-rose-500/40 rounded px-2 py-1 mb-1.5">
                        <div className="flex items-center justify-between text-[9px] font-mono">
                          <span className="text-rose-300 font-semibold flex items-center gap-1">
                            <span className="material-symbols-outlined text-[12px] text-rose-400">key_off</span>
                            {activeAccount.vectorSummary}
                          </span>
                          <span className="text-amber-300 font-bold bg-amber-500/20 px-1 rounded">
                            {activeAccount.crackTime}
                          </span>
                        </div>
                      </div>

                      <div className="flex items-center justify-between text-[9px] font-mono text-slate-400">
                        <span>NovaCorp Hub Portal (:3000)</span>
                        <span className="text-rose-400 font-semibold">{activeAccount.docsExposed} Docs Exposed</span>
                      </div>
                    </div>

                    {/* All 4 Crackable Accounts Overview Roster */}
                    <div className="pt-1.5 border-t border-slate-800/80 flex flex-col gap-1">
                      <div className="flex items-center justify-between text-[8px] font-mono text-slate-400 px-0.5">
                        <span className="uppercase font-semibold tracking-wider">All Crackable Corporate Targets</span>
                        <span className="text-cyan-400">Click to Select</span>
                      </div>

                      {COMPROMISED_ACCOUNTS.map(acc => {
                        const isAccSelected = activeAccountId === acc.id
                        const isCracked = acc.status === 'BREACHED'
                        return (
                          <div
                            key={acc.id}
                            onClick={(e) => {
                              e.stopPropagation()
                              setActiveAccountId(acc.id)
                              handleNodeClick(acc.id)
                            }}
                            className={`flex items-center justify-between px-1.5 py-1 rounded cursor-pointer transition-all ${
                              isAccSelected
                                ? 'bg-rose-950/60 border border-rose-500/80 shadow-[0_0_8px_rgba(244,63,94,0.3)]'
                                : 'bg-black/30 hover:bg-slate-800/40 border border-slate-800/60'
                            }`}
                          >
                            <div className="flex items-center gap-1.5 min-w-0">
                              <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${isCracked ? 'bg-rose-400' : 'bg-amber-400'}`} />
                              <span className="font-mono text-[9px] text-white font-semibold whitespace-nowrap">{acc.shortName}</span>
                            </div>
                            <div className="flex items-center gap-1.5 shrink-0">
                              <span className="font-mono text-[8px] text-amber-300 font-medium">
                                {acc.crackTime.split(' ')[0]}
                              </span>
                              <span
                                className={`font-mono text-[7px] font-bold px-1 py-0.2 rounded uppercase ${
                                  isCracked
                                    ? 'bg-rose-500/20 text-rose-300 border border-rose-500/40'
                                    : 'bg-amber-500/20 text-amber-300 border border-amber-500/40'
                                }`}
                              >
                                {isCracked ? 'CRACKED' : 'AT RISK'}
                              </span>
                            </div>
                          </div>
                        )
                      })}
                    </div>
                  </div>
                )
              }

              return (
                <div
                  key={node.id}
                  onClick={() => handleNodeClick(node.id)}
                  className={`rounded-lg p-2.5 shadow-md transition-all cursor-pointer relative ${
                    isTargetScanning
                      ? 'bg-[#151224] border-2 border-amber-400 ring-2 ring-amber-400 shadow-[0_0_24px_rgba(251,191,36,0.7)] animate-pulse'
                      : isBreached
                      ? 'bg-[#120a16] border-2 border-rose-500/80 hover:border-rose-400 shadow-[0_0_20px_rgba(251,113,133,0.25)]'
                      : node.status === 'LEAKED'
                      ? 'bg-[#120a16] border border-rose-500/60 hover:border-rose-400'
                      : 'bg-[#0a1428] border border-amber-500/50 hover:border-amber-400'
                  } ${isSelected && !isTargetScanning ? 'ring-2 ring-cyan-400/80 shadow-[0_0_18px_rgba(34,211,238,0.4)]' : ''}`}
                >
                  {isTargetScanning && (
                    <div className="absolute -top-2.5 -right-2 px-2 py-0.5 rounded-full bg-amber-400 text-black font-mono text-[8.5px] font-black tracking-wider uppercase shadow-[0_0_10px_#fbbf24] flex items-center gap-1 z-30 animate-bounce">
                      <span className="material-symbols-outlined text-[11px] animate-spin">radar</span>
                      <span>
                        {node.id === 'vault-docs'
                          ? 'SCANNING: DATA LEAKS'
                          : 'SCANNING: DAST SSRF'}
                      </span>
                    </div>
                  )}
                  {isBreached && !isTargetScanning && (
                    <span className="absolute -inset-1 rounded-lg border border-rose-500/40 animate-ping pointer-events-none" />
                  )}
                  <div className="flex items-center justify-between mb-1">
                    <div className="flex items-center gap-1.5">
                      <span
                        className={`material-symbols-outlined text-[15px] ${
                          isBreached || node.status === 'LEAKED' ? 'text-rose-400' : 'text-amber-400'
                        }`}
                      >
                        {node.icon}
                      </span>
                      <span
                        className={`font-mono text-[11px] font-bold ${
                          isBreached || node.status === 'LEAKED' ? 'text-rose-300' : 'text-amber-300'
                        }`}
                      >
                        {node.label}
                      </span>
                    </div>
                    <span
                      className={`px-1.5 py-0.2 rounded font-mono text-[8px] font-bold uppercase tracking-wider ${
                        isBreached
                          ? 'bg-rose-500 text-black font-black animate-pulse'
                          : node.status === 'LEAKED'
                          ? 'bg-rose-500/20 border border-rose-500/40 text-rose-300'
                          : 'bg-amber-500/20 border border-amber-500/40 text-amber-300'
                      }`}
                    >
                      {node.badgeText}
                    </span>
                  </div>
                  <p className="font-body text-[10px] text-slate-300 mb-1">{node.role}</p>
                  <div className="flex items-center justify-between">
                    {node.endpoint ? (
                      <span className="px-1.5 py-0.5 rounded bg-black/60 border border-slate-700 text-slate-300 font-mono text-[9px]">
                        {node.endpoint}
                      </span>
                    ) : (
                      <span className="font-mono text-[9px] text-slate-400 truncate">
                        q4_payroll.xlsx, bank_stmt.pdf, .env
                      </span>
                    )}
                  </div>
                </div>
              )
            })}
          </div>

          {/* ZONE 3: MGMT_NET (172.20.3.0/24) */}
          <div className="rounded-lg p-2.5 bg-[#070e1c]/80 border border-amber-500/20 flex flex-col justify-between">
            <div className="flex items-center justify-between pb-1.5 border-b border-amber-500/20 mb-2">
              <div className="flex items-center gap-1.5">
                <span className="material-symbols-outlined text-[14px] text-amber-400">admin_panel_settings</span>
                <span className="font-mono text-[10px] text-amber-300 font-bold tracking-wider">MGMT_NET</span>
              </div>
              <span className="font-mono text-[9px] text-slate-500">172.20.3.0/24</span>
            </div>

            {/* Node 5: critical-db */}
            {mgmtNodes.map(node => {
              const isTargetScanning = isScanning && (scanningNodeId === node.id || scanningNodeId === 'critical-db')
              return (
                <div
                  key={node.id}
                  onClick={() => handleNodeClick(node.id)}
                  className={`my-auto bg-[#140b18] border-2 border-rose-500 rounded-xl p-3 shadow-[0_0_30px_rgba(251,113,133,0.3)] hover:scale-[1.01] transition-all cursor-pointer relative group ${
                    isTargetScanning
                      ? 'ring-4 ring-rose-400 shadow-[0_0_36px_rgba(244,63,94,0.95)] animate-pulse'
                      : activeNodeId === node.id ? 'ring-2 ring-cyan-400 shadow-[0_0_24px_rgba(34,211,238,0.5)]' : ''
                  }`}
                >
                  {isTargetScanning && (
                    <div className="absolute -top-3 -right-2 px-2 py-0.5 rounded-full bg-rose-500 text-white font-mono text-[8.5px] font-black tracking-wider uppercase shadow-[0_0_12px_#f43f5e] flex items-center gap-1 z-30 animate-bounce">
                      <span className="material-symbols-outlined text-[11px] animate-spin">radar</span>
                      <span>SCANNING: POSTGRES INSPECT</span>
                    </div>
                  )}
                  <span
                    className="absolute -inset-1.5 rounded-xl border border-rose-500/50 animate-ping pointer-events-none"
                    style={{ animationDuration: '2.5s' }}
                  />
                <div className="flex items-center justify-between mb-2">
                  <div className="flex items-center gap-1.5">
                    <span className="material-symbols-outlined text-[18px] text-rose-400">database</span>
                    <span className="font-mono text-[13px] text-rose-300 font-black">{node.label}</span>
                  </div>
                  <span className="px-2 py-0.5 rounded-full bg-rose-500 text-black font-mono text-[9px] font-black uppercase tracking-wider shadow-[0_0_8px_rgba(251,113,133,0.6)]">
                    CROWN JEWEL
                  </span>
                </div>
                <p className="font-body text-[11px] text-slate-300 mb-2">{node.role}</p>
                <div className="flex flex-col gap-1.5">
                  <div className="flex items-center justify-between bg-black/60 border border-rose-500/30 px-2 py-1 rounded">
                    <span className="font-mono text-[9px] text-slate-400">Port 5432 / TLS</span>
                    <span className="font-mono text-[9px] text-rose-400 font-bold">IN REACH (1 HOP)</span>
                  </div>
                  <div className="flex items-center justify-between bg-black/60 border border-slate-800 px-2 py-1 rounded">
                    <span className="font-mono text-[9px] text-slate-400">Asset Class</span>
                    <span className="font-mono text-[9px] text-cyan-300 font-medium">PII &amp; Ledger DB</span>
                  </div>
                </div>
              </div>
            )
          })}

            <div className="text-[9px] font-mono text-slate-500 flex items-center justify-between pt-1">
              <span>Crown Jewel Isolation</span>
              <span className="text-rose-400 font-bold animate-pulse">BREACH THREAT</span>
            </div>
          </div>
        </div>
      </div>

      {/* Bottom Replay Player Strip & Inspector Dock */}
      <div className="bg-[#091124] border-t border-slate-800/80 p-2.5 flex flex-col gap-2">
        {/* Step Replay Toolbar */}
        <div className="flex flex-wrap items-center justify-between gap-2 bg-[#060b18] border border-slate-800 px-3 py-1.5 rounded-lg">
          <div className="flex items-center gap-2">
            <span className="material-symbols-outlined text-[15px] text-cyan-400">history</span>
            <span className="font-mono text-[11px] text-white font-bold">
              Step {currentStep.stepNumber} of {BREACH_REPLAY_STEPS.length}:
            </span>
            <span className="font-body text-[11px] text-slate-300">{currentStep.title}</span>
          </div>

          <div className="flex items-center gap-2">
            <div className="flex items-center gap-1">
              <button
                onClick={handlePrevStep}
                className="w-6 h-6 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 flex items-center justify-center transition-colors"
                type="button"
                title="Previous step"
              >
                <span className="material-symbols-outlined text-[13px]">skip_previous</span>
              </button>
              <button
                onClick={() => setIsPlaying(prev => !prev)}
                className="w-6 h-6 rounded bg-cyan-400 text-black flex items-center justify-center font-bold hover:bg-cyan-300 shadow-[0_0_8px_rgba(34,211,238,0.4)]"
                type="button"
                title={isPlaying ? 'Pause replay' : 'Play replay'}
              >
                <span className="material-symbols-outlined text-[13px]">
                  {isPlaying ? 'pause' : 'play_arrow'}
                </span>
              </button>
              <button
                onClick={handleNextStep}
                className="w-6 h-6 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 flex items-center justify-center transition-colors"
                type="button"
                title="Next step"
              >
                <span className="material-symbols-outlined text-[13px]">skip_next</span>
              </button>
            </div>

            {/* 5-Segment Glowing Progress Bar */}
            <div className="flex items-center gap-1 ml-1">
              {BREACH_REPLAY_STEPS.map((step, idx) => (
                <span
                  key={step.stepNumber}
                  onClick={() => {
                    setActiveStepIndex(idx)
                    setFocusedNodeId(step.targetNodeId)
                    onSelectNode?.(step.targetNodeId)
                  }}
                  className={`h-1.5 w-6 rounded-full cursor-pointer transition-all ${
                    idx < activeStepIndex
                      ? 'bg-emerald-400 shadow-[0_0_6px_rgba(52,211,153,0.5)]'
                      : idx === activeStepIndex
                      ? 'bg-cyan-400 shadow-[0_0_8px_rgba(34,211,238,0.8)] animate-pulse'
                      : 'bg-slate-800'
                  }`}
                  title={`Step ${idx + 1}: ${step.title}`}
                />
              ))}
            </div>
          </div>
        </div>

        {/* Active Node Focus Details Bar */}
        <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-2 bg-[#040813] border border-rose-500/30 px-3 py-2 rounded-lg">
          <div className="flex items-center gap-2.5">
            <div className="w-7 h-7 rounded-full bg-rose-500/20 border border-rose-500/40 flex items-center justify-center text-rose-400 shrink-0">
              <span className="material-symbols-outlined text-[16px]">fingerprint</span>
            </div>
            <div className="flex flex-col min-w-0">
              <span className="font-mono text-[11px] text-white font-bold truncate">
                {activeNodeId === 'aarav-identity' || activeNodeId === 'rohan-identity' || activeNodeId === 'ananya-identity' || activeNodeId === 'riya-identity' || focusedNode.id === 'aarav-identity' ? (
                  <>Active Node Focus: {activeAccount.name} ({activeAccount.code}) — {activeAccount.role} (INTERNAL_NET)</>
                ) : (
                  <>Active Node Focus: {focusedNode.label} ({focusedNode.zone})</>
                )}
              </span>
              <span className="font-mono text-[10px] text-slate-400 truncate">
                {activeNodeId === 'aarav-identity' || activeNodeId === 'rohan-identity' || activeNodeId === 'ananya-identity' || activeNodeId === 'riya-identity' || focusedNode.id === 'aarav-identity' ? (
                  <>
                    Matched pattern: <span className="text-rose-400 font-semibold">{activeAccount.pattern}</span> | Vector: <span className="text-amber-300 font-semibold">{activeAccount.vectorSummary}</span> | Crack time: <span className="text-rose-400 font-semibold">{activeAccount.crackTime}</span>
                  </>
                ) : focusedNode.id === 'critical-db' ? (
                  <>
                    Port 5432 / TLS PostgreSQL cluster | Status: <span className="text-rose-400 font-semibold">In Reach via SSRF Lateral Hop</span>
                  </>
                ) : focusedNode.id === 'exposed-web' ? (
                  <>
                    CVE-2024-3094 memory flaw | Ingress Ports: <span className="text-cyan-300 font-semibold">80, 443, 8080</span>
                  </>
                ) : (
                  <>
                    Endpoint: <span className="text-amber-400 font-semibold">GET /proxy?url=</span> | Risk: <span className="text-rose-400 font-semibold">{focusedNode.riskScore}/100</span>
                  </>
                )}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <span className="px-2 py-0.5 rounded bg-rose-950/80 border border-rose-500/40 text-rose-300 font-mono text-[10px] font-bold">
              Linked Docs: {activeNodeId === 'aarav-identity' || activeNodeId === 'rohan-identity' || activeNodeId === 'ananya-identity' || activeNodeId === 'riya-identity' || focusedNode.id === 'aarav-identity' ? activeAccount.docsExposed : 3} Exposed
            </span>
            <button
              onClick={onNavigateToAudit}
              className="px-2.5 py-1 rounded bg-[#0b162c] hover:bg-slate-800 border border-cyan-500/30 text-cyan-300 font-mono text-[10px] font-semibold transition-colors flex items-center gap-1 active:scale-95"
              type="button"
            >
              <span>View Hash Audit</span>
              <span className="material-symbols-outlined text-[12px]">open_in_new</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}
