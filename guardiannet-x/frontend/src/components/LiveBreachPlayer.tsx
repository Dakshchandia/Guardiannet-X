import React, { useState, useEffect } from 'react'
import {
  Play, Pause, SkipForward, RotateCcw, ShieldAlert, ShieldCheck,
  Flame, Database, Globe, ArrowRight, X
} from 'lucide-react'
import type { AttackPathOut, SimState } from '../types/api'

export interface BreachStage {
  stageNumber: number
  title: string
  subTitle: string
  sourceHost: string
  targetHost: string
  technique: string
  exploitedFlaw: string
  impact: string
  compromisedData?: string[]
  nodeStates: Record<string, SimState>
}

interface Props {
  topPath: AttackPathOut | null
  nodes: { id: string; hostname?: string; role?: string }[]
  isOpen: boolean
  onClose: () => void
  onUpdateSimStates: (states: Record<string, SimState>) => void
  onApplyFix: () => void
}

export default function LiveBreachPlayer({
  topPath,
  nodes,
  isOpen,
  onClose,
  onUpdateSimStates,
  onApplyFix,
}: Props) {
  const [currentStep, setCurrentStep] = useState(1)
  const [isPlaying, setIsPlaying] = useState(false)

  // Map hostnames to node IDs
  const exposedWebId = nodes.find(n => n.hostname?.includes('exposed-web'))?.id || 'exposed-web'
  const internalAppId = nodes.find(n => n.hostname?.includes('internal-app'))?.id || 'internal-app'
  const criticalDbId = nodes.find(n => n.hostname?.includes('critical-db'))?.id || 'critical-db'

  const stages: BreachStage[] = [
    {
      stageNumber: 1,
      title: 'Stage 1: Perimeter Recon & Intrusion',
      subTitle: 'Public DMZ Entry Point Compromised',
      sourceHost: 'ATTACKER (WAN)',
      targetHost: 'exposed-web (172.28.1.10)',
      technique: 'Unauthenticated GET /debug/env + Missing CSP/HSTS Security Headers',
      exploitedFlaw: 'DAST-INFO-LEAK & DAST-HDR-CSP (CVSS 7.5)',
      impact: 'Attacker harvests internal service configuration and detects proxy endpoints.',
      nodeStates: {
        [exposedWebId]: 'ENTRY',
        [internalAppId]: 'AT_RISK',
        [criticalDbId]: 'CONTAINED',
      },
    },
    {
      stageNumber: 2,
      title: 'Stage 2: Lateral Subnet Pivot (SSRF)',
      subTitle: 'DMZ to Internal Microservice Transition',
      sourceHost: 'exposed-web (172.28.2.10)',
      targetHost: 'internal-app (172.28.2.20:5000)',
      technique: 'Critical SSRF via /api/proxy?target=http://internal-app:5000/api/v1/internal/records',
      exploitedFlaw: 'DAST-SSRF-PIVOT & Shared Subnet (CVSS 9.8)',
      impact: 'Attacker leverages multi-homed DMZ container to bypass perimeter firewall and reach internal network.',
      nodeStates: {
        [exposedWebId]: 'COMPROMISED',
        [internalAppId]: 'COMPROMISED',
        [criticalDbId]: 'AT_RISK',
      },
    },
    {
      stageNumber: 3,
      title: 'Stage 3: Crown Jewel Database Exfiltration',
      subTitle: 'Critical Vault Compromise & Data Leak',
      sourceHost: 'internal-app (172.28.2.20)',
      targetHost: 'critical-db (172.28.2.30:5432)',
      technique: 'PostgreSQL Trust Authentication & Active Credential Link',
      exploitedFlaw: 'APP_TRUST_LINK & pg_hba.conf Trust Auth (CVSS 10.0)',
      impact: 'Unauthenticated administrative access to PostgreSQL vault containing sensitive financial tables.',
      compromisedData: [
        'customer_financial_records (14,280 rows)',
        'api_master_keys & secrets',
        'enterprise_vault.transfers_log',
      ],
      nodeStates: {
        [exposedWebId]: 'COMPROMISED',
        [internalAppId]: 'COMPROMISED',
        [criticalDbId]: 'COMPROMISED',
      },
    },
  ]

  const activeStage = stages[currentStep - 1] || stages[0]

  // Update canvas node states when stage changes
  useEffect(() => {
    if (isOpen) {
      onUpdateSimStates(activeStage.nodeStates)
    }
  }, [currentStep, isOpen])

  // Playback timer
  useEffect(() => {
    if (!isPlaying || !isOpen) return
    const timer = setInterval(() => {
      setCurrentStep(s => {
        if (s >= stages.length) {
          setIsPlaying(false)
          return s
        }
        return s + 1
      })
    }, 3200)
    return () => clearInterval(timer)
  }, [isPlaying, isOpen, stages.length])

  function handleReset() {
    setIsPlaying(false)
    setCurrentStep(1)
  }

  function handleClose() {
    setIsPlaying(false)
    onUpdateSimStates({})
    onClose()
  }

  if (!isOpen) return null

  return (
    <div className="absolute top-12 left-4 z-30 w-[340px] max-h-[305px] overflow-y-auto bg-card/95 backdrop-blur-md border border-crimson/50 rounded-2xl shadow-2xl p-2.5 flex flex-col gap-1.5 animate-in fade-in zoom-in-95 duration-200">
      {/* Top Header */}
      <div className="flex items-center justify-between border-b border-border/80 pb-1.5">
        <div className="flex items-center gap-1.5">
          <span className="p-1 rounded-lg bg-crimson/20 text-crimson">
            <Flame size={14} className="animate-pulse" />
          </span>
          <div>
            <h4 className="text-[11px] font-bold text-white tracking-wide uppercase">
              Live Attack Breach Replay
            </h4>
            <p className="text-[9px] text-subtext">Interactive Kill Chain HUD</p>
          </div>
        </div>
        <button
          onClick={handleClose}
          className="text-subtext hover:text-white p-1 rounded-lg hover:bg-muted/40 transition-colors"
        >
          <X size={14} />
        </button>
      </div>

      {/* Stage Stepper Tabs */}
      <div className="flex gap-1 bg-canvas/60 p-0.5 rounded-lg border border-border/60">
        {stages.map(st => (
          <button
            key={st.stageNumber}
            onClick={() => { setIsPlaying(false); setCurrentStep(st.stageNumber) }}
            className={`flex-1 py-0.5 px-1 rounded text-[9px] font-bold uppercase tracking-wider transition-all ${
              currentStep === st.stageNumber
                ? 'bg-crimson text-white shadow'
                : currentStep > st.stageNumber
                  ? 'bg-crimson/20 text-crimson'
                  : 'text-subtext hover:text-slate-300'
            }`}
          >
            Stage {st.stageNumber}
          </button>
        ))}
      </div>

      {/* Stage Detail Card */}
      <div className="bg-canvas/80 border border-border rounded-xl p-2 flex flex-col gap-1 text-[10px]">
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-bold text-crimson flex items-center gap-1 truncate">
            <Globe size={11} /> {activeStage.title}
          </span>
          <span className="text-[8px] px-1.5 py-0.2 rounded-full bg-crimson/20 text-crimson font-bold border border-crimson/30">
            BREACH
          </span>
        </div>

        <div className="text-[10px] text-slate-300 flex items-center gap-1 font-mono py-0.5 px-1.5 rounded bg-muted/30 border border-border/50 truncate">
          <span className="text-cyan truncate">{activeStage.sourceHost}</span>
          <ArrowRight size={10} className="text-crimson shrink-0" />
          <span className="text-orange-400 truncate">{activeStage.targetHost}</span>
        </div>

        <p className="text-[10px] text-subtext leading-tight line-clamp-2">{activeStage.impact}</p>

        {/* Compromised Data Alert (Stage 3) */}
        {activeStage.compromisedData && (
          <div className="bg-crimson/10 border border-crimson/40 rounded p-1 flex flex-col gap-0.5">
            <span className="text-[9px] font-bold text-crimson flex items-center gap-1">
              <Database size={10} /> Data Compromised:
            </span>
            <span className="font-mono text-[9px] text-crimson/90 truncate">
              customer_financials, api_master_keys
            </span>
          </div>
        )}
      </div>

      {/* Control Buttons */}
      <div className="flex items-center gap-1.5 pt-0.5">
        <button
          onClick={() => setIsPlaying(p => !p)}
          className={`flex-1 flex items-center justify-center gap-1 py-1 px-2 rounded-lg text-[11px] font-bold transition-all ${
            isPlaying ? 'bg-amber text-canvas hover:brightness-110' : 'btn-primary'
          }`}
        >
          {isPlaying ? <><Pause size={12} /> Pause</> : <><Play size={12} /> Play Attack</>}
        </button>

        <button
          onClick={() => {
            setIsPlaying(false)
            setCurrentStep(s => (s < stages.length ? s + 1 : 1))
          }}
          className="btn-ghost p-1.5"
          title="Step Forward"
        >
          <SkipForward size={12} />
        </button>

        <button
          onClick={handleReset}
          className="btn-ghost p-1.5"
          title="Reset Replay"
        >
          <RotateCcw size={12} />
        </button>
      </div>

      {/* Direct Stop Attack CTA */}
      <button
        onClick={() => {
          handleClose()
          onApplyFix()
        }}
        className="w-full bg-emerald text-canvas hover:brightness-110 font-bold py-1.5 px-2 rounded-lg text-[11px] flex items-center justify-center gap-1 shadow transition-all"
      >
        <ShieldCheck size={13} /> Stop Attack (Apply Fix & Verify)
      </button>
    </div>
  )
}
