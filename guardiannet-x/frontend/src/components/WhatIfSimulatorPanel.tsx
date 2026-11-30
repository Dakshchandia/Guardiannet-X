import { useState, useEffect } from 'react'
import { Zap, X, Loader2, AlertTriangle, Target } from 'lucide-react'
import { runWhatIf } from '../api/client'
import type { AssetOut, WhatIfResponse, SimState } from '../types/api'

const STATE_STYLES: Record<SimState, { ring: string; badge: string; label: string }> = {
  ENTRY:       { ring: 'border-violet',  badge: 'bg-violet/20 text-violet',   label: 'ENTRY' },
  COMPROMISED: { ring: 'border-crimson', badge: 'bg-crimson/20 text-crimson', label: 'COMPROMISED' },
  AT_RISK:     { ring: 'border-amber',   badge: 'bg-amber/20 text-amber',     label: 'AT RISK' },
  CONTAINED:   { ring: 'border-emerald', badge: 'bg-emerald/20 text-emerald', label: 'CONTAINED' },
}

interface Props {
  scanId:   string | null
  nodeId:   string | null
  asset:    AssetOut | null
  onClose:  () => void
  onResult: (r: WhatIfResponse) => void
}

export default function WhatIfSimulatorPanel({ scanId, nodeId, asset, onClose, onResult }: Props) {
  const [loading, setLoading] = useState(false)
  const [result,  setResult]  = useState<WhatIfResponse | null>(null)
  const [error,   setError]   = useState<string | null>(null)

  // Reset stale results whenever the selected node changes
  useEffect(() => {
    setResult(null)
    setError(null)
  }, [nodeId])

  if (!nodeId || !scanId) return null

  async function run() {
    if (!scanId || !nodeId) return
    setLoading(true)
    setError(null)
    try {
      const r = await runWhatIf({
        scan_id:             scanId,
        compromised_node_id: nodeId,
        blocked_edge_ids:    [],
      })
      setResult(r)
      onResult(r)
    } catch (e: any) {
      setError((e as any).userMessage ?? e?.message ?? 'Simulation failed')
    } finally {
      setLoading(false)
    }
  }

  const displayName = asset?.hostname ?? asset?.container_name ?? nodeId.slice(0, 8)
  const displayIps  = asset?.ip_addresses.join(', ') ?? ''
  const displayRole = asset?.role.replace(/_/g, ' ') ?? ''

  return (
    <div className="absolute bottom-4 left-4 w-80 z-30 bg-card border border-border rounded-2xl shadow-2xl overflow-hidden">
      {/* Header */}
      <div className="flex items-center justify-between px-4 py-3 border-b border-border bg-muted/20">
        <div className="flex items-center gap-2">
          <Zap className="text-amber" size={16} />
          <span className="text-sm font-bold">What-If Simulator</span>
        </div>
        <button onClick={onClose} className="text-subtext hover:text-white transition-colors">
          <X size={15} />
        </button>
      </div>

      <div className="p-4 flex flex-col gap-3">
        {/* Selected node info */}
        <div className="bg-muted/20 border border-border rounded-xl p-3">
          <p className="text-[10px] text-subtext uppercase tracking-wider mb-1">
            Simulating breach from
          </p>
          <div className="flex items-center gap-2">
            <Target size={14} className="text-violet shrink-0" />
            <span className="font-bold text-sm text-cyan truncate">{displayName}</span>
          </div>
          {(displayIps || displayRole) && (
            <p className="text-[10px] text-subtext mt-0.5">
              {displayIps}{displayIps && displayRole ? ' · ' : ''}{displayRole}
            </p>
          )}
        </div>

        <button
          onClick={run}
          disabled={loading}
          className="btn-danger w-full flex items-center justify-center gap-2 disabled:opacity-60"
        >
          {loading
            ? <><Loader2 size={14} className="animate-spin" /> Simulating blast radius…</>
            : <><Zap size={14} /> Run Blast-Radius Simulation</>
          }
        </button>

        {error && (
          <div className="flex gap-2 text-crimson text-xs bg-crimson/10 border border-crimson/30 rounded-lg p-2">
            <AlertTriangle size={14} className="shrink-0 mt-0.5" />
            {error}
          </div>
        )}

        {result && (
          <div className="flex flex-col gap-2">
            {/* Blast radius metric */}
            <div className="bg-crimson/10 border border-crimson/30 rounded-xl p-3 text-center">
              <p className="text-[10px] text-subtext uppercase tracking-widest mb-1">
                Blast Radius
              </p>
              <p className="text-4xl font-bold text-crimson">
                {result.blast_radius_pct.toFixed(0)}%
              </p>
              <p className="text-[10px] text-subtext mt-1">
                {result.node_states.filter(n => n.state !== 'CONTAINED').length} of{' '}
                {result.node_states.length} assets affected
              </p>
            </div>

            {/* Crown jewels exposed */}
            {result.exposed_crown_jewels.length > 0 && (
              <div className="bg-crimson/10 border border-crimson/30 rounded-xl p-2">
                <p className="text-[10px] font-bold text-crimson mb-1">
                  ⚠ Crown Jewels Exposed
                </p>
                {result.exposed_crown_jewels.map(h => (
                  <p key={h} className="text-xs text-white">{h}</p>
                ))}
              </div>
            )}

            {/* Per-node state list */}
            <div className="flex flex-col gap-1 max-h-44 overflow-y-auto">
              {result.node_states.map(ns => {
                const s = STATE_STYLES[ns.state]
                return (
                  <div
                    key={ns.node_id}
                    className={`flex items-center justify-between border ${s.ring}/40 rounded-lg px-2.5 py-1`}
                  >
                    <span className="text-xs text-white truncate">{ns.hostname}</span>
                    <span className={`text-[9px] font-bold px-1.5 py-0.5 rounded-full ${s.badge}`}>
                      {s.label}
                    </span>
                  </div>
                )
              })}
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
