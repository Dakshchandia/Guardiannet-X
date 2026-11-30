import { memo } from 'react'
import { Handle, Position, type NodeProps } from '@xyflow/react'
import type { RFNodeData, AssetRole, SimState } from '../../types/api'

// ── Colour maps ───────────────────────────────────────────

const ROLE_COLORS: Record<AssetRole, { border: string; badge: string; text: string }> = {
  ENTRY_POINT:          { border: 'border-cyan',        badge: 'bg-cyan/20 text-cyan',             text: 'text-cyan'        },
  PIVOT_SERVER:         { border: 'border-amber',       badge: 'bg-amber/20 text-amber',           text: 'text-amber'       },
  CRITICAL_ASSET:       { border: 'border-crimson',     badge: 'bg-crimson/20 text-crimson',       text: 'text-crimson'     },
  STANDARD:             { border: 'border-muted',       badge: 'bg-muted/20 text-subtext',         text: 'text-subtext'     },
  COMPROMISED_IDENTITY: { border: 'border-fuchsia-500', badge: 'bg-fuchsia-500/20 text-fuchsia-400', text: 'text-fuchsia-400' },
}

const SIM_RING: Record<SimState, string> = {
  ENTRY:       'ring-2 ring-violet',
  COMPROMISED: 'ring-2 ring-crimson animate-glow-red',
  AT_RISK:     'ring-2 ring-amber',
  CONTAINED:   'ring-2 ring-emerald',
}

const SIM_LABEL: Record<SimState, { text: string; color: string }> = {
  ENTRY:       { text: 'ENTRY',       color: 'text-violet'  },
  COMPROMISED: { text: 'COMPROMISED', color: 'text-crimson' },
  AT_RISK:     { text: 'AT RISK',     color: 'text-amber'   },
  CONTAINED:   { text: 'CONTAINED',   color: 'text-emerald' },
}

function cvssColor(score: number) {
  if (score >= 9.0) return 'text-crimson'
  if (score >= 7.0) return 'text-orange-400'
  if (score >= 4.0) return 'text-amber'
  return 'text-emerald'
}

function riskBg(score: number) {
  if (score >= 75) return 'bg-crimson/20 text-crimson'
  if (score >= 50) return 'bg-amber/20 text-amber'
  if (score >= 25) return 'bg-yellow-500/20 text-yellow-400'
  return 'bg-emerald/20 text-emerald'
}

// ── Component ─────────────────────────────────────────────

function SecurityAssetNode({ data, selected }: NodeProps) {
  // @xyflow/react v12 types data as Record<string,unknown> — cast via unknown
  const d = data as unknown as RFNodeData & { onNodeClick?: (id: string) => void; nodeId?: string }
  const role = d?.role ?? 'STANDARD'
  const colors  = ROLE_COLORS[role] ?? ROLE_COLORS.STANDARD
  const simRing = d?.simulation_state ? SIM_RING[d.simulation_state] : ''
  const simLbl  = d?.simulation_state ? SIM_LABEL[d.simulation_state] : null
  const riskScore = typeof d?.risk_score === 'number' ? d.risk_score : 0
  const cveCount = d?.cve_count ?? 0
  const critCveCount = d?.critical_cve_count ?? 0
  const criticality = d?.criticality ?? 5
  const ips = Array.isArray(d?.ip_addresses) ? d.ip_addresses : []
  const zones = Array.isArray(d?.network_zones) ? d.network_zones : []

  return (
    <div
      className={`
        relative bg-card2 border-2 ${colors.border} rounded-xl
        w-[210px] cursor-pointer shadow-lg
        transition-all duration-200
        ${simRing}
        ${selected ? 'brightness-125' : 'hover:brightness-110'}
      `}
      onClick={() => d.onNodeClick?.(d.nodeId ?? '')}
    >
      <Handle type="target" position={Position.Left}
        className="!w-2 !h-2 !border-2" style={{ borderColor: colors.border.replace('border-','') }} />

      {/* Header */}
      <div className={`px-3 py-1.5 border-b ${colors.border.replace('border-','border-b-')} border-opacity-30 flex items-center justify-between gap-2`}>
        <span className={`text-xs font-bold truncate ${colors.text}`}>
          {d?.hostname || d?.label || 'Host'}
        </span>
        <span className={`text-[9px] font-bold px-1.5 py-0.5 rounded-full shrink-0 ${colors.badge}`}>
          {role.replace('_', ' ')}
        </span>
      </div>

      {/* Body */}
      <div className="px-3 py-2 flex flex-col gap-1.5">
        {/* IPs + zones */}
        <div className="flex flex-wrap gap-1">
          {ips.map(ip => (
            <span key={ip} className="text-[9px] bg-muted/30 text-subtext px-1.5 py-0.5 rounded font-mono">
              {ip}
            </span>
          ))}
          {zones.map(z => (
            <span key={z} className="text-[9px] bg-cyan/10 text-cyan/70 px-1.5 py-0.5 rounded">
              {z.replace('guardiannet-x_','').replace('guardiannet_','')}
            </span>
          ))}
        </div>

        {/* Criticality + Risk */}
        <div className="flex items-center gap-2">
          <span className="text-[10px] text-subtext">Criticality</span>
          <span className={`text-[10px] font-bold ${cvssColor(criticality)}`}>{criticality}/10</span>
          <span className={`ml-auto text-[10px] font-bold px-1.5 py-0.5 rounded ${riskBg(riskScore)}`}>
            Risk {riskScore.toFixed(0)}
          </span>
        </div>

        {/* CVEs */}
        {cveCount > 0 && (
          <div className="flex items-center gap-1.5">
            <span className={`text-[10px] font-bold px-1.5 py-0.5 rounded ${
              critCveCount > 0 ? 'bg-crimson/20 text-crimson' : 'bg-amber/20 text-amber'
            }`}>
              {cveCount} CVEs
              {critCveCount > 0 && ` · ${critCveCount}C`}
            </span>
          </div>
        )}

        {/* Simulation state ring label */}
        {simLbl && (
          <div className={`text-[10px] font-bold tracking-widest ${simLbl.color} border border-current/30 rounded px-1.5 py-0.5 text-center`}>
            ◉ {simLbl.text}
          </div>
        )}
      </div>

      <Handle type="source" position={Position.Right}
        className="!w-2 !h-2 !border-2" style={{ borderColor: colors.border.replace('border-','') }} />
    </div>
  )
}

export default memo(SecurityAssetNode)
