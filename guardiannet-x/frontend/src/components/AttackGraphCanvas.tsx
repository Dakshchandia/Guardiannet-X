import { useMemo, useEffect, useState } from 'react'
import {
  ReactFlow, Background, Controls, ControlButton, MiniMap,
  useNodesState, useEdgesState, useReactFlow,
  MarkerType,
  type Node, type Edge,
} from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import { Play, Map } from 'lucide-react'
import SecurityAssetNode from './nodes/SecurityAssetNode'
import AttackPathEdge from './edges/AttackPathEdge'
import LiveBreachPlayer from './LiveBreachPlayer'
import type { GraphPayload, AttackPathOut, SimState } from '../types/api'

const nodeTypes = { securityAsset: SecurityAssetNode }
const edgeTypes = { attackPath: AttackPathEdge }

// ── Tier-based x positions for 3-tier lab layout ─────────
const ROLE_X: Record<string, number> = {
  COMPROMISED_IDENTITY: 60,
  ENTRY_POINT:          420,
  PIVOT_SERVER:         780,
  CRITICAL_ASSET:       1140,
  STANDARD:             780,
}

interface Props {
  graph:              GraphPayload | null
  topPath:            AttackPathOut | null
  simStates:          Record<string, string>
  onNodeClick:        (nodeId: string) => void
  onUpdateSimStates?: (states: Record<string, SimState>) => void
  onApplyFix?:        () => void
}

function AutoFitView({ nodeCount }: { nodeCount: number }) {
  const { fitView } = useReactFlow()
  useEffect(() => {
    if (nodeCount > 0) {
      const timer = setTimeout(() => {
        fitView({ padding: 0.18, duration: 400 })
      }, 100)
      return () => clearTimeout(timer)
    }
  }, [nodeCount, fitView])
  return null
}

export default function AttackGraphCanvas({
  graph,
  topPath,
  simStates,
  onNodeClick,
  onUpdateSimStates,
  onApplyFix,
}: Props) {
  const [showBreachPlayer, setShowBreachPlayer] = useState(false)
  const [showMiniMap, setShowMiniMap] = useState(false)

  // Sets of node/edge IDs belonging to the top-ranked attack path
  const topPathNodeSet = useMemo(
    () => new Set(topPath?.hop_asset_ids ?? []),
    [topPath],
  )
  const topPathEdgeSet = useMemo(() => {
    const s = new Set<string>()
    for (const e of topPath?.edge_details ?? []) s.add(`${e.source}->${e.target}`)
    return s
  }, [topPath])

  // Build React Flow nodes — guarantee valid {x,y} positions
  const rfNodes: Node[] = useMemo(() => {
    if (!graph || graph.nodes.length === 0) return []

    // Count how many nodes per role for y-stacking
    const roleCount: Record<string, number> = {}

    return graph.nodes.map(n => {
      const role = n.data?.role ?? 'STANDARD'
      const idx  = roleCount[role] ?? 0
      roleCount[role] = idx + 1

      // Use server position if valid, otherwise compute from role/index
      const hasValidPos = n.position &&
        typeof n.position.x === 'number' &&
        typeof n.position.y === 'number' &&
        (n.position.x !== 0 || n.position.y !== 0)

      const position = hasValidPos
        ? n.position
        : { x: (ROLE_X[role] ?? 520), y: idx * 240 + 100 }

      return {
        id:       n.id,
        type:     'securityAsset' as const,
        position,
        data: {
          ...n.data,
          nodeId:           n.id,
          onNodeClick,
          simulation_state: (simStates[n.id] as SimState | undefined) ?? n.data.simulation_state ?? null,
        },
        style: topPathNodeSet.has(n.id) && !simStates[n.id]
          ? { filter: 'drop-shadow(0 0 8px rgba(239,68,68,0.6))' }
          : undefined,
      }
    })
  }, [graph, simStates, topPathNodeSet, onNodeClick])

  // Build React Flow edges
  const rfEdges: Edge[] = useMemo(() => {
    if (!graph || graph.edges.length === 0) return []

    return graph.edges.map(e => {
      const isTopPath = topPathEdgeSet.has(e.id)
      const isBlocked = (e.data as any)?.blocked ?? false
      const isTrust   = (e.data as any)?.edge_type === 'APP_TRUST_LINK'

      const markerColor = isBlocked
        ? '#10B981'
        : isTopPath && isTrust
          ? '#EF4444'
          : isTrust
            ? '#F59E0B'
            : '#475569'

      return {
        id:       e.id,
        source:   e.source,
        target:   e.target,
        type:     'attackPath',
        animated: isTopPath && isTrust && !isBlocked,
        markerEnd: {
          type:   MarkerType.ArrowClosed,
          color:  markerColor,
          width:  16,
          height: 16,
        },
        data: {
          ...(e.data as object),
          isTopPath,
        },
        zIndex: isTopPath ? 10 : 1,
      }
    })
  }, [graph, topPathEdgeSet])

  const [nodes, setNodes, onNodesChange] = useNodesState(rfNodes)
  const [edges, setEdges, onEdgesChange] = useEdgesState(rfEdges)

  // Sync whenever source data changes without blowing away measurement cache
  useEffect(() => {
    setNodes(prevNodes => {
      if (prevNodes.length === rfNodes.length && prevNodes.every((n, i) => n.id === rfNodes[i]?.id)) {
        return prevNodes.map((pn, i) => ({
          ...pn,
          data: rfNodes[i].data,
          style: rfNodes[i].style,
        }))
      }
      return rfNodes
    })
    setEdges(rfEdges)
  }, [rfNodes, rfEdges, setNodes, setEdges])

  // ── Empty state ───────────────────────────────────────
  if (!graph || graph.nodes.length === 0) {
    return (
      <div className="w-full h-full bg-canvas flex items-center justify-center min-h-0">
        <div className="text-center text-subtext select-none">
          <div className="text-5xl mb-3 opacity-30">🛡️</div>
          <p className="font-bold text-slate-400">No scan data yet</p>
          <p className="text-xs mt-1">Click &quot;Run Live Scan&quot; to discover the target lab</p>
        </div>
      </div>
    )
  }

  return (
    <div className="relative w-full h-full flex-1 min-h-0 overflow-hidden flex flex-col bg-canvas">
      {/* Top-path dedicated telemetry & Action Bar — outside canvas bounds to prevent occlusion */}
      {topPath && (
        <div className="px-4 py-2 bg-card/90 backdrop-blur-md border-b border-border flex items-center justify-between gap-3 shrink-0 z-20">
          <div className="flex items-center gap-2 flex-wrap min-w-0">
            <span className="text-crimson font-bold text-xs uppercase tracking-wider flex items-center gap-1.5 shrink-0">
              <span className="w-2 h-2 rounded-full bg-crimson animate-pulse" />
              Attack Path #{topPath.rank}
            </span>
            <span className="text-subtext">·</span>
            <span className="text-slate-200 text-xs font-mono font-medium truncate max-w-xl">
              {topPath.hop_hostnames.join(' → ')}
            </span>
            <span className="text-xs font-bold text-crimson bg-crimson/10 border border-crimson/30 px-2 py-0.5 rounded shrink-0">
              Risk {topPath.risk_score.toFixed(1)}/100
            </span>
            <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold shrink-0 ${
              topPath.status === 'BLOCKED'
                ? 'bg-emerald/20 text-emerald border border-emerald/30'
                : 'bg-crimson/20 text-crimson border border-crimson/30'
            }`}>
              {topPath.status}
            </span>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            {/* Color Legend Pills */}
            <div className="hidden xl:flex items-center gap-3 text-[10px] text-subtext border-r border-border pr-3">
              <div className="flex items-center gap-1.5"><span className="w-2.5 h-0.5 bg-crimson inline-block" /><span>Critical Path</span></div>
              <div className="flex items-center gap-1.5"><span className="w-2.5 h-0.5 bg-amber inline-block" /><span>Trust Link</span></div>
              <div className="flex items-center gap-1.5"><span className="w-2.5 h-0.5 bg-slate-500 inline-block" /><span>Network Route</span></div>
              <div className="flex items-center gap-1.5"><span className="w-2.5 h-0.5 bg-emerald inline-block" /><span>Blocked</span></div>
            </div>

            <button
              onClick={() => setShowBreachPlayer(p => {
                if (p) onUpdateSimStates?.({})
                return !p
              })}
              className="bg-crimson/20 hover:bg-crimson/30 border border-crimson/50 text-white text-xs font-bold px-3 py-1.5 rounded-lg flex items-center gap-1.5 shadow transition-all shrink-0"
            >
              <Play size={12} className="text-crimson fill-crimson" />
              {showBreachPlayer ? 'Close Replay' : 'Play Live Attack Replay'}
            </button>
          </div>
        </div>
      )}

      {/* Live Breach Theatre Modal */}
      <LiveBreachPlayer
        topPath={topPath}
        nodes={(graph?.nodes || []).map(n => ({
          id: n.id,
          hostname: (n.data as any)?.hostname || (n.data as any)?.container_name,
          role: (n.data as any)?.role,
        }))}
        isOpen={showBreachPlayer}
        onClose={() => {
          setShowBreachPlayer(false)
          onUpdateSimStates?.({})
        }}
        onUpdateSimStates={onUpdateSimStates || (() => {})}
        onApplyFix={onApplyFix || (() => {})}
      />

      {/* Unobstructed Canvas Container */}
      <div className="relative flex-1 min-h-0 w-full h-full">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          onNodesChange={onNodesChange}
          onEdgesChange={onEdgesChange}
          nodeTypes={nodeTypes}
          edgeTypes={edgeTypes}
          fitView
          fitViewOptions={{ padding: 0.18 }}
          minZoom={0.25}
          maxZoom={2}
          nodesDraggable
          nodesConnectable={false}
          elevateEdgesOnSelect
          className="w-full h-full absolute inset-0"
          style={{ width: '100%', height: '100%', position: 'absolute', inset: 0 }}
        >
          <AutoFitView nodeCount={nodes.length} />
          <Background color="#1E293B" gap={24} size={1.5} />
          <Controls showInteractive={false} position="bottom-left">
            <ControlButton
              onClick={() => setShowMiniMap(v => !v)}
              title={showMiniMap ? "Hide MiniMap" : "Show MiniMap"}
              className={`!border-border ${showMiniMap ? '!bg-cyan/20 !text-cyan' : '!bg-card !text-subtext'}`}
            >
              <Map size={13} />
            </ControlButton>
          </Controls>

          {showMiniMap && (
            <MiniMap
              position="bottom-left"
              style={{ left: 52, bottom: 8, width: 110, height: 70 }}
              className="!bg-card/90 !border !border-border !rounded-lg shadow-xl"
              pannable
              zoomable
              maskColor="rgba(8,12,20,0.75)"
              nodeColor={n => {
                const sim  = (n.data as any)?.simulation_state
                if (sim === 'ENTRY')       return '#8B5CF6'
                if (sim === 'COMPROMISED') return '#EF4444'
                if (sim === 'AT_RISK')     return '#F59E0B'
                if (sim === 'CONTAINED')   return '#10B981'
                const role = (n.data as any)?.role
                if (role === 'ENTRY_POINT')    return '#06B6D4'
                if (role === 'PIVOT_SERVER')   return '#F59E0B'
                if (role === 'CRITICAL_ASSET') return '#EF4444'
                return '#334155'
              }}
            />
          )}
        </ReactFlow>
      </div>
    </div>
  )
}
