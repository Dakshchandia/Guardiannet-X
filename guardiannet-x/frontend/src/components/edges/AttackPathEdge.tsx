import { memo, useState } from 'react'
import {
  getStraightPath, EdgeLabelRenderer, BaseEdge,
  type EdgeProps,
} from '@xyflow/react'
import type { RFEdgeData } from '../../types/api'

type ExtendedEdgeData = RFEdgeData & { isTopPath?: boolean }

function AttackPathEdge({
  id, sourceX, sourceY, targetX, targetY,
  data, markerEnd,
}: EdgeProps) {
  const d         = data as ExtendedEdgeData | undefined
  const isBlocked = d?.blocked    ?? false
  const isTrust   = d?.edge_type === 'APP_TRUST_LINK'
  const isTopPath = d?.isTopPath  ?? false

  const [hovered, setHovered] = useState(false)

  const [edgePath, labelX, labelY] = getStraightPath({
    sourceX, sourceY, targetX, targetY,
  })

  // Colour priority: blocked > top-path trust > regular trust > network route
  const strokeColor = isBlocked
    ? '#10B981'                       // emerald — verified blocked
    : isTopPath && isTrust
      ? '#EF4444'                     // crimson — #1 attack path trust link
      : isTrust
        ? '#F59E0B'                   // amber   — other trust links
        : '#475569'                   // slate   — regular network routes

  const strokeWidth    = isTopPath && isTrust ? 2.8 : isTrust ? 2.0 : 1.5
  const strokeDasharray = isBlocked ? '6 4' : undefined

  return (
    <>
      {/* Wide transparent hit-area for hover detection */}
      <path
        d={edgePath}
        fill="none"
        stroke="transparent"
        strokeWidth={20}
        style={{ cursor: 'pointer' }}
        onMouseEnter={() => setHovered(true)}
        onMouseLeave={() => setHovered(false)}
      />

      <BaseEdge
        id={id}
        path={edgePath}
        markerEnd={markerEnd}
        style={{
          stroke:          strokeColor,
          strokeWidth,
          strokeDasharray,
          opacity:         isBlocked ? 0.75 : 1,
        }}
        className={
          !isBlocked && isTopPath && isTrust
            ? 'attack-edge-animated'
            : ''
        }
      />

      {/* BLOCKED · VERIFIED pill */}
      {isBlocked && (
        <EdgeLabelRenderer>
          <div
            style={{
              transform: `translate(-50%,-50%) translate(${labelX}px,${labelY}px)`,
              pointerEvents: 'none',
              position: 'absolute',
            }}
          >
            <span className="text-[9px] bg-emerald/20 text-emerald border border-emerald/40 px-1.5 py-0.5 rounded-full font-bold shadow">
              BLOCKED · VERIFIED
            </span>
          </div>
        </EdgeLabelRenderer>
      )}

      {/* Hover tooltip */}
      {hovered && d && (
        <EdgeLabelRenderer>
          <div
            style={{
              transform: `translate(-50%,-50%) translate(${labelX}px,${labelY - 28}px)`,
              pointerEvents: 'none',
              position: 'absolute',
              zIndex: 100,
            }}
          >
            <div className="bg-card border border-border rounded-lg px-2.5 py-1.5 text-[10px] text-subtext max-w-[220px] shadow-2xl">
              <div className="font-bold text-white mb-0.5 flex items-center gap-1.5">
                <span
                  className="w-2 h-2 rounded-full inline-block"
                  style={{ background: strokeColor }}
                />
                {d.edge_type.replace(/_/g, ' ')}
                {isTopPath && (
                  <span className="text-crimson text-[8px] font-bold">TOP PATH</span>
                )}
              </div>
              {d.reason && (
                <div className="text-subtext leading-snug">{d.reason}</div>
              )}
              {d.ports.length > 0 && (
                <div className="mt-1 text-cyan font-mono">
                  Ports: {d.ports.join(', ')}
                </div>
              )}
            </div>
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  )
}

export default memo(AttackPathEdge)
