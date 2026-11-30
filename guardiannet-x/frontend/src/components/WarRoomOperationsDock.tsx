import { useState } from 'react'
import { Terminal, Server, ShieldAlert, GitCommit, ChevronDown, ChevronUp, ExternalLink, Cpu } from 'lucide-react'
import LiveScannerConsole from './LiveScannerConsole'
import type { ScanProgressEvent } from '../types/api'
import type { GraphNode, AttackStep } from '../types/guardiannet'
import { BREACH_REPLAY_STEPS } from '../data/mockTelemetry'

type DockTab = 'console' | 'assets' | 'killchain'

interface Props {
  events: ScanProgressEvent[]
  running: boolean
  stage: string
  pct: number
  activeTarget?: string
  activeEngine?: string
  nodes?: GraphNode[]
  onSelectNode?: (nodeId: string) => void
  onNavigateToAudit?: () => void
}

export default function WarRoomOperationsDock({
  events,
  running,
  stage,
  pct,
  activeTarget,
  activeEngine,
  nodes = [],
  onSelectNode,
  onNavigateToAudit,
}: Props) {
  const [activeTab, setActiveTab] = useState<DockTab>('console')
  const [collapsed, setCollapsed] = useState(false)

  return (
    <div className="w-full bg-[#070e1e]/98 border border-cyan-500/25 rounded-xl shadow-[0_8px_32px_rgba(0,0,0,0.6)] backdrop-blur-xl overflow-hidden flex flex-col transition-all duration-200">
      {/* ── Dock Tab Header ───────────────────────────────────────────── */}
      <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-1.5 bg-[#09152b] border-b border-slate-800/80 shrink-0">
        <div className="flex items-center gap-1">
          {/* Tab 1: Live Scanner Terminal */}
          <button
            onClick={() => setActiveTab('console')}
            className={`px-3 py-1 rounded-lg font-mono text-[11px] font-bold transition-all flex items-center gap-1.5 cursor-pointer ${
              activeTab === 'console'
                ? 'bg-cyan-950/90 text-cyan-200 border border-cyan-400 shadow-[0_0_10px_rgba(34,211,238,0.3)]'
                : 'text-slate-400 hover:text-white hover:bg-slate-900 border border-transparent'
            }`}
            type="button"
          >
            <Terminal size={12} className={activeTab === 'console' ? 'text-cyan-400' : 'text-slate-400'} />
            <span>Live Scanner Console</span>
            <span className="px-1.5 py-0.2 rounded-full bg-slate-900 border border-slate-800 text-[9px] text-cyan-300 font-mono">
              {events.length}
            </span>
            {running && <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-ping" />}
          </button>

          {/* Tab 2: Discovered Assets & Subnets */}
          <button
            onClick={() => setActiveTab('assets')}
            className={`px-3 py-1 rounded-lg font-mono text-[11px] font-bold transition-all flex items-center gap-1.5 cursor-pointer ${
              activeTab === 'assets'
                ? 'bg-cyan-950/90 text-cyan-200 border border-cyan-400 shadow-[0_0_10px_rgba(34,211,238,0.3)]'
                : 'text-slate-400 hover:text-white hover:bg-slate-900 border border-transparent'
            }`}
            type="button"
          >
            <Server size={12} className={activeTab === 'assets' ? 'text-cyan-400' : 'text-slate-400'} />
            <span>Discovered Assets ({nodes.length || 5})</span>
          </button>

          {/* Tab 3: Kill-Chain Hops */}
          <button
            onClick={() => setActiveTab('killchain')}
            className={`px-3 py-1 rounded-lg font-mono text-[11px] font-bold transition-all flex items-center gap-1.5 cursor-pointer ${
              activeTab === 'killchain'
                ? 'bg-cyan-950/90 text-cyan-200 border border-cyan-400 shadow-[0_0_10px_rgba(34,211,238,0.3)]'
                : 'text-slate-400 hover:text-white hover:bg-slate-900 border border-transparent'
            }`}
            type="button"
          >
            <GitCommit size={12} className={activeTab === 'killchain' ? 'text-cyan-400' : 'text-slate-400'} />
            <span>Kill-Chain Replay (4)</span>
          </button>
        </div>

        {/* Right Dock Controls */}
        <div className="flex items-center gap-2">
          {running && (
            <span className="flex items-center gap-1 px-2 py-0.5 rounded bg-amber-950/60 border border-amber-500/40 font-mono text-[10px] text-amber-300 font-bold animate-pulse">
              <span className="w-1.5 h-1.5 rounded-full bg-amber-400" />
              SCANNING IN PROGRESS ({pct}%)
            </span>
          )}

          <button
            onClick={() => setCollapsed(prev => !prev)}
            className="p-1 rounded text-slate-400 hover:text-white hover:bg-slate-800 transition-colors"
            title={collapsed ? 'Expand panel' : 'Collapse panel'}
            type="button"
          >
            {collapsed ? <ChevronDown size={14} /> : <ChevronUp size={14} />}
          </button>
        </div>
      </div>

      {/* ── Dock Body Content ─────────────────────────────────────────── */}
      {!collapsed && (
        <div className="transition-all duration-300">
          {activeTab === 'console' ? (
            /* Tab 1: Live Terminal Output */
            <LiveScannerConsole
              events={events}
              running={running}
              activeTarget={activeTarget}
              activeEngine={activeEngine}
              stage={stage}
              pct={pct}
            />
          ) : activeTab === 'assets' ? (
            /* Tab 2: Discovered Assets Table */
            <div className="overflow-x-auto p-3 font-mono text-[11px]">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400 text-[10px] uppercase tracking-wider">
                    <th className="pb-2 pl-2">Asset / Container</th>
                    <th className="pb-2">Zone &amp; IP</th>
                    <th className="pb-2">Role &amp; Tech Stack</th>
                    <th className="pb-2">Open Ports / Services</th>
                    <th className="pb-2">Vulnerabilities &amp; Findings</th>
                    <th className="pb-2 text-right pr-2">Threat Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 text-slate-300">
                  {nodes.map(n => (
                    <tr
                      key={n.id}
                      onClick={() => onSelectNode?.(n.id)}
                      className="hover:bg-cyan-950/20 cursor-pointer transition-colors"
                    >
                      <td className="py-2.5 pl-2 font-bold text-white flex items-center gap-1.5">
                        <span className="material-symbols-outlined text-[15px] text-cyan-400">
                          {n.icon || 'dns'}
                        </span>
                        <span>{n.label}</span>
                      </td>
                      <td className="py-2.5">
                        <span className="text-cyan-300 font-semibold">{n.ip}</span>
                        <span className="text-slate-500 text-[9px] block">{n.zone}</span>
                      </td>
                      <td className="py-2.5 text-slate-300 text-[10.5px]">
                        <span>{n.role}</span>
                      </td>
                      <td className="py-2.5">
                        <div className="flex items-center gap-1 flex-wrap">
                          {n.ports.map((p, idx) => (
                            <span
                              key={idx}
                              className="px-1.5 py-0.2 rounded bg-black/60 border border-slate-700 text-cyan-300 text-[9px]"
                            >
                              {p}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td className="py-2.5">
                        {n.cves && n.cves.length > 0 ? (
                          <div className="flex flex-col gap-0.5">
                            {n.cves.map((c, i) => (
                              <span key={i} className="text-rose-400 text-[10px] font-bold">
                                {c}
                              </span>
                            ))}
                          </div>
                        ) : n.endpoint ? (
                          <span className="text-amber-300 text-[10px] font-bold">
                            SSRF: {n.endpoint}
                          </span>
                        ) : n.metadata?.matchedPattern ? (
                          <span className="text-rose-400 text-[10px] font-bold">
                            OSINT Cracked: {n.metadata.matchedPattern}
                          </span>
                        ) : (
                          <span className="text-slate-400 text-[10px]">Verified Config</span>
                        )}
                      </td>
                      <td className="py-2.5 text-right pr-2">
                        <span
                          className={`px-2 py-0.5 rounded text-[9px] font-black uppercase tracking-wider ${
                            n.status === 'BREACHED'
                              ? 'bg-rose-500 text-black'
                              : n.status === 'CROWN JEWEL'
                              ? 'bg-rose-950 border border-rose-500 text-rose-300'
                              : n.status === 'SSRF VULN'
                              ? 'bg-amber-950 border border-amber-500 text-amber-300'
                              : 'bg-cyan-950 border border-cyan-500/40 text-cyan-300'
                          }`}
                        >
                          {n.status}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            /* Tab 3: Kill-Chain Replay Steps */
            <div className="p-3 font-mono text-[11px] flex flex-col gap-2">
              {BREACH_REPLAY_STEPS.map(step => (
                <div
                  key={step.stepNumber}
                  onClick={() => onSelectNode?.(step.targetNodeId)}
                  className="p-2.5 rounded-lg bg-[#091325] border border-slate-800 hover:border-cyan-500/40 transition-all cursor-pointer flex items-start justify-between gap-3"
                >
                  <div className="flex items-start gap-2.5">
                    <span className="w-5 h-5 rounded-full bg-cyan-950 border border-cyan-400 text-cyan-300 flex items-center justify-center font-bold text-[10px] shrink-0 mt-0.5">
                      {step.stepNumber}
                    </span>
                    <div className="flex flex-col">
                      <span className="font-bold text-white text-[11.5px]">{step.title}</span>
                      <p className="text-slate-400 text-[10.5px] font-body mt-0.5 leading-relaxed">
                        {step.description}
                      </p>
                    </div>
                  </div>
                  <div className="flex flex-col items-end gap-1 shrink-0">
                    <span className="px-1.5 py-0.5 rounded bg-rose-950/80 border border-rose-500/40 text-rose-300 text-[9px] font-bold">
                      {step.vector}
                    </span>
                    <span className="text-[9px] text-slate-500">
                      Target: <strong className="text-slate-300">{step.targetNodeId}</strong>
                    </span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  )
}
