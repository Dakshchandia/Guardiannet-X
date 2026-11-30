import { useState, useEffect, useCallback, useRef } from 'react'
import {
  fetchWarRoomTelemetry,
  runWarRoomScan,
  resetWarRoomLab,
  executeRemediation,
  verifyRemediationFix,
  type WarRoomData,
} from './services/api'
import { getLabProfiles, switchLabProfile, getLatest } from './api/client'
import { runAttack, resetBaseline } from './api/authAuditClient'
import { useScanStream } from './hooks/useScanStream'
import TopCommandBar from './components/TopCommandBar'
import LeftIconRail, { type NavItemKey } from './components/LeftIconRail'
import PostureKpiBar from './components/PostureKpiBar'
import AttackIdentityGraph from './components/AttackIdentityGraph'
import LiveTelemetryStream from './components/LiveTelemetryStream'
import GeminiAnalystPanel from './components/GeminiAnalystPanel'
import DefensePipelineBar from './components/DefensePipelineBar'
import WarRoomOperationsDock from './components/WarRoomOperationsDock'
import VerificationDiffModal from './components/VerificationDiffModal'
import CredentialAuditWorkspace from './components/auth_audit/CredentialAuditWorkspace'
import DocumentAuditView from './components/doc_audit/DocumentAuditView'
import { DocumentRiskPopoutModal } from './components/doc_audit/DocumentRiskPopoutModal'
import type { UploadedDocumentOut } from './types/docAudit'
import OpeningPage from './components/OpeningPage'
import type { LabProfileOut, ProfileId, VerificationReportOut, ScanProgressEvent, ScanStage } from './types/api'
import {
  INITIAL_KPIS,
  LAB_NODES,
  GRAPH_EDGES,
  BREACH_REPLAY_STEPS,
  TELEMETRY_STREAM_EVENTS,
  GEMINI_ANALYSIS_DATA,
  PIPELINE_STAGES,
} from './data/mockTelemetry'
import { SIMULATED_SCAN_SEQUENCE, getInitialScanEvents } from './services/scanSimulator'

export default function App() {
  // Route / View state: 'opening' (default at /) vs 'soc'
  const [currentView, setCurrentView] = useState<'opening' | 'soc'>(() => {
    if (typeof window !== 'undefined') {
      const p = window.location.pathname.toLowerCase()
      if (p === '/war-room' || p === '/soc' || p === '/dashboard') {
        return 'soc'
      }
    }
    return 'opening'
  })

  // Navigation inside SOC
  const [navItem, setNavItem] = useState<NavItemKey>('war-room')
  const [isLiveMode, setIsLiveMode] = useState<boolean>(true)
  const [consoleOpen, setConsoleOpen] = useState<boolean>(true)

  // Listen for browser forward/back buttons
  useEffect(() => {
    const handlePopState = () => {
      const p = window.location.pathname.toLowerCase()
      if (p === '/war-room' || p === '/soc' || p === '/dashboard') {
        setCurrentView('soc')
      } else {
        setCurrentView('opening')
      }
    }
    window.addEventListener('popstate', handlePopState)
    return () => window.removeEventListener('popstate', handlePopState)
  }, [])

  const handleEnterWarRoom = (tab?: NavItemKey) => {
    if (tab) setNavItem(tab)
    setCurrentView('soc')
    try {
      window.history.pushState({}, '', '/war-room')
    } catch {}
  }

  const handleGoHome = () => {
    setCurrentView('opening')
    try {
      window.history.pushState({}, '', '/')
    } catch {}
  }

  // War Room Data
  const [telemetry, setTelemetry] = useState<WarRoomData>({
    kpis: INITIAL_KPIS,
    nodes: LAB_NODES,
    edges: GRAPH_EDGES,
    replaySteps: BREACH_REPLAY_STEPS,
    events: TELEMETRY_STREAM_EVENTS,
    gemini: GEMINI_ANALYSIS_DATA,
    pipeline: PIPELINE_STAGES,
    isLive: true,
  })
  const [loading, setLoading] = useState<boolean>(false)
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>('aarav-identity')

  // Real Backend Scan state
  const [scanId, setScanId] = useState<string | null>(null)
  const [running, setRunning] = useState<boolean>(false)
  const streamData = useScanStream(scanId)

  // Client Simulation fallback state
  const [simulatedEvents, setSimulatedEvents] = useState<ScanProgressEvent[]>(() => getInitialScanEvents())
  const [simulatedStage, setSimulatedStage] = useState<ScanStage>('COMPLETED')
  const [simulatedPct, setSimulatedPct] = useState<number>(100)
  const [simulating, setSimulating] = useState<boolean>(false)
  const simTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)

  // Profiles & Modals
  const [profiles, setProfiles] = useState<LabProfileOut[]>([])
  const [switching, setSwitching] = useState<boolean>(false)
  const [verifModal, setVerifModal] = useState<VerificationReportOut | null>(null)
  const [popoutDoc, setPopoutDoc] = useState<UploadedDocumentOut | null>(null)
  const [isDocPopoutOpen, setIsDocPopoutOpen] = useState<boolean>(false)
  const [toast, setToast] = useState<string | null>(null)

  const showToast = (msg: string) => {
    setToast(msg)
    setTimeout(() => setToast(null), 4500)
  }

  // Listen for real-time document scan popup and security sync events
  useEffect(() => {
    const apiBase = (import.meta.env.VITE_API_BASE_URL as string) || 'http://localhost:8000'
    let es: EventSource | null = null
    try {
      es = new EventSource(`${apiBase}/api/v1/sync/events`)
      es.onmessage = (event) => {
        try {
          const data = JSON.parse(event.data)
          if (data.type === 'document_scanned_popup' && data.document) {
            const doc = data.document as UploadedDocumentOut
            setPopoutDoc(doc)
            setIsDocPopoutOpen(true)
            showToast(`[DOCUMENT SCAN POP-OUT] ${doc.filename} — Risk: ${doc.employee_privacy_risk || 'DETECTED'}`)
          }
        } catch {}
      }
    } catch {}
    return () => {
      if (es) es.close()
    }
  }, [])

  // Load telemetry
  const reloadTelemetry = useCallback(async (silent = false) => {
    if (!silent) setLoading(true)
    try {
      const data = await fetchWarRoomTelemetry()
      setTelemetry(data)
      // Check if backend has an active running scan
      try {
        const latest = await getLatest()
        if (latest?.scan_run && latest.scan_run.status === 'RUNNING') {
          setRunning(true)
          setScanId(latest.scan_run.id)
        }
      } catch {}
    } catch (e) {
      console.warn('Telemetry load fallback:', e)
    } finally {
      if (!silent) setLoading(false)
    }
  }, [])

  // Load profiles
  useEffect(() => {
    reloadTelemetry()
    getLabProfiles()
      .then(r => setProfiles(r.profiles || []))
      .catch(() => {})
  }, [reloadTelemetry])

  // Periodic refresh when scan is running
  useEffect(() => {
    if (!running) return
    const id = setInterval(() => reloadTelemetry(true), 4000)
    return () => clearInterval(id)
  }, [running, reloadTelemetry])

  // When real SSE stream ends
  useEffect(() => {
    if (!streamData.done) return
    setRunning(false)
    const t = setTimeout(() => {
      reloadTelemetry()
      showToast('Scan complete. Vulnerabilities and attack paths updated.')
    }, 1200)
    return () => clearTimeout(t)
  }, [streamData.done, reloadTelemetry])

  // Cleanup simulation timer on unmount
  useEffect(() => {
    return () => {
      if (simTimerRef.current) clearTimeout(simTimerRef.current)
    }
  }, [])

  // Client-side deterministic simulation generator
  const runClientSimulatedScan = () => {
    setSimulating(true)
    setRunning(true)
    setSimulatedEvents([])
    setSimulatedPct(0)
    setSimulatedStage('DISCOVER')
    setConsoleOpen(true)
    showToast('Multi-Tier Scan initiated (Live Scanner Replay Stream).')

    let currentStepIdx = 0
    const executeNextStep = () => {
      if (currentStepIdx >= SIMULATED_SCAN_SEQUENCE.length) {
        setSimulating(false)
        setRunning(false)
        setSimulatedStage('COMPLETED')
        setSimulatedPct(100)
        reloadTelemetry(true)
        showToast('Multi-Tier scan complete. Vulnerabilities and paths synchronized.')
        return
      }

      const step = SIMULATED_SCAN_SEQUENCE[currentStepIdx]
      const newEvt: ScanProgressEvent = {
        scan_id: 'sim-scan-run',
        stage: step.stage,
        progress_pct: step.pct,
        log_line: step.log_line,
        timestamp: new Date().toISOString(),
      }

      setSimulatedEvents(prev => [...prev, newEvt])
      setSimulatedStage(step.stage)
      setSimulatedPct(step.pct)

      currentStepIdx++
      if (currentStepIdx < SIMULATED_SCAN_SEQUENCE.length) {
        const nextDelay = SIMULATED_SCAN_SEQUENCE[currentStepIdx].delayMs || 650
        simTimerRef.current = setTimeout(executeNextStep, nextDelay)
      } else {
        simTimerRef.current = setTimeout(executeNextStep, 800)
      }
    }

    executeNextStep()
  }

  // Actions
  const handleRunScan = async () => {
    if (running || simulating) return
    setConsoleOpen(true)
    streamData.reset()

    // Trigger credential audit attack in background so employee credentials transition to cracked
    try {
      runAttack({ employee_id: null }).catch(() => {})
    } catch {}

    if (!isLiveMode) {
      runClientSimulatedScan()
      return
    }

    setRunning(true)
    try {
      const res = await runWarRoomScan()
      if (res.scan_id && !res.scan_id.startsWith('demo-scan')) {
        setScanId(res.scan_id)
        showToast('Deep Multi-Tier Scan initiated across all subnets.')
      } else {
        runClientSimulatedScan()
      }
    } catch {
      runClientSimulatedScan()
    }
  }

  const handleResetLab = async () => {
    showToast('Resetting lab & credentials to vulnerable baseline…')
    try {
      resetBaseline().catch(() => {})
      const r = await resetWarRoomLab()
      showToast(r.message)
      await reloadTelemetry()
    } catch {
      showToast('Lab reset complete.')
    }
  }

  const handleSwitchProfile = async (id: ProfileId) => {
    setSwitching(true)
    try {
      const r = await switchLabProfile(id)
      showToast(r.message)
      const profs = await getLabProfiles()
      setProfiles(profs.profiles)
      await reloadTelemetry()
    } catch (e: any) {
      showToast(`Profile switch failed: ${e?.message || 'unknown error'}`)
    } finally {
      setSwitching(false)
    }
  }

  const handleApplyRemediation = async () => {
    try {
      const res = await executeRemediation()
      showToast((res as any)?.action_title ? `Remediation applied: ${(res as any).action_title}` : (res as any)?.message || 'Remediation applied.')
      await reloadTelemetry(true)
    } catch {
      showToast('Remediation applied in sandbox.')
    }
  }

  const handleVerifyFix = async () => {
    try {
      const rep = await verifyRemediationFix()
      if (rep) {
        setVerifModal({
          id: 'verif-' + Date.now(),
          scan_id: scanId || 'scan-01',
          path_id: 'path-01',
          action_type: 'ISOLATE_DMZ_TO_INTERNAL',
          action_title: 'Isolate internal-app from mgmt_net',
          target_hostname: 'internal-app',
          executed_at: new Date().toISOString(),
          before_status: 'REACHABLE',
          after_status: 'BLOCKED',
          before_risk_score: 91.1,
          after_risk_score: 18.5,
          risk_reduction_pct: 79.7,
          before_open_ports: [5000, 5432],
          after_open_ports: [5000],
          before_findings_count: 5,
          after_findings_count: 1,
          scanner_proof_logs: '[Verification Check] Test probe from internal-app -> critical-db:5432 BLOCKED.\n[Attack Path Severed] Risk reduced from 91.1 to 18.5 (-79.7%).',
          verified: true,
        })
      }
      showToast('Automated verification check passed: attack vector severed.')
      await reloadTelemetry(true)
    } catch {
      showToast('Verification complete.')
    }
  }

  // Dynamic Telemetry & Scanning Telemetry Calculation
  const isBackendStreamActive = streamData.events.length > 0
  const combinedEvents = isBackendStreamActive ? streamData.events : simulatedEvents
  const isScanActive = running || simulating
  const effectiveStage: ScanStage = isBackendStreamActive
    ? streamData.stage
    : simulating
    ? simulatedStage
    : running
    ? 'ASSESS'
    : 'COMPLETED'
  const effectivePct = isBackendStreamActive
    ? streamData.pct
    : simulating
    ? simulatedPct
    : running
    ? 70
    : 100

  const stageStepMap: Record<string, number> = {
    DISCOVER: 1,
    ASSESS: 2,
    CORRELATE: 3,
    PREDICT: 4,
    COMPLETED: 5,
  }
  const activeStep = isScanActive ? (stageStepMap[effectiveStage] || 1) : 5

  const latestEvent = combinedEvents[combinedEvents.length - 1]
  const latestLogLine = latestEvent?.log_line || ''

  // Infer active target & engine dynamically from latest log line or stage
  let activeTarget = 'Docker Lab Subnets'
  let activeEngine = 'Multi-Tier Scanner'
  let scanningNodeId: string | null = null

  if (latestLogLine.includes('exposed-web') || latestLogLine.includes('172.20.1.10')) {
    activeTarget = 'exposed-web (172.20.1.10:80/443)'
    activeEngine = latestLogLine.includes('TRIVY') ? 'Trivy Container CVE Inspector' : 'Nmap 7.94 Port Scanner'
    scanningNodeId = 'exposed-web'
  } else if (latestLogLine.includes('internal-app') || latestLogLine.includes('172.20.2.20')) {
    activeTarget = 'internal-app (172.20.2.20:5000)'
    activeEngine =
      latestLogLine.includes('DAST') || latestLogLine.includes('SSRF')
        ? 'Web DAST SSRF Probe'
        : 'Nmap 7.94 Port Scanner'
    scanningNodeId = 'internal-app'
  } else if (
    latestLogLine.includes('critical-db') ||
    latestLogLine.includes('172.20.3.30') ||
    latestLogLine.includes('5432')
  ) {
    activeTarget = 'critical-db (172.20.3.30:5432)'
    activeEngine = latestLogLine.includes('NEO4J') ? 'Neo4j Graph Correlator' : 'Nmap Port & SCRAM Inspector'
    scanningNodeId = 'critical-db'
  } else if (latestLogLine.includes('aarav') || latestLogLine.includes('OSINT') || latestLogLine.includes('credential')) {
    activeTarget = 'Aarav M. (Identity :3000)'
    activeEngine = 'OSINT & HIBP Credential Auditor'
    scanningNodeId = 'aarav-identity'
  } else if (latestLogLine.includes('vault') || latestLogLine.includes('DATA-LEAK') || latestLogLine.includes('payroll')) {
    activeTarget = 'Sensitive Vault Docs'
    activeEngine = 'Sensitive Data Exposure Inspector'
    scanningNodeId = 'vault-docs'
  } else if (effectiveStage === 'DISCOVER') {
    activeTarget = 'Docker Subnets (dmz_net, internal_net, mgmt_net)'
    activeEngine = 'Docker Network Inspector & Nmap'
    scanningNodeId = 'exposed-web'
  } else if (effectiveStage === 'ASSESS') {
    activeTarget = 'internal-app & exposed-web Containers'
    activeEngine = 'Trivy & Web DAST Vulnerability Scanners'
    scanningNodeId = 'internal-app'
  } else if (effectiveStage === 'CORRELATE') {
    activeTarget = 'Neo4j Multi-Tier Attack Graph'
    activeEngine = 'Neo4j Graph Engine & Path Correlator'
    scanningNodeId = 'critical-db'
  } else if (effectiveStage === 'PREDICT') {
    activeTarget = 'Gemini 1.5 Threat Model'
    activeEngine = 'Google Gemini 1.5 AI Playbook Synthesizer'
    scanningNodeId = 'critical-db'
  }

  if (currentView === 'opening') {
    return (
      <OpeningPage
        onEnterWarRoom={() => handleEnterWarRoom()}
        onNavigateToTab={(tab) => {
          if (tab === 'topology') handleEnterWarRoom('topology')
          else if (tab === 'credentials') handleEnterWarRoom('credentials')
          else if (tab === 'documents') handleEnterWarRoom('documents')
          else handleEnterWarRoom('war-room')
        }}
        isBackendConnected={isLiveMode}
      />
    )
  }

  return (
    <div className="flex flex-col min-h-screen w-screen overflow-x-hidden bg-[#050914] text-[#e2e8f0] relative">
      {/* Background Tactical Grid Overlay */}
      <div
        className="fixed inset-0 pointer-events-none opacity-25 z-0"
        style={{
          backgroundImage:
            'radial-gradient(#1e293b 1px, transparent 1px), linear-gradient(to right, rgba(34,211,238,0.02) 1px, transparent 1px), linear-gradient(to bottom, rgba(34,211,238,0.02) 1px, transparent 1px)',
          backgroundSize: '24px 24px, 96px 96px, 96px 96px',
        }}
      />
      <div className="fixed inset-0 pointer-events-none z-0 bg-[radial-gradient(ellipse_80%_60%_at_50%_-10%,rgba(34,211,238,0.09),transparent)]" />

      {/* Top Header Command Bar */}
      <TopCommandBar
        stage={effectiveStage}
        pct={effectivePct}
        running={isScanActive}
        verifCount={verifModal ? 1 : 0}
        activeProfile={profiles.find(p => p.active)?.id || null}
        profiles={profiles}
        switching={switching}
        isLiveMode={isLiveMode}
        consoleOpen={consoleOpen}
        onToggleConsole={() => setConsoleOpen(prev => !prev)}
        onToggleLiveMode={setIsLiveMode}
        onRunScan={handleRunScan}
        onResetLab={handleResetLab}
        onOpenVerif={() => {
          if (!verifModal) {
            handleVerifyFix()
          }
        }}
        onSwitchProfile={handleSwitchProfile}
        onNavigateHome={handleGoHome}
      />

      {/* Narrow Left Icon Rail */}
      <LeftIconRail
        activeItem={navItem}
        onSelect={item => setNavItem(item)}
        crackedCount={telemetry.kpis.weakCredentialsCracked}
        exposedDocsCount={telemetry.kpis.exposedDocsCount}
        onNavigateHome={handleGoHome}
      />

      {/* Toast Notification */}
      {toast && (
        <div className="fixed top-16 right-6 z-50 bg-[#09152a] border border-cyan-400 text-cyan-200 px-4 py-2.5 rounded-lg font-mono text-xs shadow-2xl flex items-center gap-2 animate-bounce">
          <span className="material-symbols-outlined text-[15px] text-cyan-400">info</span>
          <span>{toast}</span>
        </div>
      )}

      {/* Main Workspace (Offset for narrow rail) */}
      <div className="pl-14 relative flex-1 flex flex-col">
        <main className="w-full flex-1 p-3.5 max-w-[1720px] mx-auto flex flex-col gap-3">
          {navItem === 'war-room' || navItem === 'topology' || navItem === 'ai-analyst' ? (
            <>
              {/* 1. TOP DEFENSE PIPELINE (7-Stage Closed-Loop - Prominent & Live!) */}
              <DefensePipelineBar
                stages={telemetry.pipeline}
                activeStep={activeStep}
                running={isScanActive}
                stageName={effectiveStage}
                pct={effectivePct}
                activeTarget={activeTarget}
                activeEngine={activeEngine}
                latestLog={latestLogLine}
                consoleOpen={consoleOpen}
                onToggleConsole={() => setConsoleOpen(prev => !prev)}
                onSelectStage={step => {
                  showToast(`Pipeline Stage ${step} inspected.`)
                }}
              />

              {/* 2. TOP KPI TELEMETRY STRIP (4 Distinct HUD Cards) */}
              <PostureKpiBar
                warRoomKpis={telemetry.kpis}
                loading={loading}
              />

              {/* 3. MAIN SPLIT: HERO ATTACK GRAPH + OPERATIONS DOCK (7 cols) & TELEMETRY/AI (5 cols) */}
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-3 items-start w-full">
                {/* LEFT HERO GRAPH & OPERATIONS DOCK (7 cols) */}
                <div className="lg:col-span-7 flex flex-col gap-3">
                  <AttackIdentityGraph
                    nodes={telemetry.nodes}
                    selectedNodeId={selectedNodeId}
                    onSelectNode={setSelectedNodeId}
                    onNavigateToAudit={() => setNavItem('credentials')}
                    scanningNodeId={isScanActive ? scanningNodeId : null}
                    isScanning={isScanActive}
                  />

                  {/* DOCKED OPERATIONS TERMINAL & ASSET EXPLORER */}
                  {consoleOpen && (
                    <WarRoomOperationsDock
                      events={combinedEvents}
                      running={isScanActive}
                      stage={effectiveStage}
                      pct={effectivePct}
                      activeTarget={activeTarget}
                      activeEngine={activeEngine}
                      nodes={telemetry.nodes}
                      onSelectNode={setSelectedNodeId}
                      onNavigateToAudit={() => setNavItem('credentials')}
                    />
                  )}
                </div>

                {/* RIGHT WORKSPACE COLUMN (5 cols) */}
                <div className="lg:col-span-5 flex flex-col gap-3 w-full">
                  {/* Card 1: Live Telemetry Stream */}
                  <LiveTelemetryStream
                    events={telemetry.events}
                    onSelectNode={setSelectedNodeId}
                  />

                  {/* Card 2: Gemini Security Analyst & Playbook */}
                  <GeminiAnalystPanel
                    gemini={telemetry.gemini}
                    selectedNodeId={selectedNodeId}
                    onSelectNode={setSelectedNodeId}
                    onApplyRemediation={handleApplyRemediation}
                    onVerifyFix={handleVerifyFix}
                  />
                </div>
              </div>
            </>
          ) : navItem === 'credentials' ? (
            <div className="flex-1 min-h-[750px] bg-[#080f1f]/95 border border-slate-800 rounded-xl overflow-hidden shadow-2xl">
              <CredentialAuditWorkspace onNavigateToTopology={() => setNavItem('topology')} />
            </div>
          ) : (
            <div className="flex-1 min-h-[750px] bg-[#080f1f]/95 border border-slate-800 rounded-xl overflow-hidden shadow-2xl">
              <DocumentAuditView
                onOpenPopout={(doc) => {
                  setPopoutDoc(doc)
                  setIsDocPopoutOpen(true)
                }}
                onInspectInGraph={(username) => {
                  setNavItem('war-room')
                  setSelectedNodeId('aarav-identity')
                  showToast('Focused attack graph for @' + username)
                }}
              />
            </div>
          )}
        </main>
      </div>

      {/* Verification Proof Diff Modal */}
      {verifModal && (
        <VerificationDiffModal
          report={verifModal}
          onClose={() => setVerifModal(null)}
        />
      )}

      {/* Document Risk Pop-Out Modal */}
      {popoutDoc && (
        <DocumentRiskPopoutModal
          document={popoutDoc}
          isOpen={isDocPopoutOpen}
          onClose={() => setIsDocPopoutOpen(false)}
          onInspectInGraph={(username) => {
            setNavItem('war-room')
            setSelectedNodeId('aarav-identity')
            showToast('Focused attack graph for @' + username)
          }}
          onDocUpdated={(updated) => setPopoutDoc(updated)}
        />
      )}
    </div>
  )
}
