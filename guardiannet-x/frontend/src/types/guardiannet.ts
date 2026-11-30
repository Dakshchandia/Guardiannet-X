/**
 * GuardianNet X — Types & Data Contracts
 * Autonomous Cyber-Defense War Room
 * Team HASH • 13th Protocol AI Hackathon
 */

export type NetworkZone = 'DMZ_NET' | 'INTERNAL_NET' | 'MGMT_NET'

export type NodeStatus =
  | 'ONLINE'
  | 'BREACHED'
  | 'SSRF VULN'
  | 'LEAKED'
  | 'CROWN JEWEL'
  | 'CONTAINED'
  | 'ISOLATED'

export interface GraphNode {
  id: string
  label: string
  role: string
  zone: NetworkZone
  subnet: string
  ip: string
  ports: string[]
  riskScore: number
  status: NodeStatus
  badgeText: string
  badgeColor: 'rose' | 'amber' | 'cyan' | 'emerald'
  icon: string
  cveCount?: number
  cves?: string[]
  endpoint?: string
  description: string
  metadata?: {
    techStack?: string
    assetClass?: string
    crackTime?: string
    leaksCount?: number
    matchedPattern?: string
    linkedTarget?: string
    isCrownJewel?: boolean
  }
}

export interface GraphEdge {
  id: string
  source: string
  target: string
  label: string
  vectorName: string
  type: 'attack' | 'lateral' | 'read'
  color: 'rose' | 'amber' | 'cyan'
  d: string
  badgeX: number
  badgeY: number
}

export interface AttackStep {
  stepNumber: number
  title: string
  description: string
  sourceNodeId: string
  targetNodeId: string
  vector: string
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM'
  statusBadge: string
}

export interface TelemetryEvent {
  id: string
  timestamp: string
  tag: 'OSINT-BCRYPT' | 'DOC-INSPECT' | 'TRIVY-CVE' | 'HTTPX-DAST' | 'NMAP-DISC' | 'HIBP-MATCH'
  tagColor: 'rose' | 'amber' | 'cyan' | 'emerald'
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'INFO'
  message: string
  nodeId?: string
  category: 'infra' | 'identity' | 'docs'
}

export interface GeminiRemediationPlaybook {
  id: string
  title: string
  impact: string
  impactColor: 'emerald' | 'amber' | 'rose'
  category: 'docker' | 'auth' | 'secret'
  checked: boolean
  command?: string
}

export interface GeminiAnalysis {
  synthesis: string
  groundedTelemetryCount: number
  playbooks: GeminiRemediationPlaybook[]
  isExecuting?: boolean
  isRemediated?: boolean
  confidence?: string
  targetNode?: string
  attackSurface?: string[]
  engine?: string
}

export interface PipelineStage {
  step: number
  name: string
  subtext: string
  status: 'done' | 'active' | 'pending'
}

export interface WarRoomKPIs {
  criticalAttackPaths: number
  criticalPathDetail: string
  weakCredentialsCracked: number
  weakCredentialsTotal: number
  weakCredentialsDetail: string
  exposedDocsCount: number
  exposedDocsDetail: string
  compositeRiskScore: number
  threatLevel: 'CRITICAL' | 'HIGH' | 'ELEVATED' | 'SECURE'
}
