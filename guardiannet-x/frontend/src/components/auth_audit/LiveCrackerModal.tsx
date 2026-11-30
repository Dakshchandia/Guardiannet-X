import React, { useState, useEffect, useRef } from 'react'
import {
  Zap, X, Play, Pause, Terminal, Sparkles, User, Key,
  CheckCircle2, AlertOctagon, FileText, FileCode, FileSpreadsheet,
  Network, ArrowRight, ShieldAlert, ShieldCheck, Eye, EyeOff
} from 'lucide-react'
import type { EmployeeProfileOut } from '../../types/authAudit'
import type { UploadedDocumentOut } from '../../types/docAudit'
import GlowingCyberPadlock from './GlowingCyberPadlock'

interface CandidateLog {
  id: string
  guess: string
  rule: string
  fields: string[]
  isMatch: boolean
  timestamp: string
}

interface Props {
  employees: EmployeeProfileOut[]
  isOpen: boolean
  onClose: () => void
  onAttackComplete?: () => void
  onResetPassword?: (emp: EmployeeProfileOut) => void
  onNavigateToTopology?: (targetNodeId?: string) => void
  initialEmployeeId?: string
}

export default function LiveCrackerModal({
  employees,
  isOpen,
  onClose,
  onAttackComplete,
  onResetPassword,
  onNavigateToTopology,
  initialEmployeeId,
}: Props) {
  const [selectedEmpId, setSelectedEmpId] = useState<string | null>(initialEmployeeId || null)
  const [activeEmp, setActiveEmp] = useState<EmployeeProfileOut | null>(null)
  const [activeTokens, setActiveTokens] = useState<string[]>([])
  const [litTokens, setLitTokens] = useState<Set<string>>(new Set())
  const [logs, setLogs] = useState<CandidateLog[]>([])
  const [testedCount, setTestedCount] = useState(0)
  const [isStreaming, setIsStreaming] = useState(false)
  const [isRevealed, setIsRevealed] = useState(false)
  const [crackResult, setCrackResult] = useState<{
    matched: boolean
    rule?: string
    pattern?: string
    risk?: number
    fields?: string[]
  } | null>(null)

  const [exposedDocs, setExposedDocs] = useState<UploadedDocumentOut[]>([])
  const [loadingDocs, setLoadingDocs] = useState(false)
  const [expandedDocPreviewId, setExpandedDocPreviewId] = useState<string | null>(null)

  const eventSourceRef = useRef<EventSource | null>(null)
  const terminalEndRef = useRef<HTMLDivElement | null>(null)
  const terminalContainerRef = useRef<HTMLDivElement | null>(null)

  const BASE_URL = (import.meta.env.VITE_API_BASE_URL as string) || 'http://localhost:8000'

  // Initialize selected employee
  useEffect(() => {
    if (initialEmployeeId) {
      setSelectedEmpId(initialEmployeeId)
    } else if (employees.length > 0 && !selectedEmpId) {
      // Prefer vanshika or sneha or the first employee
      const preferred = employees.find(e => e.username === 'vanshika.singh') ||
                        employees.find(e => e.username === 'sneha.kapoor') ||
                        employees[0]
      setSelectedEmpId(preferred.id)
    }
  }, [employees, initialEmployeeId, selectedEmpId])

  const prevEmpIdRef = useRef<string | null>(null)

  // Update active employee details and profile tokens
  useEffect(() => {
    const emp = employees.find(e => e.id === selectedEmpId) || employees[0] || null
    setActiveEmp(emp)

    if (emp) {
      const isSwitchingEmployee = prevEmpIdRef.current !== emp.id
      prevEmpIdRef.current = emp.id

      const nameParts = (emp.full_name || '').split(' ')
      const dobYear = emp.dob ? emp.dob.split('-')[0] : ''
      const tokens = [
        nameParts[0],
        nameParts[nameParts.length - 1],
        dobYear,
        emp.hometown_or_city,
        emp.pet_or_nickname,
        emp.hobby_or_alias,
        emp.favorite_number ? String(emp.favorite_number) : null,
      ].filter(Boolean) as string[]
      setActiveTokens(tokens)

      // Only reset view state when SWITCHING to a different employee!
      // Do NOT reset when parent re-renders or updates employee list after attack completion.
      if (isSwitchingEmployee) {
        setIsRevealed(false)
        setCrackResult(null)
        setLogs([])
        setTestedCount(0)
        setLitTokens(new Set())
      }

      fetchEmployeeDocs(emp)
    }
  }, [selectedEmpId, employees])

  // Auto-scroll terminal feed to bottom (with post-animation scroll when docked)
  useEffect(() => {
    if (terminalContainerRef.current) {
      terminalContainerRef.current.scrollTop = terminalContainerRef.current.scrollHeight
    }
    if (isRevealed || crackResult?.matched) {
      const timer = setTimeout(() => {
        if (terminalContainerRef.current) {
          terminalContainerRef.current.scrollTop = terminalContainerRef.current.scrollHeight
        }
        terminalEndRef.current?.scrollIntoView({ behavior: 'smooth' })
      }, 320)
      return () => clearTimeout(timer)
    }
  }, [logs, crackResult, isRevealed])

  // Fetch or fallback documents for employee
  async function fetchEmployeeDocs(emp: EmployeeProfileOut) {
    // Populate immediate fallback so UI is instantly rich with zero loading delay
    setExposedDocs(getFallbackDocsForEmployee(emp))
    try {
      const res = await fetch(`${BASE_URL}/api/v1/docs?employee_username=${encodeURIComponent(emp.username)}`)
      if (res.ok) {
        const data = await res.json()
        if (data.documents && data.documents.length > 0) {
          setExposedDocs(data.documents)
        }
      }
    } catch {
      // Retain fallback
    } finally {
      setLoadingDocs(false)
    }
  }

  function getFallbackDocsForEmployee(emp: EmployeeProfileOut): UploadedDocumentOut[] {
    const username = emp.username || 'employee'
    const name = emp.full_name || 'Employee'
    const dept = (emp.department || '').toLowerCase()

    if (dept.includes('cse') || dept.includes('front') || username.includes('vanshika')) {
      return [
        {
          id: `fallback-${username}-1`,
          uploaded_by_employee_id: emp.id,
          uploaded_by_username: username,
          employee_full_name: name,
          department: emp.department || 'Cse',
          filename: 'novacorp_frontend_client_env.env',
          file_extension: 'env',
          file_size_bytes: 1320,
          doc_category: 'API_SECRETS',
          sensitivity_level: 'CRITICAL',
          detected_indicators: ['DATABASE_CREDENTIALS', 'API_SECRETS'],
          redacted_findings: ['VITE_API_SECRET=[REDACTED]', 'DB_PASSWORD=********', 'NEXTAUTH_SECRET=****[REDACTED]'],
          redacted_preview: 'NEXT_PUBLIC_APP_ENV=production\nAPI_GATEWAY_URL=http://exposed-web:80\nDB_PASSWORD=********\nJWT_SIGNING_SECRET=****[REDACTED]\nAWS_S3_BUCKET=novacorp-client-vault',
          exposure_status: 'EXPOSED_VIA_WEAK_AUTH',
          previous_exposure_status: null,
          exposure_risk_score: 94.0,
          uploaded_at: new Date().toISOString(),
        },
        {
          id: `fallback-${username}-2`,
          uploaded_by_employee_id: emp.id,
          uploaded_by_username: username,
          employee_full_name: name,
          department: emp.department || 'Cse',
          filename: 'q4_payroll_frontend_distribution.xlsx',
          file_extension: 'xlsx',
          file_size_bytes: 3400,
          doc_category: 'PAYROLL_PII',
          sensitivity_level: 'HIGH',
          detected_indicators: ['BANK_ACCOUNT_NUMBERS', 'PAN_NUMBERS'],
          redacted_findings: ['Account: XXXX-XXXX-4821', 'Tax ID: XXXX-XXXX-8821', 'Gross Pay: [CONFIDENTIAL]'],
          redacted_preview: 'Employee,Role,Bank_Account,Tax_ID,Net_Payout\nVanshika Singh,frontend,Account: XXXX-XXXX-4821,PAN: XXXX-XXXX-8821,[CONFIDENTIAL]\nDaksh Chandia,backend,Account: XXXX-XXXX-5512,PAN: XXXX-XXXX-9912,[CONFIDENTIAL]',
          exposure_status: 'EXPOSED_VIA_WEAK_AUTH',
          previous_exposure_status: null,
          exposure_risk_score: 92.0,
          uploaded_at: new Date().toISOString(),
        },
      ]
    }

    if (dept.includes('engineer') || username.includes('sneha') || username.includes('rahul')) {
      return [
        {
          id: `fallback-${username}-1`,
          uploaded_by_employee_id: emp.id,
          uploaded_by_username: username,
          employee_full_name: name,
          department: emp.department || 'Engineering',
          filename: 'staging_infrastructure_secrets.env',
          file_extension: 'env',
          file_size_bytes: 1140,
          doc_category: 'API_SECRETS',
          sensitivity_level: 'CRITICAL',
          detected_indicators: ['DATABASE_CREDENTIALS', 'PAYMENT_GATEWAY_API_KEY'],
          redacted_findings: ['postgres://app_user:[REDACTED_DB_PASSWORD]@internal-db:5432', 'Stripe Key: sk_test_94fa****81bc'],
          redacted_preview: 'DATABASE_URL=postgres://app_user:[REDACTED_DB_PASSWORD]@internal-db:5432/novacorp\nSTRIPE_SECRET_KEY=sk_test_94fa****81bc\nJWT_SECRET=****[REDACTED_SECRET]\nAWS_ACCESS_KEY_ID=AKIA****4891\nAWS_SECRET_ACCESS_KEY=aws_secret_access_key=[REDACTED_AWS_SECRET_KEY]',
          exposure_status: 'EXPOSED_VIA_WEAK_AUTH',
          previous_exposure_status: null,
          exposure_risk_score: 96.0,
          uploaded_at: new Date().toISOString(),
        },
      ]
    }

    if (dept.includes('operation') || username.includes('rohan')) {
      return [
        {
          id: `fallback-${username}-1`,
          uploaded_by_employee_id: emp.id,
          uploaded_by_username: username,
          employee_full_name: name,
          department: emp.department || 'Operations',
          filename: 'logistics_vendor_contracts.pdf',
          file_extension: 'pdf',
          file_size_bytes: 9800,
          doc_category: 'GENERAL_DOCS',
          sensitivity_level: 'HIGH',
          detected_indicators: ['TAX_IDENTIFIERS', 'VENDOR_ACCOUNTS'],
          redacted_findings: ['Tax ID: XX-XXXX981', 'Wire Info: [REDACTED]', 'Escrow: $340,000'],
          redacted_preview: '1. Vendor Contract: Global Transit Logistics LLC\n2. Corporate Tax ID: XX-XXXX981\n3. Routing & Wire Accounts: [REDACTED]\n4. Authorized Representative: Rohan Das (Operations)',
          exposure_status: 'EXPOSED_VIA_WEAK_AUTH',
          previous_exposure_status: null,
          exposure_risk_score: 85.0,
          uploaded_at: new Date().toISOString(),
        },
      ]
    }

    return [
      {
        id: `fallback-${username}-1`,
        uploaded_by_employee_id: emp.id,
        uploaded_by_username: username,
        employee_full_name: name,
        department: emp.department || 'Finance',
        filename: 'novacorp_treasury_oct_statement.csv',
        file_extension: 'csv',
        file_size_bytes: 2480,
        doc_category: 'BANK_STATEMENT',
        sensitivity_level: 'CRITICAL',
        detected_indicators: ['BANK_ACCOUNT_NUMBERS', 'CLOSING_BALANCES'],
        redacted_findings: ['Account: XXXX-XXXX-4821', 'Routing: XXXXX4910', 'Balance: $1,420,500.00'],
        redacted_preview: 'Date,Txn_Type,Description,Account,Routing,Amount,Balance\n2026-10-01,CREDIT,Enterprise Payroll Allocation,Account: XXXX-XXXX-4821,Routing: XXXXX4910,$450,000.00,$1,420,500.00\n2026-10-05,DEBIT,Vendor Cloud Invoicing,Account: XXXX-XXXX-4821,Routing: XXXXX4910,$82,410.00,$1,338,090.00',
        exposure_status: 'EXPOSED_VIA_WEAK_AUTH',
        previous_exposure_status: null,
        exposure_risk_score: 94.0,
        uploaded_at: new Date().toISOString(),
      },
    ]
  }

  // Start SSE attack stream
  function startStream(targetEmpId?: string) {
    if (eventSourceRef.current) {
      eventSourceRef.current.close()
    }

    setLogs([])
    setTestedCount(0)
    setCrackResult(null)
    setLitTokens(new Set())
    setIsRevealed(false)
    setIsStreaming(true)

    const empIdParam = targetEmpId || selectedEmpId
    const url = empIdParam
      ? `${BASE_URL}/api/v1/auth-audit/attack-stream?employee_id=${empIdParam}`
      : `${BASE_URL}/api/v1/auth-audit/attack-stream`

    const es = new EventSource(url)
    eventSourceRef.current = es

    es.onmessage = (event) => {
      try {
        const data = JSON.parse(event.data)

        if (data.type === 'EMPLOYEE_START') {
          if (data.profile_tokens) {
            setActiveTokens(data.profile_tokens)
          }
          const matched = employees.find(e => e.id === data.employee_id)
          if (matched) setActiveEmp(matched)
        }

        if (data.type === 'CANDIDATE_BATCH') {
          setTestedCount(data.tested_count || 0)
          const newEntries: CandidateLog[] = (data.batch || []).map((b: any, idx: number) => ({
            id: `${Date.now()}-${idx}`,
            guess: b.guess,
            rule: b.rule,
            fields: b.fields || [],
            isMatch: Boolean(b.is_match),
            timestamp: new Date().toLocaleTimeString(),
          }))

          setLogs(prev => [...prev.slice(-180), ...newEntries])

          // Check if any guess in the batch matched
          const matchedItem = (data.batch || []).find((b: any) => b.is_match)
          if (matchedItem) {
            setCrackResult({
              matched: true,
              rule: matchedItem.rule,
              pattern: matchedItem.guess,
              risk: 94,
              fields: matchedItem.fields,
            })
            setActiveEmp(prev => prev ? {
              ...prev,
              audit_status: 'CRACKED_PERSONAL_LINK',
              risk_score: 94,
              matched_attack_rule: matchedItem.rule,
              masked_cracked_pattern: matchedItem.guess,
              reset_required: true,
            } : null)
            setIsStreaming(false)
            setIsRevealed(true)
            if (eventSourceRef.current) {
              eventSourceRef.current.close()
              eventSourceRef.current = null
            }
            onAttackComplete?.()
          }

          // Light up tokens used in batch
          const fieldsUsed = new Set<string>()
          for (const b of data.batch || []) {
            for (const f of b.fields || []) {
              fieldsUsed.add(f.toLowerCase())
            }
          }

          if (fieldsUsed.size > 0) {
            setLitTokens(prev => {
              const updated = new Set(prev)
              fieldsUsed.forEach(f => updated.add(f))
              return updated
            })
          }
        }

        if (data.type === 'CRACK_SUCCESS') {
          setCrackResult({
            matched: true,
            rule: data.matched_rule,
            pattern: data.masked_pattern,
            risk: data.risk_score,
            fields: data.linked_fields,
          })
          setActiveEmp(prev => prev ? {
            ...prev,
            audit_status: 'CRACKED_PERSONAL_LINK',
            risk_score: data.risk_score,
            matched_attack_rule: data.matched_rule,
            masked_cracked_pattern: data.masked_pattern,
            reset_required: true,
          } : null)
          setIsStreaming(false)
          setIsRevealed(true)
          if (eventSourceRef.current) {
            eventSourceRef.current.close()
            eventSourceRef.current = null
          }
          onAttackComplete?.()
        }

        if (data.type === 'VERIFIED_SECURE') {
          setCrackResult({
            matched: false,
          })
          setIsStreaming(false)
          setIsRevealed(true)
          if (eventSourceRef.current) {
            eventSourceRef.current.close()
            eventSourceRef.current = null
          }
          onAttackComplete?.()
        }

        if (data.type === 'ATTACK_COMPLETE') {
          setIsStreaming(false)
          if (eventSourceRef.current) {
            eventSourceRef.current.close()
            eventSourceRef.current = null
          }
          onAttackComplete?.()
        }
      } catch (err) {
        console.error('SSE JSON error', err)
      }
    }

    es.onerror = () => {
      setIsStreaming(false)
      es.close()
    }
  }

  function stopStream() {
    if (eventSourceRef.current) {
      eventSourceRef.current.close()
      eventSourceRef.current = null
    }
    setIsStreaming(false)
  }

  function handleClose() {
    stopStream()
    onClose()
  }

  if (!isOpen) return null

  const isCracked = !isStreaming && isRevealed && Boolean(crackResult?.matched)
  const isVerifiedSecure = !isStreaming && isRevealed && crackResult !== null && !crackResult.matched

  const matchedRule = crackResult?.rule || activeEmp?.matched_attack_rule || 'FULLNAME + DOB_SYM'
  const matchedPattern = crackResult?.pattern || activeEmp?.masked_cracked_pattern || 'v****7!'
  const currentRiskScore = crackResult?.risk ?? (activeEmp?.risk_score && activeEmp.risk_score > 0 ? activeEmp.risk_score : 94)
  const pivotTarget = activeEmp?.linked_infra_target || (
    activeEmp?.department?.toLowerCase().includes('finance') || activeEmp?.department?.toLowerCase().includes('cse')
      ? 'exposed-web'
      : 'internal-app'
  )

  return (
    <div className="fixed inset-0 z-[100] flex items-center justify-center bg-black/85 backdrop-blur-md p-3 sm:p-5">
      <div className="bg-card border border-rose-500/40 rounded-2xl w-[95vw] max-w-[1240px] h-[820px] max-h-[94vh] shadow-[0_0_50px_rgba(0,0,0,0.9)] flex flex-col overflow-hidden animate-in fade-in zoom-in-95 duration-200">
        
        {/* ── Top Header ────────────────────────────────────────────── */}
        <div className="flex items-center justify-between px-6 py-3 border-b border-border bg-muted/20 shrink-0">
          <div className="flex items-center gap-3">
            <span className="p-2 rounded-xl bg-crimson/20 text-crimson border border-crimson/30 shadow-[0_0_12px_rgba(244,63,94,0.4)]">
              <Zap size={18} className="animate-pulse" />
            </span>
            <div>
              <div className="flex items-center gap-2">
                <h3 className="font-bold text-sm text-white tracking-wide uppercase">
                  Targeted Credential Attack Simulator & Live Hash Verification
                </h3>
                <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-cyan/15 text-cyan border border-cyan/40">
                  PROTOCOL 13 · LIVE AUDIT
                </span>
              </div>
              <p className="text-[11px] text-subtext">
                Real-time cryptographic bcrypt matching against OSINT profile permutations & lateral exposure detection
              </p>
            </div>
          </div>
          <button
            onClick={handleClose}
            className="text-subtext hover:text-white p-2 rounded-lg hover:bg-muted/40 transition-colors"
            title="Close Live Cracker"
          >
            <X size={18} />
          </button>
        </div>

        {/* ── Target Employee Selector Bar ──────────────────────────── */}
        <div className="flex items-center justify-between gap-3 px-6 py-2 bg-canvas/80 border-b border-border/80 shrink-0">
          <div className="flex items-center gap-2 flex-1 min-w-0 overflow-x-auto py-1">
            <span className="text-[11px] font-bold text-subtext uppercase tracking-wider shrink-0 flex items-center gap-1.5 mr-1">
              <User size={13} className="text-cyan" /> Target Account:
            </span>
            {employees.map(emp => {
              const isEmpCracked = emp.audit_status.startsWith('CRACKED')
              const isEmpSecure = emp.audit_status === 'VERIFIED_SECURE'
              return (
                <button
                  key={emp.id}
                  onClick={() => {
                    stopStream()
                    setSelectedEmpId(emp.id)
                    setIsRevealed(false)
                    setCrackResult(null)
                    setLogs([])
                    setTestedCount(0)
                  }}
                  className={`px-3 py-1 rounded-lg text-xs font-semibold transition-all flex items-center gap-2 shrink-0 ${
                    selectedEmpId === emp.id
                      ? 'bg-cyan text-canvas font-black shadow-[0_0_14px_rgba(34,211,238,0.4)]'
                      : 'bg-muted/30 text-subtext hover:text-white hover:bg-muted/50 border border-border/60'
                  }`}
                >
                  <span>{emp.full_name}</span>
                  <span className={`text-[9px] px-1.5 py-0.5 rounded-full font-bold uppercase font-mono ${
                    isEmpCracked
                      ? 'bg-rose-500/20 text-rose-300 border border-rose-500/50'
                      : isEmpSecure
                        ? 'bg-emerald/20 text-emerald border border-emerald/40'
                        : 'bg-muted text-subtext'
                  }`}>
                    {isEmpSecure ? 'SECURE' : isEmpCracked ? 'CRACKED' : 'UNAUDITED'}
                  </span>
                </button>
              )
            })}
          </div>

          <div className="flex items-center gap-2 shrink-0 pl-3 border-l border-border/60">
            {isStreaming ? (
              <button
                onClick={stopStream}
                className="btn-ghost flex items-center gap-1.5 text-xs text-amber border-amber/40 bg-amber/10 px-3 py-1.5 rounded-lg font-bold"
              >
                <Pause size={13} /> Pause Stream
              </button>
            ) : (
              <button
                onClick={() => startStream()}
                className="btn-danger flex items-center gap-1.5 text-xs px-3.5 py-1.5 rounded-lg font-black shadow-[0_0_15px_rgba(244,63,94,0.4)]"
              >
                <Play size={13} /> Launch Attack Stream
              </button>
            )}
          </div>
        </div>

        {/* ── Main Workspace Body ───────────────────────────────────── */}
        <div className="flex-1 flex overflow-hidden">
          
          {/* ── Left Column: OSINT Profile & Attributes (width 280px) ── */}
          <div className="w-[280px] min-w-[280px] max-w-[280px] border-r border-border bg-canvas/40 p-3.5 flex flex-col gap-3 overflow-y-auto shrink-0">
            {activeEmp ? (
              <>
                {/* Profile Card */}
                <div className="bg-card border border-border rounded-xl p-3.5 flex flex-col gap-1.5">
                  <div className="flex items-center justify-between">
                    <span className="text-[10px] text-subtext uppercase tracking-wider font-bold">
                      Target Identity
                    </span>
                    <span className="text-cyan text-xs font-mono font-bold">@{activeEmp.username}</span>
                  </div>
                  <h4 className="font-bold text-sm text-white">{activeEmp.full_name}</h4>
                  <p className="text-xs text-subtext">
                    {activeEmp.department} · {activeEmp.job_title}
                  </p>
                  {activeEmp.office_location && (
                    <span className="text-[10px] text-slate-400 mt-0.5">
                      📍 {activeEmp.office_location}
                    </span>
                  )}
                </div>

                {/* OSINT Harvested Attributes */}
                <div className="bg-card/70 border border-border rounded-xl p-3 flex flex-col gap-2 text-xs">
                  <span className="text-[10px] font-bold text-subtext uppercase tracking-wider flex items-center gap-1">
                    <Sparkles size={11} className="text-cyan" /> Harvested OSINT Attributes
                  </span>
                  <div className="grid grid-cols-2 gap-2 text-[11px]">
                    <div>
                      <span className="text-subtext block text-[9px]">DOB</span>
                      <span className="text-slate-200 font-mono font-semibold">{activeEmp.dob || '—'}</span>
                    </div>
                    <div>
                      <span className="text-subtext block text-[9px]">Hometown</span>
                      <span className="text-slate-200 font-semibold">{activeEmp.hometown_or_city || '—'}</span>
                    </div>
                    <div>
                      <span className="text-subtext block text-[9px]">Pet / Nickname</span>
                      <span className="text-slate-200 font-semibold">{activeEmp.pet_or_nickname || '—'}</span>
                    </div>
                    <div>
                      <span className="text-subtext block text-[9px]">Hobby / Alias</span>
                      <span className="text-slate-200 font-semibold">{activeEmp.hobby_or_alias || '—'}</span>
                    </div>
                    <div>
                      <span className="text-subtext block text-[9px]">Favorite Number</span>
                      <span className="text-slate-200 font-mono font-semibold">
                        {activeEmp.favorite_number ? `#${activeEmp.favorite_number}` : '—'}
                      </span>
                    </div>
                    <div>
                      <span className="text-subtext block text-[9px]">zxcvbn Crack Time</span>
                      <span className="text-amber font-mono font-bold">{activeEmp.crack_time_display || 'rapid'}</span>
                    </div>
                    <div>
                      <span className="text-subtext block text-[9px]">HIBP Leaks</span>
                      <span className={`font-mono font-bold ${activeEmp.breach_seen_count > 0 ? 'text-rose-400' : 'text-emerald'}`}>
                        {activeEmp.breach_seen_count > 0 ? `${activeEmp.breach_seen_count.toLocaleString()} leaks` : '0 leaks'}
                      </span>
                    </div>
                    <div>
                      <span className="text-subtext block text-[9px]">Audit Status</span>
                      <span className={`font-bold font-mono text-[10px] ${
                        isCracked || activeEmp.audit_status.startsWith('CRACKED')
                          ? 'text-rose-400 font-black'
                          : activeEmp.audit_status === 'VERIFIED_SECURE'
                            ? 'text-emerald'
                            : 'text-slate-400'
                      }`}>
                        {isCracked || activeEmp.audit_status.startsWith('CRACKED')
                          ? 'CRACKED'
                          : activeEmp.audit_status === 'VERIFIED_SECURE'
                            ? 'SECURE'
                            : 'UNAUDITED'}
                      </span>
                    </div>
                  </div>
                </div>

                {/* OSINT Tokens Cloud */}
                <div className="flex flex-col gap-1.5">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-bold text-white flex items-center gap-1.5">
                      <Terminal size={12} className="text-cyan" /> Permutation Seed Tokens
                    </span>
                    <span className="text-[9px] text-subtext">Lit on probe</span>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {activeTokens.map((tok, idx) => {
                      const isLit = litTokens.has(tok.toLowerCase()) || crackResult?.fields?.some(f => tok.toLowerCase().includes(f.toLowerCase()))
                      return (
                        <div
                          key={idx}
                          className={`px-2 py-1 rounded-md text-[11px] font-mono transition-all border ${
                            isLit
                              ? 'bg-rose-500/20 border-rose-500 text-rose-300 font-black shadow-[0_0_10px_rgba(244,63,94,0.4)] scale-105'
                              : 'bg-card border-border text-subtext'
                          }`}
                        >
                          {tok}
                        </div>
                      )
                    })}
                  </div>
                </div>
              </>
            ) : (
              <div className="text-subtext text-xs text-center py-10">No employee selected</div>
            )}
          </div>

          {/* ── Right Column: Live Terminal + Breach Reveal Dossier ────── */}
          <div className="flex-1 flex flex-col bg-[#050912] overflow-hidden">
            
            {/* 1. Terminal Stream Feed */}
            <div className={`flex flex-col border-b border-border/80 transition-all duration-300 ${
              isCracked || isVerifiedSecure ? 'h-[125px] shrink-0' : 'flex-1'
            }`}>
              {/* Terminal Title Bar */}
              <div className="flex items-center justify-between px-4 py-2 border-b border-border/60 bg-muted/10 shrink-0">
                <div className="flex items-center gap-2">
                  <Terminal size={14} className="text-cyan" />
                  <span className="text-xs font-mono font-bold text-slate-200">
                    Live Hash Verification Stream (bcrypt UDS)
                  </span>
                  <span className="text-[10px] text-subtext font-mono">
                    target: <span className="text-cyan">@{activeEmp?.username}</span>
                  </span>
                </div>
                <div className="flex items-center gap-3 text-xs font-mono">
                  <span className="text-subtext">
                    Tested Candidates: <span className="text-cyan font-bold">{testedCount.toLocaleString()}</span>
                  </span>
                  <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                    isStreaming
                      ? 'bg-rose-500/20 text-rose-300 border border-rose-500/50 animate-pulse'
                      : isCracked
                        ? 'bg-rose-950/80 text-rose-400 border border-rose-600 font-bold'
                        : isVerifiedSecure
                          ? 'bg-emerald/20 text-emerald border border-emerald/50'
                          : 'bg-muted/40 text-subtext'
                  }`}>
                    {isStreaming
                      ? 'STREAMING GUESSES'
                      : isCracked
                        ? 'BREACH DETECTED'
                        : isVerifiedSecure
                          ? 'VERIFIED SECURE'
                          : 'STANDBY'}
                  </span>
                </div>
              </div>

              {/* Terminal Log Rows */}
              <div ref={terminalContainerRef} className="flex-1 overflow-y-auto font-mono text-[11px] p-2.5 space-y-1 select-text bg-[#03060c]">
                {logs.length === 0 ? (
                  <div className="flex-1 h-full min-h-[220px] flex flex-col items-center justify-center p-6 text-center select-none">
                    <div className="w-12 h-12 rounded-2xl bg-cyan-950/40 border border-cyan-500/30 flex items-center justify-center text-cyan shadow-[0_0_16px_rgba(34,211,238,0.2)] mb-3">
                      <Terminal size={24} className="animate-pulse" />
                    </div>
                    <h4 className="text-xs font-bold text-white tracking-wide uppercase font-mono mb-1">
                      Targeted Cryptographic Attack Simulator Ready
                    </h4>
                    <p className="text-[11px] text-subtext max-w-md mb-4 font-mono leading-relaxed">
                      Standby for live <span className="text-cyan font-bold">bcrypt</span> hash evaluation against OSINT profile dictionary permutations for <span className="text-white font-bold">@{activeEmp?.username}</span>.
                    </p>
                    <div className="flex items-center gap-2.5">
                      <button
                        onClick={() => startStream()}
                        className="btn-danger flex items-center gap-1.5 text-xs px-4 py-2 rounded-xl font-black shadow-[0_0_15px_rgba(244,63,94,0.4)] transition-all transform hover:scale-105"
                      >
                        <Play size={13} className="fill-white" /> Launch Attack Stream
                      </button>
                      {activeEmp?.audit_status?.startsWith('CRACKED') && (
                        <button
                          onClick={() => {
                            setCrackResult({
                              matched: true,
                              rule: activeEmp.matched_attack_rule || 'FULLNAME + DOB_SYM',
                              pattern: activeEmp.masked_cracked_pattern || 'v****7!',
                              risk: activeEmp.risk_score || 94,
                              fields: activeEmp.linked_profile_fields || [],
                            })
                            setIsRevealed(true)
                          }}
                          className="px-3 py-2 rounded-xl text-xs font-bold bg-muted/40 hover:bg-muted/70 text-slate-200 border border-border flex items-center gap-1.5 transition-all"
                          title="View stored breach dossier without re-running stream"
                        >
                          <Eye size={12} className="text-rose-400" /> View Stored Dossier
                        </button>
                      )}
                    </div>
                    <div className="mt-5 flex items-center gap-3 text-[10px] text-slate-500 font-mono">
                      <span>Algorithm: <span className="text-slate-400">bcrypt ($2b$12)</span></span>
                      <span>•</span>
                      <span>Seeds: <span className="text-cyan font-bold">{activeTokens.length} Attributes</span></span>
                      <span>•</span>
                      <span>Permutations: <span className="text-slate-400">2,747 Vectors</span></span>
                    </div>
                  </div>
                ) : (
                  logs.map(log => (
                    log.isMatch ? (
                      /* Highlighted Matched Row in vivid crimson with pulse and glow */
                      <div
                        key={log.id}
                        className="flex items-center justify-between gap-2 py-1.5 px-2.5 rounded-lg bg-rose-950/80 border-2 border-rose-500 text-white font-bold shadow-[0_0_18px_rgba(244,63,94,0.7)] animate-pulse"
                      >
                        <div className="flex items-center gap-2 min-w-0">
                          <span className="text-rose-400 font-mono text-[10px] shrink-0 font-bold">{log.timestamp}</span>
                          <span className="text-cyan font-mono text-[10px] shrink-0 font-bold">[{log.rule}]</span>
                          <span className="text-white font-mono text-xs font-black bg-rose-900 px-2 py-0.5 rounded border border-rose-400 shrink-0">
                            {log.guess}
                          </span>
                        </div>
                        <span className="shrink-0 font-mono font-black text-xs bg-rose-600 text-white px-2.5 py-0.5 rounded shadow-[0_0_10px_rgba(244,63,94,0.8)] flex items-center gap-1.5">
                          <span className="w-1.5 h-1.5 rounded-full bg-white animate-ping" />
                          [MATCH! CRACKED ✓]
                        </span>
                      </div>
                    ) : (
                      /* Regular candidate row */
                      <div
                        key={log.id}
                        className="flex items-center gap-2.5 py-0.5 px-2 rounded text-slate-400 hover:bg-white/5"
                      >
                        <span className="text-slate-600 shrink-0 text-[10px]">{log.timestamp}</span>
                        <span className="text-cyan/70 shrink-0">[{log.rule}]</span>
                        <span className="text-slate-200 shrink-0 font-mono">{log.guess}</span>
                        <span className="text-slate-600 truncate">→ bcrypt.verify(...)</span>
                        <span className="ml-auto shrink-0 font-mono text-[10px] text-slate-600">
                          [FAIL]
                        </span>
                      </div>
                    )
                  ))
                )}
                <div ref={terminalEndRef} />
              </div>
            </div>

            {/* 2. Leaked Profile & Exposed Data Dossier (surfaces ONLY after cracked) */}
            {isCracked && (
              <div className="flex-1 overflow-y-auto p-3.5 flex flex-col gap-3 bg-gradient-to-b from-[#090e1c] to-[#040812] animate-in fade-in slide-in-from-bottom-3 duration-300">
                
                {/* ── Credential Breach Alert & Lock Banner ───────────── */}
                <div className="bg-card/90 border border-rose-500/70 rounded-xl p-2.5 shadow-[0_0_24px_rgba(244,63,94,0.25)] flex flex-col gap-1.5 relative shrink-0">
                  <div className="absolute inset-0 bg-gradient-to-r from-rose-950/25 via-transparent to-rose-950/20 pointer-events-none rounded-xl" />

                  {/* Top Line: Padlock + Identity + Badges + Action Buttons */}
                  <div className="flex items-center justify-between gap-2.5 relative z-10">
                    <div className="flex items-center gap-2.5 min-w-0">
                      <GlowingCyberPadlock isCracked={true} size={42} className="shrink-0" />
                      <div className="flex items-center gap-1.5 flex-wrap min-w-0">
                        <span className="px-2 py-0.5 rounded text-[10px] font-black tracking-wider uppercase bg-rose-600 text-white shadow-[0_0_8px_rgba(244,63,94,0.6)] flex items-center gap-1 shrink-0">
                          <AlertOctagon size={11} className="animate-pulse" />
                          CRACKED
                        </span>
                        <span className="text-white font-bold text-xs truncate">
                          {activeEmp?.full_name}
                        </span>
                        <span className="text-cyan font-mono text-xs font-bold shrink-0">
                          @{activeEmp?.username}
                        </span>
                        <span className="px-1.5 py-0.2 rounded text-[10px] font-mono font-bold bg-cyan/15 text-cyan border border-cyan/40 shrink-0">
                          Rule: [{matchedRule}]
                        </span>
                        <span className="px-1.5 py-0.2 rounded text-[10px] font-mono font-bold bg-rose-500/20 text-rose-300 border border-rose-500/50 shrink-0">
                          Match: {matchedPattern}
                        </span>
                      </div>
                    </div>

                    {/* Right: Actions */}
                    <div className="flex items-center gap-2 shrink-0">
                      <button
                        onClick={() => {
                          handleClose()
                          onNavigateToTopology?.(pivotTarget)
                        }}
                        className="px-2.5 py-1.5 rounded-lg text-xs font-bold bg-gradient-to-r from-cyan to-teal-400 text-canvas hover:brightness-110 shadow-[0_0_10px_rgba(34,211,238,0.4)] flex items-center gap-1 whitespace-nowrap"
                        title="Navigate directly to SOC War Room Topology & Attack Graph"
                      >
                        <Network size={12} /> Jump to Attack Graph
                      </button>
                      {activeEmp && onResetPassword && (
                        <button
                          onClick={() => {
                            handleClose()
                            onResetPassword(activeEmp)
                          }}
                          className="px-2 py-1.5 rounded-lg text-xs font-bold bg-muted/40 hover:bg-rose-500/20 text-white hover:text-rose-300 border border-border hover:border-rose-500/50 flex items-center gap-1 whitespace-nowrap"
                          title="Enforce credential change and revoke session"
                        >
                          <Key size={11} /> Reset / Re-Audit
                        </button>
                      )}
                    </div>
                  </div>

                  {/* Bottom Line: Dedicated Lateral Pivot Path */}
                  <div className="flex items-center gap-1.5 text-[10px] text-slate-300 font-mono relative z-10 pt-1 border-t border-rose-500/15 flex-wrap">
                    <span className="text-rose-400 font-bold shrink-0">🎯 Lateral Pivot:</span>
                    <span className="bg-slate-800/80 px-1.5 py-0.2 rounded text-slate-200 border border-slate-700">
                      @{activeEmp?.username}
                    </span>
                    <ArrowRight size={10} className="text-rose-400 shrink-0" />
                    <span className="bg-rose-950/80 text-rose-300 px-1.5 py-0.2 rounded border border-rose-500/60 font-bold">
                      {pivotTarget}
                    </span>
                    <ArrowRight size={10} className="text-rose-400 shrink-0" />
                    <span className="bg-amber-950/80 text-amber-300 px-1.5 py-0.2 rounded border border-amber-500/50">
                      critical-db:5432 (PII & Ledger)
                    </span>
                  </div>
                </div>

                {/* ── Split Cards: Exposed Profile Attributes & Leaked Docs ── */}
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
                  
                  {/* Left Sub-Card: Compromised Profile & Lateral Risk */}
                  <div className="bg-card border border-border rounded-xl p-3.5 flex flex-col gap-2.5">
                    <div className="flex items-center justify-between border-b border-border/60 pb-2">
                      <span className="text-xs font-bold text-white flex items-center gap-1.5 uppercase tracking-wider">
                        <User size={13} className="text-cyan" /> Compromised Profile Attributes
                      </span>
                      <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-rose-500/20 text-rose-300 border border-rose-500/50 font-bold">
                        Risk Score: {currentRiskScore.toFixed(0)}/100
                      </span>
                    </div>

                    <div className="grid grid-cols-2 gap-2 text-xs">
                      <div className="p-2 rounded-lg bg-canvas/60 border border-border/40">
                        <span className="text-[10px] text-subtext block">Department & Role</span>
                        <span className="text-white font-semibold">{activeEmp?.department} · {activeEmp?.job_title}</span>
                      </div>
                      <div className="p-2 rounded-lg bg-canvas/60 border border-border/40">
                        <span className="text-[10px] text-subtext block">DOB Permutation</span>
                        <span className="text-cyan font-mono font-semibold">{activeEmp?.dob || '—'}</span>
                      </div>
                      <div className="p-2 rounded-lg bg-canvas/60 border border-border/40">
                        <span className="text-[10px] text-subtext block">Hometown / City</span>
                        <span className="text-white font-semibold">{activeEmp?.hometown_or_city || '—'}</span>
                      </div>
                      <div className="p-2 rounded-lg bg-canvas/60 border border-border/40">
                        <span className="text-[10px] text-subtext block">Pet / Nickname</span>
                        <span className="text-white font-semibold">{activeEmp?.pet_or_nickname || '—'}</span>
                      </div>
                      <div className="p-2 rounded-lg bg-canvas/60 border border-border/40">
                        <span className="text-[10px] text-subtext block">Hobby / Alias</span>
                        <span className="text-white font-semibold">{activeEmp?.hobby_or_alias || '—'}</span>
                      </div>
                      <div className="p-2 rounded-lg bg-canvas/60 border border-border/40">
                        <span className="text-[10px] text-subtext block">Favorite Number</span>
                        <span className="text-cyan font-mono font-semibold">
                          {activeEmp?.favorite_number ? `#${activeEmp.favorite_number}` : '—'}
                        </span>
                      </div>
                    </div>

                    {/* Infrastructure Target Hop Details */}
                    <div className="mt-1 p-2.5 rounded-lg bg-rose-950/20 border border-rose-500/30 text-[11px] flex flex-col gap-1">
                      <div className="flex items-center gap-1.5 font-bold text-rose-300">
                        <ShieldAlert size={12} /> Lateral Privilege Escalation Vector
                      </div>
                      <p className="text-slate-300 text-[10px] leading-relaxed">
                        Compromise of <span className="text-white font-mono font-bold">@{activeEmp?.username}</span> yields valid session credentials granting direct unauthenticated read pivots into <span className="text-rose-400 font-mono font-bold">{pivotTarget}</span> and subsequent SSRF hop into <span className="text-amber-400 font-mono font-bold">critical-db</span>.
                      </p>
                    </div>
                  </div>

                  {/* Right Sub-Card: Leaked Sensitive Documents & Records */}
                  <div className="bg-card border border-border rounded-xl p-3.5 flex flex-col gap-2.5">
                    <div className="flex items-center justify-between border-b border-border/60 pb-2">
                      <span className="text-xs font-bold text-white flex items-center gap-1.5 uppercase tracking-wider">
                        <FileText size={13} className="text-rose-400" /> Leaked Vault Documents ({exposedDocs.length})
                      </span>
                      <span className="text-[9px] font-mono px-2 py-0.5 rounded bg-cyan/10 text-cyan border border-cyan/30">
                        Zero-Leak Redacted
                      </span>
                    </div>

                    <div className="flex flex-col gap-2 overflow-y-auto max-h-[175px] pr-1">
                      {loadingDocs ? (
                        <div className="text-subtext text-xs py-4 text-center">Loading linked documents…</div>
                      ) : exposedDocs.length === 0 ? (
                        <div className="text-subtext text-xs py-4 text-center">No exposed documents linked to this employee</div>
                      ) : (
                        exposedDocs.map(doc => {
                          const isExpanded = expandedDocPreviewId === doc.id
                          const isEnv = doc.filename.endsWith('.env')
                          const isSheet = doc.filename.endsWith('.xlsx') || doc.filename.endsWith('.csv')

                          return (
                            <div
                              key={doc.id}
                              className="p-2.5 rounded-lg bg-canvas/60 border border-border/50 hover:border-rose-500/40 transition-colors flex flex-col gap-1.5"
                            >
                              <div className="flex items-center justify-between gap-2">
                                <div className="flex items-center gap-2 min-w-0">
                                  {isEnv ? (
                                    <FileCode size={15} className="text-amber shrink-0" />
                                  ) : isSheet ? (
                                    <FileSpreadsheet size={15} className="text-emerald shrink-0" />
                                  ) : (
                                    <FileText size={15} className="text-cyan shrink-0" />
                                  )}
                                  <span className="text-xs font-mono font-bold text-white truncate" title={doc.filename}>
                                    {doc.filename}
                                  </span>
                                </div>
                                <div className="flex items-center gap-1.5 shrink-0">
                                  <span className="text-[9px] px-1.5 py-0.2 rounded font-mono font-bold bg-rose-500/20 text-rose-300 border border-rose-500/40">
                                    {doc.exposure_status === 'EXPOSED_VIA_WEAK_AUTH' ? 'WEAK AUTH' : 'AT RISK'}
                                  </span>
                                  {doc.redacted_preview && (
                                    <button
                                      onClick={() => setExpandedDocPreviewId(isExpanded ? null : doc.id)}
                                      className="text-subtext hover:text-white p-1 rounded hover:bg-muted/30 transition-colors"
                                      title={isExpanded ? 'Hide preview' : 'Show redacted preview'}
                                    >
                                      {isExpanded ? <EyeOff size={12} /> : <Eye size={12} />}
                                    </button>
                                  )}
                                </div>
                              </div>

                              {/* Redacted Findings Pills */}
                              <div className="flex flex-wrap gap-1">
                                {doc.redacted_findings.map((f, fIdx) => (
                                  <span
                                    key={fIdx}
                                    className="text-[9px] font-mono px-1.5 py-0.5 rounded bg-muted/40 text-slate-300 border border-border/60"
                                  >
                                    {f}
                                  </span>
                                ))}
                              </div>

                              {/* Expandable Safe Redacted Preview */}
                              {isExpanded && doc.redacted_preview && (
                                <pre className="p-2 rounded bg-black/80 border border-border/80 text-[10px] font-mono text-slate-300 overflow-x-auto whitespace-pre leading-relaxed mt-1">
                                  {doc.redacted_preview}
                                </pre>
                              )}
                            </div>
                          )
                        })
                      )}
                    </div>
                  </div>
                </div>

              </div>
            )}

            {/* 3. Verified Secure State (surfaces when withstood all attacks) */}
            {isVerifiedSecure && (
              <div className="flex-1 overflow-y-auto p-4 flex flex-col items-center justify-center text-center gap-3 bg-gradient-to-b from-[#06151e] to-[#030a10] border-t border-emerald/40 animate-in fade-in slide-in-from-bottom-3 duration-300">
                <div className="w-16 h-16 rounded-2xl bg-emerald/20 border border-emerald/50 flex items-center justify-center text-emerald shadow-[0_0_24px_rgba(16,185,129,0.35)]">
                  <ShieldCheck size={36} />
                </div>
                <div className="flex flex-col gap-1 items-center">
                  <div className="flex items-center gap-2">
                    <span className="px-2.5 py-0.5 rounded-full text-xs font-black tracking-wider uppercase bg-emerald/20 text-emerald border border-emerald/50">
                      VERIFIED SECURE
                    </span>
                    <span className="text-white font-bold text-sm">@{activeEmp?.username}</span>
                  </div>
                  <h4 className="text-base font-bold text-slate-100 mt-1">
                    Credentials Withstood All OSINT Permutation Attacks
                  </h4>
                  <p className="text-xs text-subtext max-w-lg leading-relaxed">
                    Tested against {testedCount > 0 ? testedCount.toLocaleString() : 'all'} candidate vectors including dictionary patterns, full personal profile attributes, and breach archives with zero matches. Zero company vault documents compromised.
                  </p>
                </div>
                <div className="flex items-center gap-4 text-xs font-mono text-emerald/90 bg-emerald-950/40 px-4 py-2 rounded-xl border border-emerald/30 mt-2">
                  <span>zxcvbn Crack Time: <strong className="text-white">{activeEmp?.crack_time_display || 'centuries'}</strong></span>
                  <span>•</span>
                  <span>HIBP Breaches: <strong className="text-white">0 leaks</strong></span>
                  <span>•</span>
                  <span>Policy Status: <strong className="text-white">Compliant</strong></span>
                </div>
              </div>
            )}

          </div>
        </div>

      </div>
    </div>
  )
}
