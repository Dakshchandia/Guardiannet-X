import React, { useState, useEffect, useCallback, useId } from 'react'
import {
  FileText, Upload, RefreshCw, AlertTriangle, ShieldCheck, ShieldAlert,
  Key, Building2, Search, Filter, CheckCircle2, ChevronDown, ChevronRight,
  Sparkles, FileCode, Landmark, DollarSign, X, Loader2
} from 'lucide-react'
import { listDocuments, uploadDocument, reevaluateDocuments } from '../../api/docAuditClient'
import { DocumentRiskPopoutModal } from './DocumentRiskPopoutModal'
import type {
  UploadedDocumentOut, DocAuditSummaryOut, DocCategory, SensitivityLevel, ExposureStatus
} from '../../types/docAudit'

const CATEGORY_STYLES: Record<DocCategory, { label: string; icon: React.ReactNode; cls: string }> = {
  BANK_STATEMENT: { label: 'Bank Statement',    icon: <Landmark size={12} />,  cls: 'bg-blue-500/20 text-blue-400 border-blue-500/30' },
  PAYROLL_PII:    { label: 'Payroll & PII',     icon: <DollarSign size={12} />,cls: 'bg-rose-500/20 text-rose-400 border-rose-500/30' },
  API_SECRETS:    { label: 'Secrets & Configs', icon: <FileCode size={12} />,  cls: 'bg-fuchsia-500/20 text-fuchsia-400 border-fuchsia-500/30' },
  GENERAL_DOCS:   { label: 'General Document',  icon: <FileText size={12} />,  cls: 'bg-muted/30 text-subtext border-muted/50' },
}

const SENSITIVITY_STYLES: Record<SensitivityLevel, { label: string; cls: string }> = {
  CRITICAL: { label: 'CRITICAL', cls: 'bg-crimson/20 text-crimson border-crimson/50 font-bold' },
  HIGH:     { label: 'HIGH',     cls: 'bg-orange-500/20 text-orange-400 border-orange-500/40 font-bold' },
  MEDIUM:   { label: 'MEDIUM',   cls: 'bg-amber/20 text-amber border-amber/40' },
  LOW:      { label: 'LOW',      cls: 'bg-emerald/20 text-emerald border-emerald/40' },
}

const STATUS_STYLES: Record<ExposureStatus, { label: string; cls: string; dot: string }> = {
  EXPOSED_VIA_WEAK_AUTH: {
    label: 'EXPOSED VIA WEAK AUTH',
    cls: 'bg-crimson/20 text-crimson border-crimson/50',
    dot: 'bg-crimson animate-ping',
  },
  AT_RISK_PATH: {
    label: 'AT-RISK INFRA PATH',
    cls: 'bg-amber/20 text-amber border-amber/50',
    dot: 'bg-amber',
  },
  PROTECTED: {
    label: 'PROTECTED',
    cls: 'bg-emerald/20 text-emerald border-emerald/50',
    dot: 'bg-emerald',
  },
}

function RiskBar({ score }: { score: number }) {
  const color = score >= 80 ? '#EF4444' : score >= 50 ? '#F59E0B' : score >= 25 ? '#EAB308' : '#10B981'
  return (
    <div className="flex items-center gap-2">
      <div className="relative h-1.5 w-20 bg-muted/40 rounded-full overflow-hidden">
        <div className="absolute inset-y-0 left-0 rounded-full" style={{ width: `${score}%`, background: color }} />
      </div>
      <span className="text-[10px] font-bold tabular-nums" style={{ color }}>{score.toFixed(0)}</span>
    </div>
  )
}

interface DocumentAuditViewProps {
  onOpenPopout?: (doc: UploadedDocumentOut) => void
  onInspectInGraph?: (username: string) => void
}

export default function DocumentAuditView({ onOpenPopout, onInspectInGraph }: DocumentAuditViewProps = {}) {
  const [documents, setDocuments]     = useState<UploadedDocumentOut[]>([])
  const [localPopoutDoc, setLocalPopoutDoc] = useState<UploadedDocumentOut | null>(null)
  const [summary, setSummary]         = useState<DocAuditSummaryOut | null>(null)
  const [loading, setLoading]         = useState(false)
  const [reevaluating, setReevaluating] = useState(false)
  const [search, setSearch]           = useState('')
  const [categoryFilter, setCategoryFilter] = useState<string>('ALL')
  const [statusFilter, setStatusFilter]     = useState<string>('ALL')
  const [showUploadModal, setShowUploadModal] = useState(false)
  const [expandedDocId, setExpandedDocId] = useState<string | null>(null)
  const [toast, setToast]             = useState<string | null>(null)

  const loadDocs = useCallback(async () => {
    setLoading(true)
    try {
      const data = await listDocuments()
      setDocuments(data.documents)
      setSummary(data.summary)
    } catch {
      // quiet fallback
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadDocs()
  }, [loadDocs])

  function showToast(msg: string) {
    setToast(msg)
    setTimeout(() => setToast(null), 5000)
  }

  async function handleReevaluate() {
    setReevaluating(true)
    try {
      const res = await reevaluateDocuments()
      showToast(res.message)
      await loadDocs()
    } catch (e: any) {
      showToast((e as any).userMessage ?? 'Re-evaluation failed')
    } finally {
      setReevaluating(false)
    }
  }

  const filteredDocs = documents.filter(doc => {
    const matchSearch =
      doc.filename.toLowerCase().includes(search.toLowerCase()) ||
      doc.uploaded_by_username.toLowerCase().includes(search.toLowerCase()) ||
      doc.department.toLowerCase().includes(search.toLowerCase())
    const matchCat = categoryFilter === 'ALL' || doc.doc_category === categoryFilter
    const matchStat = statusFilter === 'ALL' || doc.exposure_status === statusFilter
    return matchSearch && matchCat && matchStat
  })

  return (
    <div className="flex flex-col h-full overflow-hidden bg-canvas">
      {/* Top Banner & Actions */}
      <div className="flex items-center justify-between px-6 py-3.5 border-b border-border bg-card shrink-0 flex-wrap gap-3">
        <div className="flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-lg bg-cyan/10 border border-cyan/30 flex items-center justify-center text-cyan">
            <Landmark size={18} />
          </div>
          <div>
            <h2 className="text-sm font-bold text-white uppercase tracking-wide">
              Sensitive Documents & Compound Exposure Audit
            </h2>
            <p className="text-[11px] text-subtext">
              Real-time correlation of bank records, payroll PII, and API secrets with employee passwords & attack paths
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={handleReevaluate}
            disabled={reevaluating || loading}
            className="btn-ghost flex items-center gap-1.5 text-xs border border-border/80 hover:border-cyan/40"
            title="Recompute document exposure against current credential breaches & lab paths"
          >
            <RefreshCw size={12} className={reevaluating ? 'animate-spin text-cyan' : ''} />
            <span>{reevaluating ? 'Re-evaluating…' : 'Re-Evaluate Exposure'}</span>
          </button>

          <button
            onClick={() => setShowUploadModal(true)}
            className="btn-primary flex items-center gap-1.5 text-xs shadow-lg"
          >
            <Upload size={13} />
            <span>Upload Document</span>
          </button>
        </div>
      </div>

      {/* KPI Cards Row */}
      {summary && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 px-6 py-3 border-b border-border shrink-0 bg-muted/10">
          <div className="bg-card/70 border border-border rounded-xl p-3 flex flex-col justify-between">
            <span className="text-[10px] text-subtext uppercase tracking-wider font-semibold">Total Audited Docs</span>
            <div className="text-xl font-bold text-cyan mt-1">{summary.total_docs}</div>
            <span className="text-[9px] text-subtext">Scanned for PII & Secrets</span>
          </div>

          <div className="bg-card/70 border border-crimson/30 rounded-xl p-3 flex flex-col justify-between">
            <div className="flex items-center justify-between">
              <span className="text-[10px] text-subtext uppercase tracking-wider font-semibold">Exposed via Weak Auth</span>
              <span className="w-2 h-2 rounded-full bg-crimson animate-ping" />
            </div>
            <div className="text-xl font-bold text-crimson mt-1">{summary.exposed_count}</div>
            <span className="text-[9px] text-crimson/80">Vulnerable due to cracked passwords</span>
          </div>

          <div className="bg-card/70 border border-amber/30 rounded-xl p-3 flex flex-col justify-between">
            <span className="text-[10px] text-subtext uppercase tracking-wider font-semibold">At-Risk Infra Path</span>
            <div className="text-xl font-bold text-amber mt-1">{summary.at_risk_count}</div>
            <span className="text-[9px] text-amber/80">Reachable from perimeter chain</span>
          </div>

          <div className="bg-card/70 border border-emerald/30 rounded-xl p-3 flex flex-col justify-between">
            <span className="text-[10px] text-subtext uppercase tracking-wider font-semibold">Protected Documents</span>
            <div className="text-xl font-bold text-emerald mt-1">{summary.protected_count}</div>
            <span className="text-[9px] text-emerald/80">Strong auth & isolated networks</span>
          </div>
        </div>
      )}

      {/* Department Exposure Breakdown Strip */}
      {summary?.dept_risk_summary && Object.keys(summary.dept_risk_summary).length > 0 && (
        <div className="flex items-center gap-2 px-6 py-2 bg-canvas/60 border-b border-border/80 overflow-x-auto text-xs shrink-0">
          <span className="text-[10px] font-bold text-subtext uppercase tracking-wider shrink-0 flex items-center gap-1">
            <Building2 size={12} className="text-cyan" /> Department Risk:
          </span>
          <div className="flex gap-2">
            {Object.entries(summary.dept_risk_summary).map(([dept, dstat]) => (
              <div
                key={dept}
                className="px-2.5 py-1 rounded-lg bg-card border border-border text-[11px] flex items-center gap-2"
              >
                <strong className="text-white font-medium">{dept}</strong>
                <span className="text-subtext">({dstat.count} docs)</span>
                {dstat.exposed > 0 && (
                  <span className="text-[9px] bg-crimson/20 text-crimson px-1.5 py-0.2 rounded-full font-bold">
                    {dstat.exposed} EXPOSED
                  </span>
                )}
                {dstat.at_risk > 0 && (
                  <span className="text-[9px] bg-amber/20 text-amber px-1.5 py-0.2 rounded-full font-bold">
                    {dstat.at_risk} AT-RISK
                  </span>
                )}
                {dstat.exposed === 0 && dstat.at_risk === 0 && (
                  <span className="text-[9px] bg-emerald/20 text-emerald px-1.5 py-0.2 rounded-full font-bold">
                    SECURE
                  </span>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Search & Filter Bar */}
      <div className="flex items-center gap-3 px-6 py-2.5 border-b border-border bg-card/40 shrink-0 flex-wrap">
        <div className="relative w-64">
          <Search size={13} className="absolute left-2.5 top-2.5 text-subtext" />
          <input
            type="text"
            value={search}
            onChange={e => setSearch(e.target.value)}
            placeholder="Search filename or employee..."
            className="w-full bg-canvas border border-border rounded-lg pl-8 pr-3 py-1.5 text-xs text-white outline-none focus:border-cyan/60"
          />
        </div>

        <div className="flex items-center gap-2 text-xs">
          <Filter size={12} className="text-subtext" />
          <select
            value={categoryFilter}
            onChange={e => setCategoryFilter(e.target.value)}
            className="bg-canvas border border-border rounded-lg px-2.5 py-1.5 text-xs text-slate-200 outline-none focus:border-cyan/60"
          >
            <option value="ALL">All Categories</option>
            <option value="BANK_STATEMENT">Bank Statements</option>
            <option value="PAYROLL_PII">Payroll & PII</option>
            <option value="API_SECRETS">Secrets & Configs</option>
            <option value="GENERAL_DOCS">General Docs</option>
          </select>

          <select
            value={statusFilter}
            onChange={e => setStatusFilter(e.target.value)}
            className="bg-canvas border border-border rounded-lg px-2.5 py-1.5 text-xs text-slate-200 outline-none focus:border-cyan/60"
          >
            <option value="ALL">All Statuses</option>
            <option value="EXPOSED_VIA_WEAK_AUTH">Exposed via Weak Auth</option>
            <option value="AT_RISK_PATH">At-Risk Path</option>
            <option value="PROTECTED">Protected</option>
          </select>
        </div>

        <div className="ml-auto text-[11px] text-subtext">
          Showing <strong className="text-white">{filteredDocs.length}</strong> of {documents.length} documents
        </div>
      </div>

      {/* Document Records Table */}
      <div className="flex-1 overflow-auto">
        {loading && documents.length === 0 ? (
          <div className="flex items-center justify-center h-48">
            <Loader2 className="animate-spin text-cyan" size={32} />
          </div>
        ) : filteredDocs.length === 0 ? (
          <div className="flex flex-col items-center justify-center h-48 text-subtext text-xs gap-2">
            <FileText size={32} className="opacity-40" />
            <span>No documents match the current filter or search query.</span>
            <button
              onClick={() => setShowUploadModal(true)}
              className="text-cyan hover:underline text-xs"
            >
              Upload a document or sample file
            </button>
          </div>
        ) : (
          <table className="w-full text-xs">
            <thead className="sticky top-0 bg-card z-10">
              <tr className="text-subtext border-b border-border">
                {['Document Name & Category', 'Uploader & Dept', 'Sensitivity', 'Detected Indicators', 'Exposure Status & Transitions', 'Compound Risk', 'Details'].map(h => (
                  <th key={h} className="px-3.5 py-2.5 text-left font-semibold text-[10px] uppercase tracking-wider">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {filteredDocs.map(doc => {
                const cat = CATEGORY_STYLES[doc.doc_category] ?? CATEGORY_STYLES.GENERAL_DOCS
                const sens = SENSITIVITY_STYLES[doc.sensitivity_level] ?? SENSITIVITY_STYLES.LOW
                const stat = STATUS_STYLES[doc.exposure_status] ?? STATUS_STYLES.PROTECTED
                const isExpanded = expandedDocId === doc.id

                return (
                  <React.Fragment key={doc.id}>
                    <tr className="border-b border-border/50 hover:bg-muted/20 transition-colors">
                      {/* Name & Category */}
                      <td className="px-3.5 py-3">
                        <div className="flex items-center gap-2">
                          <span className="text-subtext">{cat.icon}</span>
                          <div>
                            <div className="font-bold text-white flex items-center gap-2">
                              <span>{doc.filename}</span>
                              <span className={`text-[8px] px-1.5 py-0.2 rounded-full border ${cat.cls}`}>
                                {cat.label}
                              </span>
                            </div>
                            <div className="text-[9px] text-subtext mt-0.5 font-mono">
                              ID: {doc.id.slice(0, 8)}… &bull; {new Date(doc.uploaded_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                            </div>
                          </div>
                        </div>
                      </td>

                      {/* Uploader & Dept */}
                      <td className="px-3.5 py-3 text-subtext">
                        <div className="font-semibold text-slate-200">@{doc.uploaded_by_username}</div>
                        <div className="text-[9px]">{doc.department || 'General'}</div>
                      </td>

                      {/* Sensitivity */}
                      <td className="px-3.5 py-3">
                        <span className={`text-[9px] px-2 py-0.5 rounded-full border ${sens.cls}`}>
                          {sens.label}
                        </span>
                      </td>

                      {/* Detected Indicators */}
                      <td className="px-3.5 py-3 max-w-[220px]">
                        <div className="flex flex-wrap gap-1">
                          {doc.detected_indicators.map((ind, i) => (
                            <span
                              key={i}
                              className="text-[8px] bg-muted/40 text-slate-300 border border-border px-1.5 py-0.5 rounded font-mono truncate max-w-[180px]"
                              title={ind}
                            >
                              {ind.replace(/_/g, ' ')}
                            </span>
                          ))}
                          {doc.detected_indicators.length === 0 && (
                            <span className="text-[9px] text-subtext italic">No sensitive indicators</span>
                          )}
                        </div>
                      </td>

                      {/* Exposure Status & Transitions */}
                      <td className="px-3.5 py-3">
                        <div className="flex flex-col gap-1 items-start">
                          <span className={`text-[9px] px-2 py-0.5 rounded-full border font-bold flex items-center gap-1.5 ${stat.cls}`}>
                            <span className={`w-1.5 h-1.5 rounded-full ${stat.dot}`} />
                            {stat.label}
                          </span>

                          {/* Transition indicator */}
                          {doc.previous_exposure_status && doc.previous_exposure_status !== doc.exposure_status && (
                            <div className="text-[8px] font-mono text-emerald bg-emerald/10 border border-emerald/30 px-1.5 py-0.2 rounded flex items-center gap-1">
                              <span>PREV: {doc.previous_exposure_status.replace(/_/g, ' ')}</span>
                              <span>➔</span>
                              <span className="font-bold">{doc.exposure_status}</span>
                            </div>
                          )}
                        </div>
                      </td>

                      {/* Compound Risk */}
                      <td className="px-3.5 py-3">
                        <RiskBar score={doc.exposure_risk_score} />
                      </td>

                      {/* Details toggle */}
                      <td className="px-3.5 py-3">
                        <div className="flex items-center gap-1.5">
                          <button
                            onClick={() => {
                              if (onOpenPopout) {
                                onOpenPopout(doc)
                              } else {
                                setLocalPopoutDoc(doc)
                              }
                            }}
                            className="text-[10px] bg-cyan/10 hover:bg-cyan/20 text-cyan border border-cyan/30 px-2 py-1 rounded transition-colors flex items-center gap-1 font-semibold"
                            title="Open Pop-Out Inspection Modal"
                          >
                            <ShieldAlert size={11} className="text-cyan" />
                            <span>Pop Out</span>
                          </button>
                          <button
                            onClick={() => setExpandedDocId(isExpanded ? null : doc.id)}
                            className="text-[10px] bg-muted/30 hover:bg-cyan/20 text-cyan border border-border hover:border-cyan/40 px-2 py-1 rounded transition-colors flex items-center gap-1"
                          >
                            {isExpanded ? <ChevronDown size={11} /> : <ChevronRight size={11} />}
                            <span>Findings ({doc.redacted_findings.length})</span>
                          </button>
                        </div>
                      </td>
                    </tr>

                    {/* Expandable Masked Findings Details Row */}
                    {isExpanded && (
                      <tr className="bg-card/40 border-b border-border/80">
                        <td colSpan={7} className="px-6 py-3">
                          <div className="bg-canvas border border-border/80 rounded-xl p-3 space-y-2">
                            <div className="flex items-center justify-between">
                              <span className="text-[10px] uppercase tracking-wider font-bold text-subtext flex items-center gap-1.5">
                                <ShieldAlert size={12} className="text-amber" />
                                Redacted / Masked Audit Findings (Zero Plaintext Exposure)
                              </span>
                              <span className="text-[9px] text-subtext">
                                Protected by GuardianNet X defensive redaction engine
                              </span>
                            </div>

                            {doc.redacted_findings.length > 0 ? (
                              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                                {doc.redacted_findings.map((f, idx) => (
                                  <div
                                    key={idx}
                                    className="p-2 rounded-lg bg-card border border-border text-[11px] font-mono text-cyan/90 break-all"
                                  >
                                    <strong className="text-white block text-[9px] font-sans font-semibold mb-0.5">
                                      Finding #{idx + 1}
                                    </strong>
                                    {f}
                                  </div>
                                ))}
                              </div>
                            ) : (
                              <p className="text-xs text-subtext italic">No high-risk indicators required redaction.</p>
                            )}
                          </div>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                )
              })}
            </tbody>
          </table>
        )}
      </div>

      {/* Upload Modal */}
      {showUploadModal && (
        <DocumentUploadModal
          onClose={() => setShowUploadModal(false)}
          onSuccess={() => {
            setShowUploadModal(false)
            loadDocs()
            showToast('Document uploaded and exposure evaluated successfully!')
          }}
        />
      )}

      {/* Pop-Out Inspection Modal */}
      {localPopoutDoc && (
        <DocumentRiskPopoutModal
          document={localPopoutDoc}
          isOpen={!!localPopoutDoc}
          onClose={() => setLocalPopoutDoc(null)}
          onInspectInGraph={onInspectInGraph}
          onDocUpdated={(updated) => {
            setDocuments(prev => prev.map(d => d.id === updated.id ? updated : d))
          }}
        />
      )}

      {/* Toast Notification */}
      {toast && (
        <div className="fixed bottom-6 right-6 z-50 bg-card border border-cyan/40 text-white text-xs px-4 py-2.5 rounded-xl shadow-2xl flex items-center gap-2 animate-in fade-in slide-in-from-bottom-2">
          <CheckCircle2 size={14} className="text-cyan shrink-0" />
          <span>{toast}</span>
        </div>
      )}
    </div>
  )
}


// ── Document Upload Modal with Quick Sample Generators ─────

function DocumentUploadModal({
  onClose,
  onSuccess,
}: {
  onClose:   () => void
  onSuccess: () => void
}) {
  const [file, setFile] = useState<File | null>(null)
  const [username, setUsername] = useState('arjun.verma')
  const [department, setDepartment] = useState('Finance')
  const [category, setCategory] = useState<DocCategory>('BANK_STATEMENT')
  const [uploading, setUploading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const fileInputId = useId()

  function handleQuickSample(type: 'BANK_CSV' | 'SECRETS_ENV' | 'PAYROLL_PII') {
    if (type === 'BANK_CSV') {
      const csv = `Transaction Date,Description,Account Number,IFSC,Withdrawal,Deposit,Balance
2026-11-01,Monthly Salary Credit,A/C 987654321012,HDFC0001234,,145000.00,185420.50
2026-11-03,Online Merchant Transfer,A/C 987654321012,HDFC0001234,4500.00,,180920.50
2026-11-10,Executive Bonus,A/C 987654321012,HDFC0001234,,50000.00,230920.50
PAN Card: ABCDE1234F, Total Closing Balance: $230,920.50`
      const f = new File([csv], 'novacorp_executive_bank_statement.csv', { type: 'text/csv' })
      setFile(f)
      setUsername('arjun.verma')
      setDepartment('Finance')
      setCategory('BANK_STATEMENT')
    } else if (type === 'SECRETS_ENV') {
      const env = `# NovaCorp Staging & Cloud API Credentials
DATABASE_URL=postgresql://staging_user:SuperSecretDbPass987!@internal-db:5432/staging_vault
STRIPE_LIVE_KEY=sk_test_51M0abcdefghijklmnopqrstuvwx1234
JWT_SECRET=super_secret_jwt_hmac_key_2026_secured
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`
      const f = new File([env], 'staging_cloud_secrets.env', { type: 'text/plain' })
      setFile(f)
      setUsername('sneha.kapoor')
      setDepartment('Engineering')
      setCategory('API_SECRETS')
    } else if (type === 'PAYROLL_PII') {
      const csv = `EmpID,Full Name,Department,PAN,SSN,Monthly CTC,Net Pay
EMP-101,Rohan Das,Operations,ABCDE8877K,987-65-4321,$12,500,$9,840
EMP-102,Sneha Kapoor,Engineering,XYZPK9911L,123-45-6789,$18,000,$14,200
EMP-103,Arjun Verma,Finance,MNBVC5544P,456-78-1234,$16,500,$13,100`
      const f = new File([csv], 'novacorp_payroll_compensation.csv', { type: 'text/csv' })
      setFile(f)
      setUsername('rohan.das')
      setDepartment('Operations')
      setCategory('PAYROLL_PII')
    }
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    if (!file) {
      setError('Please select or generate a document to audit.')
      return
    }

    setUploading(true)
    setError(null)
    try {
      const fd = new FormData()
      fd.append('file', file)
      fd.append('department', department)
      fd.append('employee_username', username)
      fd.append('doc_category', category)

      await uploadDocument(fd)
      onSuccess()
    } catch (err: any) {
      setError((err as any).userMessage ?? err?.message ?? 'Upload failed')
    } finally {
      setUploading(false)
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
      <div className="bg-card border border-border rounded-2xl p-6 w-full max-w-lg shadow-2xl animate-in fade-in zoom-in-95 duration-150">
        <div className="flex items-center justify-between pb-3 border-b border-border mb-4">
          <div className="flex items-center gap-2">
            <Upload size={16} className="text-cyan" />
            <h3 className="font-bold text-sm text-white">Upload Sensitive Document for Audit</h3>
          </div>
          <button onClick={onClose} className="text-subtext hover:text-white p-1 rounded-lg">
            <X size={16} />
          </button>
        </div>

        {/* Quick Sample Generators */}
        <div className="mb-4 p-3 rounded-xl bg-muted/20 border border-border/80">
          <span className="text-[10px] font-bold text-subtext uppercase tracking-wider block mb-2 flex items-center gap-1">
            <Sparkles size={11} className="text-cyan" /> Quick Demo Sample Generator (No Disk File Needed)
          </span>
          <div className="grid grid-cols-3 gap-2">
            <button
              type="button"
              onClick={() => handleQuickSample('BANK_CSV')}
              className="px-2.5 py-1.5 rounded-lg bg-blue-500/10 hover:bg-blue-500/20 border border-blue-500/30 text-[10px] text-blue-400 font-semibold text-left transition-colors flex items-center gap-1.5"
            >
              <Landmark size={12} />
              <span>Bank Statement</span>
            </button>
            <button
              type="button"
              onClick={() => handleQuickSample('SECRETS_ENV')}
              className="px-2.5 py-1.5 rounded-lg bg-fuchsia-500/10 hover:bg-fuchsia-500/20 border border-fuchsia-500/30 text-[10px] text-fuchsia-400 font-semibold text-left transition-colors flex items-center gap-1.5"
            >
              <FileCode size={12} />
              <span>Staging .env</span>
            </button>
            <button
              type="button"
              onClick={() => handleQuickSample('PAYROLL_PII')}
              className="px-2.5 py-1.5 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/30 text-[10px] text-rose-400 font-semibold text-left transition-colors flex items-center gap-1.5"
            >
              <DollarSign size={12} />
              <span>Payroll PII</span>
            </button>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="space-y-3.5 text-xs">
          {/* File Picker */}
          <div>
            <label htmlFor={fileInputId} className="block text-subtext mb-1 font-semibold">Choose File (Text, CSV, JSON, .env)</label>
            <input
              id={fileInputId}
              type="file"
              onChange={e => setFile(e.target.files?.[0] || null)}
              className="w-full bg-canvas border border-border rounded-lg px-3 py-2 text-white file:mr-3 file:py-1 file:px-2.5 file:rounded-md file:border-0 file:text-xs file:bg-cyan file:text-canvas file:font-semibold"
            />
            {file && (
              <p className="text-[10px] text-cyan mt-1 font-mono">
                Selected: {file.name} ({(file.size / 1024).toFixed(1)} KB)
              </p>
            )}
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-subtext mb-1 font-semibold">Uploader Account</label>
              <input
                type="text"
                value={username}
                onChange={e => setUsername(e.target.value)}
                placeholder="e.g. arjun.verma"
                className="w-full bg-canvas border border-border rounded-lg px-3 py-2 text-white outline-none focus:border-cyan/60 font-mono"
              />
            </div>
            <div>
              <label className="block text-subtext mb-1 font-semibold">Department</label>
              <select
                value={department}
                onChange={e => setDepartment(e.target.value)}
                className="w-full bg-canvas border border-border rounded-lg px-3 py-2 text-white outline-none focus:border-cyan/60"
              >
                <option value="Finance">Finance</option>
                <option value="Engineering">Engineering</option>
                <option value="Operations">Operations</option>
                <option value="Security">Security</option>
                <option value="General">General</option>
              </select>
            </div>
          </div>

          <div>
            <label className="block text-subtext mb-1 font-semibold">Category Classification</label>
            <select
              value={category}
              onChange={e => setCategory(e.target.value as DocCategory)}
              className="w-full bg-canvas border border-border rounded-lg px-3 py-2 text-white outline-none focus:border-cyan/60"
            >
              <option value="BANK_STATEMENT">Bank Statement & Ledger</option>
              <option value="PAYROLL_PII">Payroll & Employee PII</option>
              <option value="API_SECRETS">API Secrets & Config</option>
              <option value="GENERAL_DOCS">General Document</option>
            </select>
          </div>

          {error && (
            <div className="p-2.5 rounded-lg bg-crimson/10 border border-crimson/30 text-crimson text-xs flex items-center gap-2">
              <AlertTriangle size={14} className="shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <div className="flex gap-2 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="btn-ghost flex-1 text-xs"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={uploading || !file}
              className="btn-primary flex-1 flex items-center justify-center gap-1.5 text-xs shadow-lg"
            >
              {uploading ? (
                <>
                  <Loader2 size={13} className="animate-spin" />
                  <span>Auditing Content…</span>
                </>
              ) : (
                <>
                  <Upload size={13} />
                  <span>Upload & Audit</span>
                </>
              )}
            </button>
          </div>
        </form>
      </div>
    </div>
  )
}
