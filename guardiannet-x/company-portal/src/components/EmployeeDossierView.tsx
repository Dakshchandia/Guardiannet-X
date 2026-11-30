import React, { useState, useEffect } from 'react'
import type { PortalEmployee } from '../types/portal'
import type { EmployeeAiAdviceResponse } from '../types'
import {
  ArrowLeft,
  Shield,
  ShieldAlert,
  User,
  FileText,
  Lock,
  ExternalLink,
  ShieldCheck,
  Sparkles,
  Copy,
  Check,
  RefreshCw,
  AlertTriangle,
  Send,
  Zap,
} from 'lucide-react'
import { getEmployeeAiAdvice, executeAiAction } from '../apiClient'

interface Props {
  employee: PortalEmployee
  onBack: () => void
  onOpenRedactModal: (docName: string, docType: 'PDF' | 'XLSX' | 'CSV' | 'ENV') => void
  onEnforcePolicy: (empId: string) => void
  onVerifyFix: (empId: string) => void
  onOpenDocPopout?: (doc: any) => void
}

export const EmployeeDossierView: React.FC<Props> = ({
  employee,
  onBack,
  onOpenRedactModal,
  onEnforcePolicy,
  onVerifyFix,
  onOpenDocPopout,
}) => {
  const [activeToast, setActiveToast] = useState<string | null>(null)
  const [aiAdvice, setAiAdvice] = useState<EmployeeAiAdviceResponse | null>(null)
  const [loadingAdvice, setLoadingAdvice] = useState<boolean>(true)
  const [copiedNotice, setCopiedNotice] = useState<boolean>(false)
  const [isExecutingAction, setIsExecutingAction] = useState<boolean>(false)
  const [actionDone, setActionDone] = useState<boolean>(false)

  const showToast = (msg: string) => {
    setActiveToast(msg)
    setTimeout(() => setActiveToast(null), 4000)
  }

  const loadAiAdvice = async () => {
    setLoadingAdvice(true)
    try {
      const targetId = employee.username || employee.id
      const data = await getEmployeeAiAdvice(targetId)
      if (data && data.why_at_risk) {
        setAiAdvice(data)
      }
    } catch (err: any) {
      console.warn('Could not fetch employee AI advice:', err)
    } finally {
      setLoadingAdvice(false)
    }
  }

  useEffect(() => {
    loadAiAdvice()
  }, [employee.id, employee.username])

  const handleCopyNotice = () => {
    if (!aiAdvice?.manager_notice_snippet) return
    navigator.clipboard.writeText(aiAdvice.manager_notice_snippet)
    setCopiedNotice(true)
    showToast('Manager Security Notice copied to clipboard!')
    setTimeout(() => setCopiedNotice(false), 3000)
  }

  const handleExecuteAiRemediation = async () => {
    if (!aiAdvice) return
    setIsExecutingAction(true)
    try {
      const targetId = employee.username || employee.id
      const res = await executeAiAction(
        aiAdvice.recommended_action_type || 'FORCE_PASSWORD_RESET',
        targetId,
        `Enforced via Gemini AI Security Playbook for @${employee.username || employee.id}`
      )
      setActionDone(true)
      showToast(res.message || `Remediation enforced for ${employee.name}.`)
      onEnforcePolicy(employee.id)
      await loadAiAdvice()
    } catch (err: any) {
      showToast(`Action failed: ${err.message || 'Unknown error'}`)
    } finally {
      setIsExecutingAction(false)
    }
  }

  const isFlagged = Boolean(
    employee.securityStatus !== 'Verified Secure' &&
    employee.securityStatus !== 'Clean' &&
    (
      employee.is_flagged ||
      employee.securityStatus === 'Action Required' ||
      employee.securityStatus === 'Review Recommended' ||
      employee.resetRequired
    )
  )

  const isAtRisk = isFlagged
  const isEnforced = employee.securityStatus === 'Session Revoked / Policy Enforced'

  return (
    <div className="max-w-[1240px] mx-auto py-6 px-4 flex flex-col gap-5 animate-fadeIn">
      {/* Toast Notification */}
      {activeToast && (
        <div className="fixed top-16 right-6 z-50 bg-[#071728] border border-[#42e4ff] text-[#42e4ff] px-4 py-2.5 rounded-lg font-mono text-xs shadow-2xl flex items-center gap-2 animate-bounce">
          <Sparkles size={14} className="text-[#42e4ff]" />
          <span>{activeToast}</span>
        </div>
      )}

      {/* Top Header Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#071728]/90 border border-[#42e4ff]/20 p-3.5 rounded-xl backdrop-blur-md">
        <button
          onClick={onBack}
          className="px-3.5 py-1.5 rounded-md bg-[#42e4ff]/10 border border-[#42e4ff]/30 text-[#eaf8ff] hover:text-white hover:bg-[#42e4ff]/20 font-mono text-[11px] font-semibold transition-all flex items-center gap-2"
          type="button"
        >
          <ArrowLeft size={13} />
          <span>Back to Employee Directory</span>
        </button>

        <div className="flex items-center gap-3">
          {/* Status Badge */}
          <span
            className={`px-3 py-1 rounded-full text-[11px] font-mono font-bold tracking-wider flex items-center gap-1.5 uppercase ${
              isAtRisk
                ? 'bg-[#ff4d6d]/15 border border-[#ff4d6d]/40 text-[#ff4d6d] shadow-[0_0_12px_rgba(255,77,109,0.3)] animate-pulse'
                : isEnforced
                ? 'bg-[#ffb020]/15 border border-[#ffb020]/40 text-[#ffb020]'
                : 'bg-[#00f090]/15 border border-[#00f090]/40 text-[#00f090]'
            }`}
          >
            <span className="w-1.5 h-1.5 rounded-full bg-currentColor animate-ping" />
            <span>{employee.securityStatus}</span>
          </span>

          {/* Interactive Manager Enforcement Actions */}
          {isAtRisk && (
            <button
              onClick={() => {
                onEnforcePolicy(employee.id)
                showToast(`Session revoked & password change enforced for ${employee.name}.`)
              }}
              className="px-3 py-1 rounded-md bg-[#ff4d6d]/20 border border-[#ff4d6d]/50 hover:bg-[#ff4d6d] text-white hover:text-black font-mono text-[11px] font-black transition-all uppercase tracking-wider flex items-center gap-1.5 shadow-[0_0_12px_rgba(255,77,109,0.3)] active:scale-95"
              type="button"
            >
              <Lock size={12} />
              <span>Revoke Session &amp; Enforce Reset</span>
            </button>
          )}

          {isEnforced && (
            <button
              onClick={() => {
                onVerifyFix(employee.id)
                showToast(`Automated fix verification passed: ${employee.name} verified secure.`)
              }}
              className="px-3 py-1 rounded-md bg-gradient-to-r from-[#00f090]/30 to-[#42e4ff]/30 border border-[#00f090] text-[#00f090] hover:bg-[#00f090] hover:text-black font-mono text-[11px] font-black transition-all uppercase tracking-wider flex items-center gap-1.5 shadow-[0_0_14px_rgba(0,240,144,0.4)] active:scale-95"
              type="button"
            >
              <ShieldCheck size={13} />
              <span>Verify Remediated Risk</span>
            </button>
          )}
        </div>
      </div>

      {/* Flagged Alert Banner */}
      {isFlagged && (
        <div className="p-4 rounded-xl bg-gradient-to-r from-rose-950/60 via-[#1b0812] to-[#071728] border border-rose-500/50 shadow-[0_0_20px_rgba(255,77,109,0.25)] flex flex-wrap items-center justify-between gap-3 font-mono text-xs">
          <div className="flex items-center gap-3">
            <span className="w-2.5 h-2.5 rounded-full bg-rose-500 animate-ping shrink-0" />
            <div>
              <div className="font-extrabold text-rose-400 uppercase tracking-wider">
                COMPROMISED CREDENTIAL DOSSIER (FLAGGED BY GUARDIANNET X)
              </div>
              <div className="text-slate-300 text-[11px] mt-0.5">
                Flag Reason: <strong className="text-white">{employee.flag_reason || employee.report || 'Compromised via credential audit'}</strong>
              </div>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <span className="px-2.5 py-1 rounded bg-rose-950 border border-rose-500 text-rose-300 font-bold">
              Risk Score: {employee.riskScore || 85}/100
            </span>
            <span className="px-2.5 py-1 rounded bg-cyan-950/60 border border-cyan-500/40 text-cyan-300">
              Pivot: {employee.linkedTarget || employee.pivot_target || 'exposed-web'}
            </span>
          </div>
        </div>
      )}

      {/* Main Grid: Personal Details & Security Analysis */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        {/* Section 1: Personal Details */}
        <div className="bg-[#071728] border border-[#42e4ff]/20 rounded-xl p-5 shadow-lg flex flex-col justify-between">
          <div className="flex items-center justify-between border-b border-[#42e4ff]/15 pb-3 mb-4">
            <div className="flex items-center gap-2">
              <User size={16} className="text-[#42e4ff]" />
              <h3 className="text-[15px] font-bold text-white tracking-wide">Personal Details</h3>
            </div>
            <span className="font-mono text-[11px] text-[#42e4ff] bg-[#42e4ff]/10 border border-[#42e4ff]/25 px-2.5 py-0.5 rounded">
              {employee.id}
            </span>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-[12px] font-mono">
            <div>
              <div className="text-[10px] uppercase text-[#85b6d3] tracking-wider mb-1">Full Name</div>
              <div className="text-white font-bold">{employee.name}</div>
            </div>
            <div>
              <div className="text-[10px] uppercase text-[#85b6d3] tracking-wider mb-1">Employee ID</div>
              <div className="text-[#42e4ff] font-bold">{employee.id}</div>
            </div>
            <div>
              <div className="text-[10px] uppercase text-[#85b6d3] tracking-wider mb-1">Date of Birth</div>
              <div className="text-white">{employee.dob}</div>
            </div>
            <div>
              <div className="text-[10px] uppercase text-[#85b6d3] tracking-wider mb-1">City</div>
              <div className="text-white">{employee.city}</div>
            </div>
            <div>
              <div className="text-[10px] uppercase text-[#85b6d3] tracking-wider mb-1">Department</div>
              <div className="text-white">{employee.department}</div>
            </div>
            <div>
              <div className="text-[10px] uppercase text-[#85b6d3] tracking-wider mb-1">Designation</div>
              <div className="text-white">{employee.designation}</div>
            </div>
            <div>
              <div className="text-[10px] uppercase text-[#85b6d3] tracking-wider mb-1">Pet</div>
              <div className="text-amber-300 font-bold">{employee.pet}</div>
            </div>
            <div>
              <div className="text-[10px] uppercase text-[#85b6d3] tracking-wider mb-1">Hobby</div>
              <div className="text-white">{employee.hobby}</div>
            </div>
          </div>
        </div>

        {/* Section 2: Security Details (Passwords Never Displayed) */}
        <div className="bg-[#071728] border border-[#42e4ff]/20 rounded-xl p-5 shadow-lg flex flex-col justify-between">
          <div className="flex items-center justify-between border-b border-[#42e4ff]/15 pb-3 mb-4">
            <div className="flex items-center gap-2">
              <Shield size={16} className="text-[#42e4ff]" />
              <h3 className="text-[15px] font-bold text-white tracking-wide">Security Details</h3>
            </div>
            <span className="text-[10px] font-mono text-[#85b6d3] uppercase tracking-wider">
              PASSWORDS MASKED PER PROTOCOL
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5 text-[12px] font-mono">
            <div>
              <div className="text-[10px] uppercase text-[#85b6d3] tracking-wider mb-1">Password Strength</div>
              <div className={`font-bold ${isAtRisk ? 'text-[#ff4d6d]' : 'text-[#00f090]'}`}>
                {employee.passwordStrength}
              </div>
            </div>
            <div>
              <div className="text-[10px] uppercase text-[#85b6d3] tracking-wider mb-1">Credential Risk</div>
              <div className={`font-bold ${isAtRisk ? 'text-[#ff4d6d]' : 'text-[#42e4ff]'}`}>
                {employee.credentialRisk.replace(/\s*\(\d+\/100\)/, '')} ({employee.riskScore}/100)
              </div>
            </div>
            <div className="sm:col-span-2">
              <div className="text-[10px] uppercase text-[#85b6d3] tracking-wider mb-1">OSINT Profile Correlation</div>
              <div className="text-slate-300 text-[11px] leading-relaxed bg-[#030a15]/60 p-2 rounded border border-slate-800">
                {employee.osintCorrelation}
              </div>
            </div>
            <div className="sm:col-span-2">
              <div className="text-[10px] uppercase text-[#85b6d3] tracking-wider mb-1">HIBP Breach Match</div>
              <div className="text-[#ffb020] text-[11px]">
                {employee.hibpBreach}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* ── Gemini AI Security Playbook & Threat Analysis ───────────── */}
      <div className="bg-[#071728] border border-[#42e4ff]/30 rounded-xl p-5 shadow-2xl flex flex-col gap-4 relative overflow-hidden">
        <div className="absolute top-0 right-0 w-72 h-32 bg-gradient-to-bl from-[#42e4ff]/10 via-[#00f090]/5 to-transparent pointer-events-none" />

        {/* Card Header */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#42e4ff]/15 pb-3">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-[#42e4ff]/15 border border-[#42e4ff]/40 flex items-center justify-center text-[#42e4ff] shadow-[0_0_12px_rgba(66,228,255,0.3)]">
              <Sparkles size={18} />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h3 className="text-[15px] font-bold text-white tracking-wide">
                  Gemini AI Security &amp; Remediation Playbook
                </h3>
                {aiAdvice && (
                  <span
                    className={`text-[9.5px] font-mono px-2 py-0.5 rounded font-extrabold uppercase border ${
                      aiAdvice.threat_level === 'CRITICAL'
                        ? 'bg-[#ff4d6d]/20 text-[#ff4d6d] border-[#ff4d6d]/40'
                        : aiAdvice.threat_level === 'HIGH'
                        ? 'bg-[#ffb020]/20 text-[#ffb020] border-[#ffb020]/40'
                        : 'bg-[#00f090]/20 text-[#00f090] border-[#00f090]/40'
                    }`}
                  >
                    {aiAdvice.threat_level} THREAT LEVEL
                  </span>
                )}
              </div>
              <p className="text-[11px] text-[#85b6d3] mt-0.5">
                Role-tailored risk mitigation synthesized from live credential audit &amp; vault documents
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={loadAiAdvice}
              disabled={loadingAdvice}
              className="px-3 py-1.5 rounded-lg bg-[#42e4ff]/10 hover:bg-[#42e4ff]/20 border border-[#42e4ff]/30 text-[#eaf8ff] font-mono text-[11px] font-bold flex items-center gap-1.5 transition-all disabled:opacity-50 cursor-pointer"
              type="button"
            >
              <RefreshCw size={12} className={loadingAdvice ? 'animate-spin text-[#42e4ff]' : 'text-[#42e4ff]'} />
              <span>{loadingAdvice ? 'Synthesizing...' : 'Re-Analyze'}</span>
            </button>
          </div>
        </div>

        {/* Content Body */}
        {loadingAdvice && !aiAdvice ? (
          <div className="p-8 flex items-center justify-center gap-3 font-mono text-[12px] text-[#42e4ff]">
            <RefreshCw size={16} className="animate-spin text-[#42e4ff]" />
            <span>Consulting Gemini AI Security Advisor for @{employee.username || employee.id}...</span>
          </div>
        ) : aiAdvice ? (
          <div className="flex flex-col gap-4">
            {/* Why At Risk Banner */}
            <div className="p-3.5 rounded-lg bg-[#030a15]/80 border border-[#42e4ff]/20 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3">
              <div className="flex items-start gap-2.5">
                <AlertTriangle size={17} className="text-[#ffb020] shrink-0 mt-0.5" />
                <div>
                  <div className="text-[10px] font-mono uppercase text-[#ffb020] tracking-widest font-bold">
                    Risk &amp; Lateral Blast Radius Assessment
                  </div>
                  <p className="text-[12px] text-slate-200 mt-1 leading-relaxed">
                    {aiAdvice.why_at_risk}
                  </p>
                </div>
              </div>

              <div className="flex items-center gap-2 shrink-0 font-mono text-center self-end sm:self-auto">
                <div className="px-2.5 py-1 rounded bg-[#ff4d6d]/10 border border-[#ff4d6d]/30 text-[10px]">
                  <div className="text-[#ff4d6d] font-bold">Pivot Target</div>
                  <div className="text-white">{aiAdvice.pivot_target}</div>
                </div>
                <div className="px-2.5 py-1 rounded bg-[#ffb020]/10 border border-[#ffb020]/30 text-[10px]">
                  <div className="text-[#ffb020] font-bold">Exposed Docs</div>
                  <div className="text-white">{aiAdvice.exposed_documents} files</div>
                </div>
              </div>
            </div>

            {/* Tailored Remediation Steps */}
            <div>
              <div className="text-[10.5px] font-mono uppercase text-[#85b6d3] tracking-wider mb-2">
                Tailored Remediation Playbook
              </div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5">
                {aiAdvice.remediation_steps.map((step, idx) => (
                  <div
                    key={idx}
                    className="p-3 rounded-lg bg-[#030a15]/60 border border-[#42e4ff]/15 flex items-start gap-2.5"
                  >
                    <span className="w-5 h-5 rounded-full bg-[#42e4ff]/15 border border-[#42e4ff]/40 text-[#42e4ff] text-[10px] font-mono font-bold flex items-center justify-center shrink-0 mt-0.5">
                      {idx + 1}
                    </span>
                    <p className="text-[11.5px] text-slate-300 leading-snug">
                      {step}
                    </p>
                  </div>
                ))}
              </div>
            </div>

            {/* Ready-to-Send Manager Security Notice */}
            <div className="p-3.5 rounded-lg bg-[#030a15]/90 border border-[#42e4ff]/25 flex flex-col gap-2">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-1.5 text-[10.5px] font-mono uppercase text-[#42e4ff] font-bold tracking-wider">
                  <Send size={12} />
                  <span>Ready-to-Send Manager Security Notice</span>
                </div>
                <button
                  onClick={handleCopyNotice}
                  className="px-2.5 py-1 rounded bg-[#42e4ff]/10 hover:bg-[#42e4ff]/20 border border-[#42e4ff]/30 text-[#eaf8ff] font-mono text-[10.5px] font-bold flex items-center gap-1.5 transition-all cursor-pointer"
                  type="button"
                >
                  {copiedNotice ? (
                    <>
                      <Check size={12} className="text-[#00f090]" />
                      <span className="text-[#00f090]">Copied!</span>
                    </>
                  ) : (
                    <>
                      <Copy size={12} />
                      <span>Copy Notice</span>
                    </>
                  )}
                </button>
              </div>
              <div className="text-[12px] font-mono text-slate-300 bg-[#071728]/80 p-2.5 rounded border border-slate-800/80 leading-relaxed italic">
                &ldquo;{aiAdvice.manager_notice_snippet}&rdquo;
              </div>
            </div>

            {/* Action Bar */}
            {isAtRisk && (
              <div className="flex items-center justify-end gap-3 pt-1">
                <button
                  onClick={handleExecuteAiRemediation}
                  disabled={isExecutingAction || actionDone}
                  className={`px-4 py-2 rounded-lg font-mono text-[11.5px] font-bold flex items-center gap-2 transition-all cursor-pointer shadow-lg ${
                    actionDone
                      ? 'bg-[#00f090]/20 border border-[#00f090]/40 text-[#00f090]'
                      : isExecutingAction
                      ? 'bg-[#42e4ff]/20 border border-[#42e4ff]/40 text-[#42e4ff] animate-pulse'
                      : 'bg-gradient-to-r from-[#ff4d6d]/80 to-[#ffb020]/80 hover:from-[#ff4d6d] hover:to-[#ffb020] text-black font-extrabold active:scale-95'
                  }`}
                  type="button"
                >
                  {actionDone ? (
                    <>
                      <Check size={14} className="text-[#00f090]" />
                      <span>AI Remediation Applied</span>
                    </>
                  ) : isExecutingAction ? (
                    <>
                      <RefreshCw size={14} className="animate-spin text-black" />
                      <span>Enforcing via Security Engine...</span>
                    </>
                  ) : (
                    <>
                      <Zap size={14} />
                      <span>Execute AI Remediation ({aiAdvice.recommended_action_type.replace(/_/g, ' ')})</span>
                    </>
                  )}
                </button>
              </div>
            )}
          </div>
        ) : null}
      </div>

      {/* Section 3: Uploaded Documents */}
      <div className="bg-[#071728] border border-[#42e4ff]/20 rounded-xl p-5 shadow-lg">
        <div className="flex items-center justify-between border-b border-[#42e4ff]/15 pb-3 mb-4">
          <div className="flex items-center gap-2">
            <FileText size={16} className="text-[#42e4ff]" />
            <h3 className="text-[15px] font-bold text-white tracking-wide">
              Uploaded Documents ({employee.documents.length})
            </h3>
          </div>
          <span className="text-[10.5px] font-mono text-[#85b6d3]">Default Redaction Enforced</span>
        </div>

        <div className="flex flex-col gap-2.5">
          {employee.documents.map((doc, idx) => (
            <div
              key={idx}
              className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 p-3 rounded-lg bg-[#030a15]/60 border border-[#42e4ff]/15 hover:border-[#42e4ff]/40 transition-colors"
            >
              <div className="flex items-center gap-3">
                <div className="w-9 h-9 rounded-md bg-[#42e4ff]/10 border border-[#42e4ff]/25 flex items-center justify-center text-[#42e4ff] shrink-0">
                  <FileText size={18} />
                </div>
                <div>
                  <div className="text-[13px] font-bold text-white font-mono">{doc.name}</div>
                  <div className="text-[11px] font-mono text-[#85b6d3]">
                    Type: <strong className="text-cyan-300">{doc.type}</strong> | Sensitivity:{' '}
                    <span className="text-[#ffb020]">{doc.sensitivity}</span> | Status:{' '}
                    <span className="text-emerald-400">{doc.exposure}</span>
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                {onOpenDocPopout && (
                  <button
                    onClick={() => onOpenDocPopout(doc)}
                    className="px-2.5 py-1 rounded bg-[#42e4ff]/15 hover:bg-[#42e4ff]/25 border border-[#42e4ff]/35 text-[#42e4ff] font-mono text-[11px] font-bold transition-all flex items-center gap-1.5 active:scale-95 cursor-pointer"
                    type="button"
                  >
                    <ShieldAlert size={12} className="text-[#42e4ff]" />
                    <span>Pop-Out Inspection</span>
                  </button>
                )}
                <button
                  onClick={() => onOpenRedactModal(doc.name, doc.type)}
                  className="px-3 py-1 rounded bg-[#42e4ff]/10 hover:bg-[#42e4ff]/25 border border-[#42e4ff]/30 text-[#eaf8ff] font-mono text-[11px] font-bold transition-all flex items-center gap-1.5 active:scale-95 cursor-pointer"
                  type="button"
                >
                  <span>View Redacted Preview</span>
                  <ExternalLink size={11} />
                </button>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Section 4: Security Assessment & Remediation Report */}
      <div className="bg-[#071728] border border-[#42e4ff]/20 rounded-xl p-5 shadow-lg">
        <div className="flex items-center gap-2 border-b border-[#42e4ff]/15 pb-3 mb-3">
          <ShieldCheck size={16} className="text-[#42e4ff]" />
          <h3 className="text-[15px] font-bold text-white tracking-wide">
            Security Assessment &amp; Remediation Report
          </h3>
        </div>

        <p className="text-[13px] text-[#cce3f3] leading-relaxed mb-3">
          {employee.report}
        </p>

        <div className="p-3 bg-[#030a15]/80 border-l-4 border-[#42e4ff] rounded text-[11.5px] font-mono text-[#85b6d3]">
          <strong className="text-white">GuardianNet Assessment Protocol:</strong> Continuous passive inspection active. Telemetry correlates breach databases without persisting plaintext credentials. Integrated with Docker 3-tier lab policy engine.
        </div>
      </div>
    </div>
  )
}
