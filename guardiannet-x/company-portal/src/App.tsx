import React, { useState, useEffect } from 'react'
import type { PortalPageId, PortalEmployee, PortalDocument } from './types/portal'
import { INITIAL_PORTAL_EMPLOYEES } from './data/portalMockData'
import { listEmployees, flagReset, changePassword, uploadDocument, listDocuments } from './apiClient'

const API_BASE = ((import.meta as any).env?.VITE_API_BASE_URL as string) || 'http://localhost:8000'

function mapBackendEmp(beEmp: any): Partial<PortalEmployee> {
  const isSecure = beEmp.audit_status === 'VERIFIED_SECURE' || (beEmp.risk_score !== undefined && beEmp.risk_score <= 15 && !beEmp.audit_status?.startsWith('CRACKED'))
  const isFlagged = !isSecure && Boolean(
    beEmp.is_flagged ||
    beEmp.audit_status?.startsWith('CRACKED') ||
    beEmp.audit_status === 'WEAK_POLICY' ||
    beEmp.reset_required ||
    (beEmp.risk_score && beEmp.risk_score >= 70)
  )

  let status: any = 'Clean'
  if (isSecure) {
    status = 'Verified Secure'
  } else if (isFlagged) {
    status = 'Action Required'
  } else if (beEmp.reset_required) {
    status = 'Session Revoked / Policy Enforced'
  }

  return {
    id: beEmp.employee_code || beEmp.id,
    username: beEmp.username,
    name: beEmp.full_name || beEmp.username,
    designation: beEmp.role_title || beEmp.job_title || 'Software Engineer',
    department: beEmp.department || 'Engineering',
    dob: beEmp.dob || '1998-01-01',
    city: beEmp.hometown_or_city || beEmp.city || 'Bengaluru',
    pet: beEmp.pet_or_nickname || beEmp.pet_name || 'Rover',
    hobby: beEmp.hobby_or_alias || beEmp.hobby || 'Cycling',
    securityStatus: status,
    passwordStrength: isSecure
      ? `Strong (${beEmp.crack_time_display || 'years'})`
      : (beEmp.zxcvbn_score !== undefined ? `Score ${beEmp.zxcvbn_score}/4 (${beEmp.crack_time_display || 'instant'})` : 'Compromised'),
    credentialRisk: isSecure
      ? 'Low Risk (5/100)'
      : (isFlagged ? `High Risk (${Math.round(beEmp.risk_score || 85)}/100)` : `Low Risk (${Math.round(beEmp.risk_score || 5)}/100)`),
    osintCorrelation: isSecure
      ? 'Withstood all targeted dictionary and OSINT attacks'
      : (beEmp.matched_attack_rule || beEmp.matched_rule || (isFlagged ? 'OSINT Pattern Matched' : 'Verified Secure')),
    hibpBreach: beEmp.breach_seen_count ? `${beEmp.breach_seen_count.toLocaleString()} breaches detected` : '0 breaches detected',
    report: isSecure
      ? 'Account adhering to corporate security standards. Zero breach exposure.'
      : (isFlagged ? (beEmp.flag_reason || 'Flagged by GuardianNet X security audit.') : 'Account certified compliant.'),
    riskScore: isSecure ? 5 : (beEmp.risk_score || (isFlagged ? 85 : 5)),
    resetRequired: isSecure ? false : Boolean(beEmp.reset_required || isFlagged),
    linkedTarget: beEmp.linked_infra_target || beEmp.pivot_target,
    is_flagged: isFlagged,
    flag_reason: isSecure ? null : beEmp.flag_reason,
    matched_rule: isSecure ? null : (beEmp.matched_rule || beEmp.matched_attack_rule),
    pivot_target: beEmp.pivot_target || beEmp.linked_infra_target,
  }
}
import { SiteHeader } from './components/SiteHeader'
import { SecurityPortalLanding } from './components/SecurityPortalLanding'
import { RoleSelectionView } from './components/RoleSelectionView'
import { ManagerDashboardView } from './components/ManagerDashboardView'
import { EmployeeDossierView } from './components/EmployeeDossierView'
import { EmployeeAuthView } from './components/EmployeeAuthView'
import { EmployeeSelfServiceView } from './components/EmployeeSelfServiceView'
import { DocumentRedactModal } from './components/DocumentRedactModal'
import { DocumentUploadModal } from './components/DocumentUploadModal'
import { DocumentRiskPopoutModal } from './components/DocumentRiskPopoutModal'
import type { UploadedDocument } from './types'
import { Shield, ExternalLink, Lock } from 'lucide-react'

export const App: React.FC = () => {
  // Page Routing State
  const [currentPage, setCurrentPage] = useState<PortalPageId>('page-landing')

  // Employees Roster State (Rich Mock Data with Backend Sync)
  const [employees, setEmployees] = useState<PortalEmployee[]>(INITIAL_PORTAL_EMPLOYEES)
  const [selectedEmpId, setSelectedEmpId] = useState<string>('NOVA-042') // Default to key pivot demo user (Aarav Mehta)
  const [activeEmpId, setActiveEmpId] = useState<string>('NOVA-084') // Default active employee account

  // Modals State
  const [redactModal, setRedactModal] = useState<{
    isOpen: boolean
    docName: string
    docType: 'PDF' | 'XLSX' | 'CSV' | 'ENV'
  }>({
    isOpen: false,
    docName: 'q4_payroll.xlsx',
    docType: 'XLSX',
  })
  const [isUploadModalOpen, setIsUploadModalOpen] = useState(false)
  const [popoutDoc, setPopoutDoc] = useState<UploadedDocument | null>(null)
  const [isPopoutOpen, setIsPopoutOpen] = useState(false)

  // Feedback Notification Banner
  const [toast, setToast] = useState<string | null>(null)
  const showToast = (msg: string) => {
    setToast(msg)
    setTimeout(() => setToast(null), 4500)
  }

  // Real-time synchronization with Backend & SSE stream
  useEffect(() => {
    let isMounted = true

    async function loadBackendData() {
      try {
        const resp = await listEmployees()
        if (resp && resp.employees && resp.employees.length > 0 && isMounted) {
          setEmployees(prev => {
            const nextList = [...prev]
            resp.employees.forEach(be => {
              const mapped = mapBackendEmp(be)
              const idx = nextList.findIndex(
                e => (e.id && e.id.toLowerCase() === (be.employee_code || be.id || '').toLowerCase()) ||
                     (e.username && e.username.toLowerCase() === (be.username || '').toLowerCase())
              )
              if (idx !== -1) {
                nextList[idx] = { ...nextList[idx], ...mapped }
              } else {
                nextList.unshift({
                  ...mapped,
                  documents: [
                    {
                      name: `${be.username || 'user'}_onboarding.pdf`,
                      type: 'PDF',
                      date: new Date().toISOString().split('T')[0],
                      sensitivity: mapped.is_flagged ? 'Critical (Exposed)' : 'High (Legal PII)',
                      exposure: mapped.is_flagged ? 'EXPOSED_VIA_WEAK_AUTH' : 'Redacted (Protected)',
                      scan: mapped.is_flagged ? 'Vulnerable' : 'Clean',
                    }
                  ]
                } as PortalEmployee)
              }
            })
            return nextList
          })
        }

        // Hydrate live documents from backend PostgreSQL
        const docResp = await listDocuments()
        if (docResp && docResp.documents && docResp.documents.length > 0 && isMounted) {
          const docMap = new Map<string, PortalDocument[]>()
          docResp.documents.forEach((d: any) => {
            const key = (d.uploaded_by_username || '').toLowerCase()
            const ext = (d.file_extension || '').toUpperCase()
            const docType: 'PDF' | 'XLSX' | 'CSV' | 'ENV' =
              ext === 'PDF'
                ? 'PDF'
                : ext === 'XLSX' || ext === 'XLS'
                ? 'XLSX'
                : ext === 'CSV'
                ? 'CSV'
                : 'ENV'

            const item: PortalDocument = {
              name: d.filename,
              type: docType,
              date: (d.uploaded_at || new Date().toISOString()).split('T')[0],
              sensitivity:
                d.sensitivity_level === 'CRITICAL'
                  ? 'Critical (Environment Secrets)'
                  : 'High (PII & Financial)',
              exposure:
                d.exposure_status === 'EXPOSED_VIA_WEAK_AUTH'
                  ? 'EXPOSED_VIA_WEAK_AUTH'
                  : 'Redacted (Protected)',
              scan:
                d.exposure_status === 'EXPOSED_VIA_WEAK_AUTH'
                  ? 'Vulnerable'
                  : 'Protocol Clean',
            }
            if (!docMap.has(key)) docMap.set(key, [])
            docMap.get(key)!.push(item)
          })

          setEmployees(prev =>
            prev.map(emp => {
              const uKey = (emp.username || '').toLowerCase()
              const backendDocs = docMap.get(uKey)
              if (backendDocs && backendDocs.length > 0) {
                const existingNames = new Set(backendDocs.map(bd => bd.name))
                const merged = [
                  ...backendDocs,
                  ...emp.documents.filter(d => !existingNames.has(d.name)),
                ]
                return { ...emp, documents: merged }
              }
              return emp
            })
          )
        }
      } catch {
        // Quiet fallback to rich initial mock dataset
      }
    }

    loadBackendData()

    // Real-Time SSE Stream Subscription
    const sseUrl = `${API_BASE}/api/v1/sync/events`
    let evtSource: EventSource | null = null
    try {
      evtSource = new EventSource(sseUrl)
      evtSource.onmessage = (event) => {
        try {
          const data = JSON.parse(event.data)
          if (!data || !data.type) return

          if (data.type === 'employee_created' && data.employee) {
            const mapped = mapBackendEmp(data.employee) as PortalEmployee
            mapped.documents = [
              {
                name: `${data.employee.username || 'user'}_onboarding.pdf`,
                type: 'PDF',
                date: new Date().toISOString().split('T')[0],
                sensitivity: mapped.is_flagged ? 'Critical (Exposed)' : 'High (Legal PII)',
                exposure: mapped.is_flagged ? 'EXPOSED_VIA_WEAK_AUTH' : 'Redacted (Protected)',
                scan: mapped.is_flagged ? 'Vulnerable' : 'Clean',
              }
            ]
            setEmployees(prev => {
              if (prev.some(e => (e.id && e.id.toLowerCase() === (mapped.id || '').toLowerCase()) || (e.username && e.username.toLowerCase() === (mapped.username || '').toLowerCase()))) {
                return prev
              }
              return [mapped, ...prev]
            })
            showToast(`New employee synced from GuardianNet X: @${data.employee.username}`)
          } else if ((data.type === 'account_flagged' || data.type === 'credential_cracked') && data.employee) {
            const be = data.employee
            const mapped = mapBackendEmp(be)
            setEmployees(prev => prev.map(e => {
              if ((e.id && e.id.toLowerCase() === (be.employee_code || be.id || '').toLowerCase()) ||
                  (e.username && e.username.toLowerCase() === (be.username || '').toLowerCase())) {
                return {
                  ...e,
                  ...mapped,
                  securityStatus: 'Action Required',
                  is_flagged: true,
                  resetRequired: true,
                  documents: e.documents.map(d => ({
                    ...d,
                    exposure: 'EXPOSED_VIA_WEAK_AUTH',
                    scan: 'Vulnerable',
                    sensitivity: 'Critical (Exposed)',
                  }))
                }
              }
              return e
            }))
            showToast(`SECURITY ALERT: Account @${be.username} was FLAGGED by GuardianNet X SOC!`)
          } else if ((data.type === 'employee_updated' || data.type === 'account_unflagged') && data.employee) {
            const be = data.employee
            const mapped = mapBackendEmp(be)
            setEmployees(prev => prev.map(e => {
              if ((e.id && e.id.toLowerCase() === (be.employee_code || be.id || '').toLowerCase()) ||
                  (e.username && e.username.toLowerCase() === (be.username || '').toLowerCase())) {
                return {
                  ...e,
                  ...mapped,
                  documents: e.documents.map(d => ({
                    ...d,
                    exposure: mapped.is_flagged ? 'EXPOSED_VIA_WEAK_AUTH' : 'Redacted (Protected)',
                    scan: mapped.is_flagged ? 'Vulnerable' : 'Clean',
                  }))
                }
              }
              return e
            }))
            if (data.type === 'account_unflagged') {
              showToast(`Account @${be.username} verified secure. Flag lifted.`)
            }
          } else if (data.type === 'document_scanned_popup' && data.document) {
            setPopoutDoc(data.document)
            if (data.popup_trigger) {
              setIsPopoutOpen(true)
            }
            showToast(`CONFIDENTIAL DOC SCANNED: ${data.document.filename} (@${data.document.uploaded_by_username})`)
          }
        } catch (e) {
          console.error('SSE parsing error', e)
        }
      }
    } catch (err) {
      console.warn('SSE subscription notice', err)
    }

    const interval = setInterval(loadBackendData, 10000)
    return () => {
      isMounted = false
      if (evtSource) evtSource.close()
      clearInterval(interval)
    }
  }, [])

  // Manager Actions
  const handleViewEmployee = (empId: string) => {
    setSelectedEmpId(empId)
    setCurrentPage('page-emp-detail')
  }

  const handleEnforcePolicy = async (empId: string) => {
    setEmployees(prev =>
      prev.map(emp => {
        if (
          emp.id === empId ||
          (emp.username && emp.username.toLowerCase() === empId.toLowerCase()) ||
          (emp.id && emp.id.toLowerCase() === empId.toLowerCase())
        ) {
          return {
            ...emp,
            securityStatus: 'Session Revoked / Policy Enforced',
            credentialRisk: 'Mitigated Threat',
            resetRequired: true,
            riskScore: Math.max(15, emp.riskScore - 35),
            report:
              'REMEDIATION ENFORCED: Active authentication token was revoked. Next login will require immediate password rotation with zero-entropy OSINT rejection rules.',
          }
        }
        return emp
      })
    )
    showToast(`Session revoked & credential rotation enforced for ${empId}.`)
    try {
      await flagReset(empId)
    } catch {
      // Offline fallback already applied
    }
  }

  const handleVerifyFix = async (empId: string) => {
    setEmployees(prev =>
      prev.map(emp => {
        if (
          emp.id === empId ||
          (emp.username && emp.username.toLowerCase() === empId.toLowerCase()) ||
          (emp.id && emp.id.toLowerCase() === empId.toLowerCase())
        ) {
          return {
            ...emp,
            securityStatus: 'Verified Secure',
            credentialRisk: 'Low Risk (5/100)',
            resetRequired: false,
            is_flagged: false,
            flag_reason: null,
            matched_rule: null,
            riskScore: 5,
            report:
              'VERIFIED CLEAN: Employee credentials rotated using high-entropy passphrases. Attack path severed across Docker internal network boundaries.',
            documents: emp.documents.map(d => ({
              ...d,
              exposure: 'Redacted (Protected)',
              scan: 'Clean',
            }))
          }
        }
        return emp
      })
    )
    showToast(`Remediation verified: ${empId} certified secure against lateral pivots.`)
    try {
      await changePassword(empId, 'NovaCorp!Secure#2026$X')
    } catch {
      // Offline fallback already applied
    }
  }

  // Employee Self-Service Actions
  const handleLoginSuccess = (emp: PortalEmployee) => {
    setActiveEmpId(emp.id)
    setCurrentPage('page-emp-dash')
    showToast(`Welcome back, ${emp.name}. Authenticated to NovaCorp Hub.`)
  }

  const handleRegisterSuccess = (newEmp: PortalEmployee) => {
    setEmployees(prev => [newEmp, ...prev])
    setActiveEmpId(newEmp.id)
    setCurrentPage('page-emp-dash')
    showToast(`Account created for ${newEmp.name}. Telemetry active.`)
  }

  const handleUpdateProfile = (updatedFields: Partial<PortalEmployee>) => {
    setEmployees(prev =>
      prev.map(emp => (emp.id === activeEmpId ? { ...emp, ...updatedFields } : emp))
    )
    showToast('Employee profile updated. Passive security scan refreshed.')
  }

  const handleUploadDocument = async (doc: {
    name: string
    type: 'PDF' | 'XLSX' | 'CSV' | 'ENV'
    sensitivity: string
    file?: File | null
  }) => {
    const isExposed = activeEmployee.is_flagged || activeEmployee.resetRequired
    const newDoc = {
      name: doc.name,
      type: doc.type,
      date: new Date().toISOString().split('T')[0],
      sensitivity: isExposed ? 'Critical (Exposed)' : doc.sensitivity,
      exposure: isExposed ? 'EXPOSED_VIA_WEAK_AUTH' : 'Redacted (Protected)',
      scan: isExposed ? 'Vulnerable' : 'Protocol Clean',
    }
    setEmployees(prev =>
      prev.map(emp => {
        if (emp.id === activeEmpId) {
          return {
            ...emp,
            documents: [newDoc, ...emp.documents],
          }
        }
        return emp
      })
    )
    showToast(`Document "${doc.name}" securely staged with automated PII masking.`)

    try {
      const formData = new FormData()
      if (doc.file) {
        formData.append('file', doc.file)
      } else {
        const dummyBlob = new Blob([`Dummy confidential content for ${doc.name}`], { type: 'text/plain' })
        formData.append('file', dummyBlob, doc.name)
      }
      formData.append('employee_username', activeEmployee.username || activeEmployee.name || 'employee')
      formData.append('department', activeEmployee.department || 'Engineering')
      formData.append(
        'doc_category',
        doc.type === 'ENV'
          ? 'API_SECRETS'
          : doc.type === 'XLSX'
          ? 'PAYROLL_PII'
          : 'BANK_STATEMENT'
      )
      const uploadRes = await uploadDocument(formData)
      if (uploadRes && uploadRes.document) {
        setPopoutDoc(uploadRes.document)
        setIsPopoutOpen(true)
      }
    } catch {
      // offline fallback already staged in state
      setPopoutDoc({
        id: 'vault-upload-' + Date.now(),
        uploaded_by_employee_id: activeEmployee.id,
        uploaded_by_username: activeEmployee.username || activeEmployee.name,
        employee_full_name: activeEmployee.name,
        department: activeEmployee.department || 'Engineering',
        filename: doc.name,
        file_extension: doc.type.toLowerCase(),
        doc_category: doc.type === 'ENV' ? 'API_SECRETS' : (doc.type === 'XLSX' ? 'PAYROLL_PII' : 'BANK_STATEMENT'),
        sensitivity_level: isExposed ? 'CRITICAL' : 'HIGH',
        detected_indicators: isExposed ? ['UNSEGMENTED_WEAK_AUTH', 'SENSITIVE_FINANCIAL_OR_ENV'] : ['MASKED_PAYLOAD'],
        redacted_findings: ['Account: XXXX-XXXX-4821', '[REDACTED_SECRET]'],
        redacted_preview: `======================================================================\n  NOVACORP COMPLIANCE AUDIT — REDACTED DOCUMENT PREVIEW\n  FILE: ${doc.name}\n  STATUS: SANITIZED PREVIEW (ALL PII & SECRETS AUTOMATICALLY MASKED)\n======================================================================\n\n[Masked record excerpt for ${doc.name}]`,
        exposure_status: isExposed ? 'EXPOSED_VIA_WEAK_AUTH' : 'PROTECTED',
        previous_exposure_status: null,
        exposure_risk_score: isExposed ? 88.0 : 25.0,
        review_status: 'SUBMITTED_TO_MANAGER',
        uploaded_at: new Date().toISOString(),
        employee_privacy_risk: isExposed ? 'CRITICAL' : 'HIGH',
        risk_flags: isExposed ? ['WEAK_AUTH_EXPOSURE', 'PERSONAL_BANK_DATA'] : ['PERSONAL_BANK_DATA'],
        manager_exposure_warning: isExposed
          ? `CRITICAL PRIVACY WARNING: Account @${activeEmployee.username || activeEmployee.name} has weak credentials. Document payload is exposed across internal service routes.`
          : `Document submitted to portal vault with Protocol 13 PII masking.`,
        redacted_excerpt: `Account: XXXX-XXXX-4821\nRouting: XXXXX0210\nTax ID: XXXX-XXXX-0821\nGross: [REDACTED_SALARY]`,
        popup_trigger: true,
      })
      setIsPopoutOpen(true)
    }
  }

  const handleOpenDocPopout = (doc: any) => {
    const isExposed =
      doc.exposure?.includes('EXPOSED') ||
      activeEmployee.is_flagged ||
      activeEmployee.resetRequired
    setPopoutDoc({
      id: doc.id || 'doc-' + (doc.name || 'file'),
      uploaded_by_employee_id: activeEmployee.id,
      uploaded_by_username: doc.uploaded_by_username || activeEmployee.username || activeEmployee.name,
      employee_full_name: doc.employee_full_name || activeEmployee.name,
      department: doc.department || activeEmployee.department || 'Engineering',
      filename: doc.name || doc.filename,
      file_extension: (doc.type || doc.file_extension || 'PDF').toLowerCase(),
      doc_category:
        doc.type === 'ENV' || doc.doc_category === 'API_SECRETS'
          ? 'API_SECRETS'
          : doc.type === 'XLSX' || doc.doc_category === 'PAYROLL_PII'
          ? 'PAYROLL_PII'
          : 'BANK_STATEMENT',
      sensitivity_level: isExposed ? 'CRITICAL' : 'HIGH',
      detected_indicators:
        doc.detected_indicators ||
        (isExposed
          ? ['UNSEGMENTED_WEAK_AUTH', 'SENSITIVE_FINANCIAL_OR_ENV']
          : ['MASKED_PAYLOAD']),
      redacted_findings: doc.redacted_findings || ['Account: XXXX-XXXX-4821', '[REDACTED_SECRET]'],
      redacted_preview:
        doc.redacted_preview ||
        `======================================================================\n  NOVACORP COMPLIANCE AUDIT — REDACTED DOCUMENT PREVIEW\n  FILE: ${
          doc.name || doc.filename
        }\n  STATUS: SANITIZED PREVIEW (ALL PII & SECRETS AUTOMATICALLY MASKED)\n======================================================================\n\n[Masked record excerpt for ${
          doc.name || doc.filename
        }]`,
      exposure_status: isExposed ? 'EXPOSED_VIA_WEAK_AUTH' : 'PROTECTED',
      previous_exposure_status: null,
      exposure_risk_score: isExposed ? 88.0 : 25.0,
      review_status: doc.review_status || 'SUBMITTED_TO_MANAGER',
      uploaded_at: doc.date || doc.uploaded_at || new Date().toISOString(),
      employee_privacy_risk: isExposed ? 'CRITICAL' : doc.employee_privacy_risk || 'HIGH',
      risk_flags:
        doc.risk_flags ||
        (isExposed ? ['WEAK_AUTH_EXPOSURE', 'PERSONAL_BANK_DATA'] : ['PERSONAL_BANK_DATA']),
      manager_exposure_warning:
        doc.manager_exposure_warning ||
        (isExposed
          ? `CRITICAL PRIVACY WARNING: Account @${
              activeEmployee.username || activeEmployee.name
            } has weak credentials. Document payload is exposed across internal service routes.`
          : `Document submitted to portal vault with Protocol 13 PII masking.`),
      redacted_excerpt:
        doc.redacted_excerpt ||
        `Account: XXXX-XXXX-4821\nRouting: XXXXX0210\nTax ID: XXXX-XXXX-0821\nGross: [REDACTED_SALARY]`,
      popup_trigger: true,
    })
    setIsPopoutOpen(true)
  }

  const handleDeleteDocument = (docIdx: number) => {
    setEmployees(prev =>
      prev.map(emp => {
        if (emp.id === activeEmpId) {
          const updatedDocs = [...emp.documents]
          updatedDocs.splice(docIdx, 1)
          return { ...emp, documents: updatedDocs }
        }
        return emp
      })
    )
    showToast('Document securely expunged from employee vault.')
  }

  // Helper getters
  const selectedEmployee =
    employees.find(
      e =>
        e.id === selectedEmpId ||
        (e.username && e.username.toLowerCase() === selectedEmpId?.toLowerCase()) ||
        (e.id && e.id.toLowerCase() === selectedEmpId?.toLowerCase())
    ) || employees[0]
  const activeEmployee =
    employees.find(
      e =>
        e.id === activeEmpId ||
        (e.username && e.username.toLowerCase() === activeEmpId?.toLowerCase()) ||
        (e.id && e.id.toLowerCase() === activeEmpId?.toLowerCase())
    ) || employees[0]

  const isManagerRole =
    currentPage === 'page-manager-dash' || currentPage === 'page-emp-detail'

  const roleIndicatorText = isManagerRole
    ? 'OPERATIONAL CONTROLLER (MANAGER)'
    : 'MEMBER PORTAL (EMPLOYEE)'

  return (
    <div className="min-h-screen bg-[#030a15] text-[#eaf8ff] flex flex-col font-sans selection:bg-[#42e4ff]/30 selection:text-white relative">
      {/* Background Cyber Grid */}
      <div className="cyber-bg" />
      <div className="cyber-glow" />

      {/* Floating System Toast */}
      {toast && (
        <div className="fixed top-20 right-6 z-[100] bg-[#071728] border border-[#42e4ff] text-[#42e4ff] px-4 py-2.5 rounded-lg font-mono text-xs shadow-2xl flex items-center gap-2 animate-bounce">
          <Shield size={14} className="text-[#42e4ff]" />
          <span>{toast}</span>
        </div>
      )}

      {/* Persistent Site Header (Visible on all views except Landing) */}
      {currentPage !== 'page-landing' && (
        <SiteHeader
          activePage={currentPage}
          roleIndicatorText={roleIndicatorText}
          onNavigate={page => setCurrentPage(page)}
          onReturnHome={() => setCurrentPage('page-landing')}
        />
      )}

      {/* Dynamic Main Workspace Routing */}
      <main className="flex-1 w-full relative z-10 flex flex-col">
        {/* VIEW 1: LANDING HERO (Orbital ring & shield emblem) */}
        {currentPage === 'page-landing' && (
          <SecurityPortalLanding onEnter={() => setCurrentPage('page-role')} />
        )}

        {/* VIEW 2: ROLE SELECTION (Manager vs Employee) */}
        {currentPage === 'page-role' && (
          <RoleSelectionView
            onSelectRole={role => {
              if (role === 'manager') {
                setCurrentPage('page-manager-dash')
              } else {
                setCurrentPage('page-emp-login')
              }
            }}
          />
        )}

        {/* VIEW 3: MANAGER DASHBOARD / DIRECTORY */}
        {currentPage === 'page-manager-dash' && (
          <ManagerDashboardView
            employees={employees}
            onViewEmployee={handleViewEmployee}
            onSwitchRole={() => setCurrentPage('page-role')}
            onSeedDemoTeam={() => setEmployees(INITIAL_PORTAL_EMPLOYEES)}
            onActionSuccess={showToast}
          />
        )}

        {/* VIEW 4: MANAGER EMPLOYEE SECURITY DOSSIER */}
        {currentPage === 'page-emp-detail' && (
          <EmployeeDossierView
            employee={selectedEmployee}
            onBack={() => setCurrentPage('page-manager-dash')}
            onOpenRedactModal={(name, type) =>
              setRedactModal({ isOpen: true, docName: name, docType: type })
            }
            onEnforcePolicy={handleEnforcePolicy}
            onVerifyFix={handleVerifyFix}
            onOpenDocPopout={handleOpenDocPopout}
          />
        )}

        {/* VIEW 5: EMPLOYEE AUTH (Login & Register) */}
        {(currentPage === 'page-emp-login' || currentPage === 'page-emp-register') && (
          <EmployeeAuthView
            employees={employees}
            onLoginSuccess={handleLoginSuccess}
            onRegisterSuccess={handleRegisterSuccess}
            onSwitchRole={() => setCurrentPage('page-role')}
          />
        )}

        {/* VIEW 6: EMPLOYEE SELF-SERVICE DASHBOARD & DOCUMENT VAULT */}
        {currentPage === 'page-emp-dash' && (
          <EmployeeSelfServiceView
            employee={activeEmployee}
            onUpdateProfile={handleUpdateProfile}
            onOpenUploadModal={() => setIsUploadModalOpen(true)}
            onOpenRedactModal={(name, type) =>
              setRedactModal({ isOpen: true, docName: name, docType: type })
            }
            onDeleteDocument={handleDeleteDocument}
            onLogout={() => setCurrentPage('page-role')}
            onOpenDocPopout={handleOpenDocPopout}
          />
        )}
      </main>

      {/* Redacted Preview Modal */}
      <DocumentRedactModal
        isOpen={redactModal.isOpen}
        docName={redactModal.docName}
        docType={redactModal.docType}
        onClose={() => setRedactModal(prev => ({ ...prev, isOpen: false }))}
      />

      {/* Document Upload Modal */}
      <DocumentUploadModal
        isOpen={isUploadModalOpen}
        onClose={() => setIsUploadModalOpen(false)}
        onUpload={handleUploadDocument}
      />

      {/* Document Risk Pop-Out Modal */}
      <DocumentRiskPopoutModal
        document={popoutDoc}
        isOpen={isPopoutOpen}
        onClose={() => setIsPopoutOpen(false)}
        mode={isManagerRole ? 'manager' : 'employee'}
        onFixPassword={() => {
          setCurrentPage('page-emp-dash')
          showToast('Please update your password in the Security section below.')
        }}
        onDocReviewed={(updated) => setPopoutDoc(updated)}
      />

      {/* Cyber Security System Footer */}
      {currentPage !== 'page-landing' && (
        <footer className="bg-[#030a15]/95 border-t border-[#42e4ff]/15 py-4 px-6 relative z-10 select-none">
          <div className="max-w-[1240px] mx-auto flex flex-col sm:flex-row items-center justify-between gap-3 text-xs text-[#85b6d3] font-mono">
            <div className="flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-[#00f090] animate-pulse" />
              <span className="font-bold text-white">NovaCorp Security Portal</span>
              <span>•</span>
              <span>Zero-Leak Data Masking Active</span>
            </div>

            <div className="flex items-center gap-4">
              <span className="flex items-center gap-1.5 text-[11px] text-[#42e4ff]">
                <Lock size={12} />
                <span>256-Bit Masked PII Vault</span>
              </span>
              <span>•</span>
              <a
                href="http://localhost:5173/war-room"
                target="_blank"
                rel="noopener noreferrer"
                className="text-[#42e4ff] hover:underline flex items-center gap-1 font-bold"
              >
                <span>GuardianNet X SOC (:5173)</span>
                <ExternalLink size={11} />
              </a>
            </div>
          </div>
        </footer>
      )}
    </div>
  )
}

export default App
