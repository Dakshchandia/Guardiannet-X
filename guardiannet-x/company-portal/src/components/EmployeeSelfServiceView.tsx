import React, { useState } from 'react'
import type { PortalEmployee } from '../types/portal'
import {
  User,
  FileText,
  UploadCloud,
  Trash2,
  ExternalLink,
  Edit3,
  LogOut,
  ShieldCheck,
  ShieldAlert,
  Key,
  CheckCircle2,
  AlertTriangle,
  Loader2,
  Lock,
} from 'lucide-react'
import { changePassword } from '../apiClient'

interface Props {
  employee: PortalEmployee
  onUpdateProfile: (updated: Partial<PortalEmployee>) => void
  onOpenUploadModal: () => void
  onOpenRedactModal: (docName: string, docType: 'PDF' | 'XLSX' | 'CSV' | 'ENV') => void
  onDeleteDocument: (docIndex: number) => void
  onLogout: () => void
  onOpenDocPopout?: (doc: any) => void
}

export const EmployeeSelfServiceView: React.FC<Props> = ({
  employee,
  onUpdateProfile,
  onOpenUploadModal,
  onOpenRedactModal,
  onDeleteDocument,
  onLogout,
  onOpenDocPopout,
}) => {
  const [isEditing, setIsEditing] = useState(false)
  const [city, setCity] = useState(employee.city)
  const [department, setDepartment] = useState(employee.department)
  const [pet, setPet] = useState(employee.pet)
  const [hobby, setHobby] = useState(employee.hobby)

  // Password rotation state
  const [newPassword, setNewPassword] = useState('')
  const [isChangingPassword, setIsChangingPassword] = useState(false)
  const [pwdChangeMessage, setPwdChangeMessage] = useState<string | null>(null)
  const [pwdChangeError, setPwdChangeError] = useState<string | null>(null)

  const handleSaveProfile = (e: React.FormEvent) => {
    e.preventDefault()
    onUpdateProfile({ city, department, pet, hobby })
    setIsEditing(false)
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

  const handleChangePasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!newPassword.trim()) return
    setIsChangingPassword(true)
    setPwdChangeError(null)
    setPwdChangeMessage(null)

    try {
      const res = await changePassword(employee.id, newPassword)
      if (res.verified_secure || res.after_status === 'VERIFIED_SECURE') {
        setPwdChangeMessage('Password verified secure! GuardianNet X cleared all security flags.')
        onUpdateProfile({
          securityStatus: 'Verified Secure',
          credentialRisk: 'Low Risk (5/100)',
          resetRequired: false,
          is_flagged: false,
          riskScore: 5,
          passwordStrength: `Verified Secure (${res.crack_time_display || 'centuries'})`,
          report: 'Password rotated to zero-entropy passphrase. Cryptographic verification passed.',
          documents: employee.documents.map(d => ({
            ...d,
            exposure: 'Redacted (Protected)',
            scan: 'Clean',
          }))
        })
        setNewPassword('')
      } else {
        setPwdChangeError(`Password weak or matched: ${res.matched_rule || 'Choose a stronger passphrase'}`)
      }
    } catch (err: any) {
      setPwdChangeError(err?.message || 'Password update failed. Please try again.')
    } finally {
      setIsChangingPassword(false)
    }
  }

  return (
    <div className="max-w-[1340px] mx-auto py-6 px-4">
      <div className="grid grid-cols-1 lg:grid-cols-[250px_1fr] gap-6 items-start">
        {/* ── Left Sidebar ────────────────────────────────────────────── */}
        <aside className="bg-[#071728] border border-[#42e4ff]/20 rounded-xl p-5 shadow-xl sticky top-20 flex flex-col gap-5">
          {/* Welcome User */}
          <div className="border-b border-[#42e4ff]/15 pb-4">
            <div className="text-[10px] font-mono uppercase text-[#85b6d3] tracking-widest mb-1">
              Portal Mode
            </div>
            <div className="text-[15px] font-bold text-white tracking-wide">
              Welcome Back, {employee.name.split(' ')[0]}
            </div>
            <div className="text-[11px] font-mono text-[#42e4ff] mt-0.5">
              {employee.id} • {employee.designation}
            </div>
          </div>

          {/* Sidebar Nav */}
          <nav className="flex flex-col gap-1 text-[13px] font-mono">
            <button
              onClick={() => {}}
              className="flex items-center gap-2.5 px-3 py-2 rounded-lg bg-[#42e4ff]/15 text-[#42e4ff] border border-[#42e4ff]/30 font-bold shadow-[0_0_12px_rgba(66,228,255,0.2)] text-left"
              type="button"
            >
              <User size={15} />
              <span>My Profile &amp; Vault</span>
            </button>
          </nav>

          {/* Logout Button */}
          <div className="pt-4 border-t border-[#42e4ff]/15 mt-auto">
            <button
              onClick={onLogout}
              className="w-full flex items-center justify-center gap-2 text-[#85b6d3] hover:text-[#ff4d6d] font-mono text-[11px] py-2 transition-colors cursor-pointer"
              type="button"
            >
              <LogOut size={13} />
              <span>Logout Account</span>
            </button>
          </div>
        </aside>

        {/* ── Main Panel ──────────────────────────────────────────────── */}
        <section className="flex flex-col gap-5">
          {/* Prominent FLAGGED BY GUARDIANNET X Alert Banner */}
          {isFlagged && (
            <div className="bg-gradient-to-r from-rose-950/70 via-[#1b0812] to-[#071728] border-2 border-[#ff4d6d] rounded-xl p-5 shadow-[0_0_25px_rgba(255,77,109,0.35)] flex flex-col gap-3 font-mono">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-rose-500/30 pb-3">
                <div className="flex items-center gap-2.5">
                  <div className="w-8 h-8 rounded-lg bg-rose-500/20 border border-rose-500/40 flex items-center justify-center text-[#ff4d6d]">
                    <ShieldAlert size={18} />
                  </div>
                  <div>
                    <div className="text-rose-400 font-extrabold text-[13px] tracking-wider uppercase flex items-center gap-2">
                      <span>FLAGGED BY GUARDIANNET X SOC AUDIT</span>
                      <span className="bg-rose-500 text-black text-[9px] px-1.5 py-0.2 rounded font-black">
                        ACTION REQUIRED
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-300">
                      Reason: <strong className="text-white">{employee.flag_reason || employee.report || 'Compromised credential identified in attack simulation'}</strong>
                    </div>
                  </div>
                </div>
                <div className="text-right">
                  <span className="text-[10px] text-rose-300 bg-rose-950/60 border border-rose-500/40 px-2 py-0.5 rounded">
                    Pivot Target: {employee.linkedTarget || employee.pivot_target || 'exposed-web'}
                  </span>
                </div>
              </div>

              {/* Instant Password Rotation Form */}
              <form onSubmit={handleChangePasswordSubmit} className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2.5 pt-1">
                <div className="relative flex-1">
                  <Key size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-rose-400" />
                  <input
                    type="password"
                    value={newPassword}
                    onChange={e => setNewPassword(e.target.value)}
                    placeholder="Enter strong new password (e.g. Alpha!99#ShieldX)"
                    required
                    className="w-full bg-[#030a15]/90 border border-rose-500/50 rounded-lg pl-9 pr-3 py-2 text-[12px] text-white focus:outline-none focus:border-cyan-400"
                  />
                </div>
                <button
                  type="submit"
                  disabled={isChangingPassword || !newPassword.trim()}
                  className="px-4 py-2 rounded-lg bg-gradient-to-r from-rose-600 to-rose-500 hover:from-rose-500 hover:to-rose-400 text-white font-extrabold text-[11px] tracking-wider uppercase shadow-[0_0_15px_rgba(255,77,109,0.4)] flex items-center justify-center gap-1.5 cursor-pointer disabled:opacity-60 shrink-0"
                >
                  {isChangingPassword ? (
                    <>
                      <Loader2 size={13} className="animate-spin" />
                      <span>Verifying Cryptographic Strength…</span>
                    </>
                  ) : (
                    <>
                      <Lock size={13} />
                      <span>Rotate Password &amp; Clear Flag</span>
                    </>
                  )}
                </button>
              </form>

              {pwdChangeMessage && (
                <div className="text-emerald-400 text-[11px] flex items-center gap-1.5">
                  <CheckCircle2 size={13} />
                  <span>{pwdChangeMessage}</span>
                </div>
              )}
              {pwdChangeError && (
                <div className="text-rose-400 text-[11px] flex items-center gap-1.5">
                  <AlertTriangle size={13} />
                  <span>{pwdChangeError}</span>
                </div>
              )}
            </div>
          )}

          {/* Summary Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3.5">
            <div className="bg-[#071728] border border-[#42e4ff]/20 rounded-xl p-4 shadow-md">
              <div className="text-[10px] font-mono uppercase text-[#85b6d3] tracking-wider mb-1">
                Profile Information
              </div>
              <div className="text-[16px] font-bold text-white truncate">{employee.name}</div>
              <div className="text-[11px] font-mono text-[#42e4ff] mt-0.5">
                {employee.department} • {employee.id}
              </div>
            </div>

            <div className="bg-[#071728] border border-[#42e4ff]/20 rounded-xl p-4 shadow-md">
              <div className="text-[10px] font-mono uppercase text-[#85b6d3] tracking-wider mb-1">
                Password Security
              </div>
              <div
                className={`text-[16px] font-bold ${
                  isAtRisk ? 'text-[#ff4d6d]' : 'text-[#00f090]'
                }`}
              >
                {employee.securityStatus}
              </div>
              <div className="text-[11px] text-[#85b6d3] mt-0.5 font-mono">
                Entropy: {employee.passwordStrength}
              </div>
            </div>

            <div className="bg-[#071728] border border-[#42e4ff]/20 rounded-xl p-4 shadow-md">
              <div className="text-[10px] font-mono uppercase text-[#85b6d3] tracking-wider mb-1">
                Document Status
              </div>
              <div className="text-[16px] font-bold text-white font-mono">
                {employee.documents.length} Files
              </div>
              <div className="text-[11px] text-emerald-400 mt-0.5 font-mono">
                Auto-redaction active
              </div>
            </div>
          </div>

          {/* Section 1: My Personal Details (With Edit Mode) */}
          <div className="bg-[#071728] border border-[#42e4ff]/20 rounded-xl p-5 shadow-lg">
            <div className="flex items-center justify-between border-b border-[#42e4ff]/15 pb-3 mb-4">
              <div className="flex items-center gap-2">
                <User size={16} className="text-[#42e4ff]" />
                <h3 className="text-[15px] font-bold text-white tracking-wide">
                  My Personal Details
                </h3>
              </div>
              <button
                onClick={() => setIsEditing(p => !p)}
                className="px-3 py-1 rounded bg-[#42e4ff]/10 hover:bg-[#42e4ff]/20 border border-[#42e4ff]/30 text-[#42e4ff] text-[11px] font-mono font-bold flex items-center gap-1.5 transition-all"
                type="button"
              >
                <Edit3 size={12} />
                <span>{isEditing ? 'Cancel' : 'Edit Profile'}</span>
              </button>
            </div>

            {!isEditing ? (
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-[12px] font-mono">
                <div>
                  <div className="text-[10px] uppercase text-[#85b6d3] mb-1">Full Name</div>
                  <div className="text-white font-bold">{employee.name}</div>
                </div>
                <div>
                  <div className="text-[10px] uppercase text-[#85b6d3] mb-1">Employee ID</div>
                  <div className="text-[#42e4ff] font-bold">{employee.id}</div>
                </div>
                <div>
                  <div className="text-[10px] uppercase text-[#85b6d3] mb-1">Date of Birth</div>
                  <div className="text-white">{employee.dob}</div>
                </div>
                <div>
                  <div className="text-[10px] uppercase text-[#85b6d3] mb-1">City</div>
                  <div className="text-white">{employee.city}</div>
                </div>
                <div>
                  <div className="text-[10px] uppercase text-[#85b6d3] mb-1">Department</div>
                  <div className="text-white">{employee.department}</div>
                </div>
                <div>
                  <div className="text-[10px] uppercase text-[#85b6d3] mb-1">Designation</div>
                  <div className="text-white">{employee.designation}</div>
                </div>
                <div>
                  <div className="text-[10px] uppercase text-[#85b6d3] mb-1">Pet</div>
                  <div className="text-amber-300 font-bold">{employee.pet}</div>
                </div>
                <div>
                  <div className="text-[10px] uppercase text-[#85b6d3] mb-1">Hobby</div>
                  <div className="text-white">{employee.hobby}</div>
                </div>
              </div>
            ) : (
              <form onSubmit={handleSaveProfile} className="flex flex-col gap-3 font-mono text-[12px]">
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-[10px] uppercase text-[#85b6d3] mb-1">City</label>
                    <input
                      type="text"
                      value={city}
                      onChange={e => setCity(e.target.value)}
                      className="w-full bg-[#030a15]/80 border border-[#42e4ff]/25 rounded px-2.5 py-1.5 text-white"
                    />
                  </div>
                  <div>
                    <label className="block text-[10px] uppercase text-[#85b6d3] mb-1">Department</label>
                    <input
                      type="text"
                      value={department}
                      onChange={e => setDepartment(e.target.value)}
                      className="w-full bg-[#030a15]/80 border border-[#42e4ff]/25 rounded px-2.5 py-1.5 text-white"
                    />
                  </div>
                  <div>
                    <label className="block text-[10px] uppercase text-[#85b6d3] mb-1">Pet</label>
                    <input
                      type="text"
                      value={pet}
                      onChange={e => setPet(e.target.value)}
                      className="w-full bg-[#030a15]/80 border border-[#42e4ff]/25 rounded px-2.5 py-1.5 text-white"
                    />
                  </div>
                  <div>
                    <label className="block text-[10px] uppercase text-[#85b6d3] mb-1">Hobby</label>
                    <input
                      type="text"
                      value={hobby}
                      onChange={e => setHobby(e.target.value)}
                      className="w-full bg-[#030a15]/80 border border-[#42e4ff]/25 rounded px-2.5 py-1.5 text-white"
                    />
                  </div>
                </div>
                <div className="flex items-center gap-2 pt-2">
                  <button
                    type="submit"
                    className="px-4 py-1.5 rounded bg-[#42e4ff] text-black font-bold text-[11px] uppercase tracking-wider"
                  >
                    Save Changes
                  </button>
                  <button
                    type="button"
                    onClick={() => setIsEditing(false)}
                    className="px-3 py-1.5 rounded bg-slate-800 text-slate-300 text-[11px]"
                  >
                    Cancel
                  </button>
                </div>
              </form>
            )}
          </div>

          {/* Section 2: My Documents */}
          <div className="bg-[#071728] border border-[#42e4ff]/20 rounded-xl p-5 shadow-lg">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#42e4ff]/15 pb-4 mb-4">
              <div>
                <h3 className="text-[15px] font-bold text-white flex items-center gap-2">
                  <FileText size={16} className="text-[#42e4ff]" />
                  <span>My Documents</span>
                </h3>
                <div className="text-[11px] text-[#85b6d3] mt-0.5">
                  Upload and manage your official and personal workplace records
                </div>
              </div>

              <button
                onClick={onOpenUploadModal}
                className="px-3.5 py-1.5 rounded-md bg-gradient-to-r from-[#168fff] to-[#42e4ff] text-[#030a15] font-extrabold font-mono text-[11px] uppercase tracking-wider flex items-center gap-1.5 shadow-[0_0_15px_rgba(66,228,255,0.3)] hover:shadow-[0_0_25px_#42e4ff] transition-all cursor-pointer active:scale-95"
                type="button"
              >
                <UploadCloud size={14} />
                <span>+ ADD A DOCUMENT</span>
              </button>
            </div>

            <div className="flex flex-col gap-2.5">
              {employee.documents.length === 0 ? (
                <div className="py-6 text-center text-slate-500 font-mono text-[11.5px] italic">
                  No documents uploaded yet. Click &quot;+ ADD A DOCUMENT&quot; to upload official records.
                </div>
              ) : (
                employee.documents.map((doc, idx) => (
                  <div
                    key={idx}
                    className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 p-3 rounded-lg bg-[#030a15]/60 border border-[#42e4ff]/15 hover:border-[#42e4ff]/40 transition-colors font-mono text-[11px]"
                  >
                    <div className="flex items-center gap-3">
                      <div className="w-8 h-8 rounded-md bg-[#42e4ff]/10 border border-[#42e4ff]/25 flex items-center justify-center text-[#42e4ff] shrink-0">
                        <FileText size={16} />
                      </div>
                      <div>
                        <div className="text-[12.5px] font-bold text-white">{doc.name}</div>
                        <div className="text-[10px] text-[#85b6d3]">
                          Uploaded: {doc.date} | Format: <strong className="text-cyan-300">{doc.type}</strong> | Scan:{' '}
                          <span className="text-emerald-400">{doc.scan}</span>
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center gap-2">
                      {onOpenDocPopout && (
                        <button
                          onClick={() => onOpenDocPopout(doc)}
                          className="px-2.5 py-1 rounded bg-[#42e4ff]/15 hover:bg-[#42e4ff]/30 border border-[#42e4ff]/40 text-[#42e4ff] text-[10.5px] font-bold transition-all flex items-center gap-1 cursor-pointer"
                          type="button"
                          title="Pop-out document risk scanner inspection"
                        >
                          <ShieldAlert size={11} className="text-[#42e4ff]" />
                          <span>Pop-Out Risk Check</span>
                        </button>
                      )}
                      <button
                        onClick={() => onOpenRedactModal(doc.name, doc.type)}
                        className="px-2.5 py-1 rounded bg-[#0b213a] hover:bg-[#123052] border border-[#42e4ff]/30 text-white text-[10.5px] font-bold transition-all flex items-center gap-1"
                        type="button"
                      >
                        <span>View Redacted</span>
                        <ExternalLink size={10} />
                      </button>
                      <button
                        onClick={() => onDeleteDocument(idx)}
                        className="px-2 py-1 rounded bg-rose-950/40 hover:bg-rose-900/60 border border-rose-500/30 text-rose-300 hover:text-white text-[10.5px] transition-colors"
                        title="Delete document"
                        type="button"
                      >
                        <Trash2 size={12} />
                      </button>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>

          {/* Section 3: My Security Analysis */}
          <div className="bg-[#071728] border border-[#42e4ff]/20 rounded-xl p-5 shadow-lg">
            <div className="flex items-center justify-between border-b border-[#42e4ff]/15 pb-3 mb-4">
              <div className="flex items-center gap-2">
                <ShieldCheck size={16} className="text-[#42e4ff]" />
                <h3 className="text-[15px] font-bold text-white tracking-wide">
                  My Security Analysis
                </h3>
              </div>
              <span className="text-[10px] font-mono text-emerald-400 bg-emerald-950/60 border border-emerald-500/40 px-2.5 py-0.5 rounded">
                Verified Compliance
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-[12px] font-mono">
              <div>
                <div className="text-[10px] uppercase text-[#85b6d3] mb-1">Password Strength</div>
                <div className="text-emerald-300 font-bold">{employee.passwordStrength}</div>
              </div>
              <div>
                <div className="text-[10px] uppercase text-[#85b6d3] mb-1">Account Risk Status</div>
                <div className="text-[#42e4ff] font-bold">{employee.credentialRisk}</div>
              </div>
              <div className="sm:col-span-2">
                <div className="text-[10px] uppercase text-[#85b6d3] mb-1">OSINT Assessment</div>
                <div className="text-slate-300 text-[11px] bg-[#030a15]/60 p-2.5 rounded border border-slate-800">
                  {employee.osintCorrelation}
                </div>
              </div>
            </div>
          </div>
        </section>
      </div>
    </div>
  )
}
