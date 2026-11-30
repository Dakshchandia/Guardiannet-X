import React from 'react'
import { X, ShieldAlert, FileText, CheckCircle2 } from 'lucide-react'

interface Props {
  isOpen: boolean
  docName: string
  docType: 'PDF' | 'XLSX' | 'CSV' | 'ENV'
  onClose: () => void
}

export const DocumentRedactModal: React.FC<Props> = ({
  isOpen,
  docName,
  docType,
  onClose,
}) => {
  if (!isOpen) return null

  return (
    <div className="fixed inset-0 bg-[#020711]/85 backdrop-blur-md z-50 flex items-center justify-center p-4">
      <div className="bg-[#071728] border border-[#42e4ff]/30 rounded-xl max-w-[620px] w-full shadow-[0_20px_50px_rgba(0,0,0,0.8)] overflow-hidden animate-fadeIn">
        {/* Modal Header */}
        <div className="px-5 py-4 bg-[#030a15]/80 border-b border-[#42e4ff]/20 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <FileText size={16} className="text-[#42e4ff]" />
            <h4 className="text-[14px] font-bold text-white font-mono">
              Redacted Preview: {docName}
            </h4>
          </div>
          <button
            onClick={onClose}
            className="text-[#85b6d3] hover:text-white p-1 rounded hover:bg-[#0b213a] transition-colors"
            type="button"
          >
            <X size={16} />
          </button>
        </div>

        {/* Modal Body */}
        <div className="p-5">
          <div className="flex items-center gap-2 text-[11px] font-mono text-[#85b6d3] mb-3">
            <ShieldAlert size={14} className="text-[#ffb020]" />
            <span>GUARDIANNET X AUTOMATED SECURITY PREVIEW — SENSITIVE DATA MASKED</span>
          </div>

          <div className="bg-[#020711] border border-[#42e4ff]/20 rounded-md p-4 font-mono text-[12px] leading-relaxed text-[#a5d5f2] overflow-x-auto select-none">
            {docType === 'ENV' ? (
              <div className="space-y-1">
                <div className="text-slate-500"># GuardianNet X Redacted Security Stream</div>
                <div>DATABASE_HOST=&quot;prod-db.novacorp.internal&quot;</div>
                <div>DATABASE_USER=&quot;svc_backend&quot;</div>
                <div className="flex items-center gap-1">
                  <span>DATABASE_KEY=</span>
                  <span className="bg-[#ff4d6d] text-white px-1.5 py-0.2 rounded text-[10px] font-bold tracking-wider">
                    [REDACTED: 256-BIT SECRET]
                  </span>
                </div>
                <div className="flex items-center gap-1">
                  <span>API_SECRET=</span>
                  <span className="bg-[#ff4d6d] text-white px-1.5 py-0.2 rounded text-[10px] font-bold tracking-wider">
                    [REDACTED: HMAC-SHA256]
                  </span>
                </div>
                <div className="flex items-center gap-1">
                  <span>JWT_ENCRYPTION_KEY=</span>
                  <span className="bg-[#ff4d6d] text-white px-1.5 py-0.2 rounded text-[10px] font-bold tracking-wider">
                    [REDACTED]
                  </span>
                </div>
                <div>DEBUG_MODE=&quot;false&quot;</div>
              </div>
            ) : docType === 'PDF' || docType === 'XLSX' ? (
              <div className="space-y-1.5">
                <div className="text-slate-500 text-[11px]">=================== NOVACORP CONFIDENTIAL ===================</div>
                <div>Document: <strong className="text-white">{docName}</strong></div>
                <div>Classification: <span className="text-[#ffb020]">Sensitive Corporate Operations</span></div>
                <div className="flex items-center gap-2">
                  <span>Account Holder:</span>
                  <span className="bg-[#ff4d6d] text-white px-1.5 py-0.2 rounded text-[10px] font-bold">
                    [MASKED PII]
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <span>PAN / Tax Identifier:</span>
                  <span className="bg-[#ff4d6d] text-white px-1.5 py-0.2 rounded text-[10px] font-bold">
                    [REDACTED]
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <span>Primary IBAN / Routing:</span>
                  <span className="bg-[#ff4d6d] text-white px-1.5 py-0.2 rounded text-[10px] font-bold">
                    •••• •••• •••• 9012
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <span>Monthly Net Allocation:</span>
                  <span className="bg-[#ff4d6d] text-white px-1.5 py-0.2 rounded text-[10px] font-bold">
                    [SALARY REDACTED]
                  </span>
                </div>
                <div className="text-emerald-400 text-[11px] pt-1 flex items-center gap-1">
                  <CheckCircle2 size={12} />
                  <span>Audit Checksum: 0x8F92A1... [PASSED SECURITY MASKING]</span>
                </div>
              </div>
            ) : (
              <div className="space-y-1 text-[11px]">
                <div className="text-slate-500">timestamp,record_id,operator_id,hash</div>
                <div>2024-11-01T04:22:11,REC-001,NOVA-052,<span className="bg-[#ff4d6d] text-white px-1 rounded text-[9px] font-bold">[MASKED]</span></div>
                <div>2024-11-01T04:22:19,REC-002,NOVA-052,<span className="bg-[#ff4d6d] text-white px-1 rounded text-[9px] font-bold">[MASKED]</span></div>
                <div>2024-11-01T04:22:25,REC-003,NOVA-052,<span className="bg-[#ff4d6d] text-white px-1 rounded text-[9px] font-bold">[MASKED]</span></div>
              </div>
            )}
          </div>

          {/* Modal Footer */}
          <div className="mt-5 flex items-center justify-end">
            <button
              onClick={onClose}
              className="px-4 py-1.5 rounded-md bg-[#42e4ff]/10 border border-[#42e4ff]/30 text-white hover:bg-[#42e4ff]/20 font-mono text-[12px] font-semibold transition-colors"
              type="button"
            >
              Close Preview
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}
