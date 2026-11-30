import React, { useState, useRef } from 'react'
import {
  X,
  UploadCloud,
  FileText,
  FileCheck,
  CheckCircle2,
  FolderOpen,
  Sparkles,
  Shield,
  RefreshCw,
} from 'lucide-react'

interface Props {
  isOpen: boolean
  onClose: () => void
  onUpload: (doc: {
    name: string
    type: 'PDF' | 'XLSX' | 'CSV' | 'ENV'
    sensitivity: string
    file?: File | null
  }) => void
}

const SAMPLE_PRESETS: Array<{
  name: string
  type: 'PDF' | 'XLSX' | 'CSV' | 'ENV'
  sensitivity: string
}> = [
  {
    name: 'ICICI_Oct2024_Statement.pdf',
    type: 'PDF',
    sensitivity: 'High (PII & Financial)',
  },
  {
    name: 'q4_executive_payroll.xlsx',
    type: 'XLSX',
    sensitivity: 'High (Salary Data)',
  },
  {
    name: 'novacorp_staging_credentials.env',
    type: 'ENV',
    sensitivity: 'Critical (Environment Secrets)',
  },
  {
    name: 'internal_security_audit_logs.csv',
    type: 'CSV',
    sensitivity: 'Internal Operations',
  },
]

export const DocumentUploadModal: React.FC<Props> = ({
  isOpen,
  onClose,
  onUpload,
}) => {
  const [docName, setDocName] = useState('')
  const [docType, setDocType] = useState<'PDF' | 'XLSX' | 'CSV' | 'ENV'>('PDF')
  const [docSens, setDocSens] = useState('High (PII & Financial)')
  const [selectedFile, setSelectedFile] = useState<File | null>(null)
  const [isDragging, setIsDragging] = useState(false)
  const [isScanning, setIsScanning] = useState(false)

  const fileInputRef = useRef<HTMLInputElement>(null)

  if (!isOpen) return null

  const handleSelectPreset = (preset: typeof SAMPLE_PRESETS[0]) => {
    setDocName(preset.name)
    setDocType(preset.type)
    setDocSens(preset.sensitivity)
    setSelectedFile(null)
  }

  const handleFile = (file: File) => {
    setSelectedFile(file)
    setDocName(file.name)

    const ext = file.name.split('.').pop()?.toLowerCase() || ''
    if (ext === 'pdf') {
      setDocType('PDF')
      setDocSens('High (PII & Financial)')
    } else if (ext === 'xlsx' || ext === 'xls') {
      setDocType('XLSX')
      setDocSens('High (Salary Data)')
    } else if (ext === 'csv') {
      setDocType('CSV')
      setDocSens('Internal Operations')
    } else if (ext === 'env' || ext === 'json' || ext === 'txt' || ext === 'key') {
      setDocType('ENV')
      setDocSens('Critical (Environment Secrets)')
    }
  }

  const handleFileInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (file) {
      handleFile(file)
    }
  }

  const handleDragOver = (e: React.DragEvent) => {
    e.preventDefault()
    e.stopPropagation()
    setIsDragging(true)
  }

  const handleDragLeave = (e: React.DragEvent) => {
    e.preventDefault()
    e.stopPropagation()
    setIsDragging(false)
  }

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault()
    e.stopPropagation()
    setIsDragging(false)
    const file = e.dataTransfer.files?.[0]
    if (file) {
      handleFile(file)
    }
  }

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    if (!docName.trim()) return

    setIsScanning(true)
    setTimeout(() => {
      onUpload({
        name: docName.trim(),
        type: docType,
        sensitivity: docSens,
        file: selectedFile,
      })
      setIsScanning(false)
      setDocName('')
      setSelectedFile(null)
      onClose()
    }, 600)
  }

  const formatFileSize = (bytes: number) => {
    if (bytes < 1024) return `${bytes} B`
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
  }

  return (
    <div className="fixed inset-0 bg-[#020711]/85 backdrop-blur-md z-50 flex items-center justify-center p-4">
      {/* Hidden Native File Input */}
      <input
        ref={fileInputRef}
        type="file"
        className="hidden"
        accept=".pdf,.xlsx,.xls,.csv,.env,.json,.txt,.doc,.docx"
        onChange={handleFileInputChange}
      />

      <div className="bg-[#071728] border border-[#42e4ff]/30 rounded-xl max-w-[560px] w-full shadow-[0_20px_50px_rgba(0,0,0,0.85)] overflow-hidden animate-fadeIn">
        {/* Header */}
        <div className="px-5 py-4 bg-[#030a15]/90 border-b border-[#42e4ff]/20 flex items-center justify-between">
          <h4 className="text-[14px] font-bold text-white font-mono flex items-center gap-2">
            <div className="w-6 h-6 rounded bg-[#42e4ff]/15 border border-[#42e4ff]/40 flex items-center justify-center text-[#42e4ff]">
              <UploadCloud size={14} />
            </div>
            <span>Upload Confidential Document</span>
          </h4>
          <button
            onClick={onClose}
            className="text-[#85b6d3] hover:text-white p-1 rounded hover:bg-[#0b213a] transition-colors"
            type="button"
          >
            <X size={16} />
          </button>
        </div>

        {/* Body Form */}
        <form onSubmit={handleSubmit} className="p-5 flex flex-col gap-4">
          {/* ── 1. Interactive Tap/Click Dropzone ─────────────────────── */}
          <div
            onClick={() => fileInputRef.current?.click()}
            onDragOver={handleDragOver}
            onDragLeave={handleDragLeave}
            onDrop={handleDrop}
            className={`border-2 border-dashed rounded-xl p-5 text-center cursor-pointer transition-all relative ${
              isDragging
                ? 'border-[#42e4ff] bg-[#42e4ff]/15 shadow-[0_0_20px_rgba(66,228,255,0.3)] scale-[1.01]'
                : selectedFile
                ? 'border-[#00f090]/50 bg-[#00f090]/10 hover:border-[#00f090]'
                : 'border-[#42e4ff]/30 bg-[#030a15]/60 hover:border-[#42e4ff]/70 hover:bg-[#030a15]/90'
            }`}
          >
            {selectedFile ? (
              <div className="flex items-center justify-between gap-3 text-left">
                <div className="flex items-center gap-3">
                  <div className="w-10 h-10 rounded-lg bg-[#00f090]/20 border border-[#00f090]/40 flex items-center justify-center text-[#00f090] shrink-0">
                    <FileCheck size={20} />
                  </div>
                  <div>
                    <div className="text-[13px] font-bold text-white font-mono truncate max-w-[320px]">
                      {selectedFile.name}
                    </div>
                    <div className="text-[11px] font-mono text-[#85b6d3] flex items-center gap-2 mt-0.5">
                      <span>{formatFileSize(selectedFile.size)}</span>
                      <span>&bull;</span>
                      <span className="text-[#00f090] font-semibold flex items-center gap-1">
                        <CheckCircle2 size={11} /> Ready to Scan
                      </span>
                    </div>
                  </div>
                </div>

                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation()
                    fileInputRef.current?.click()
                  }}
                  className="px-2.5 py-1 rounded bg-[#42e4ff]/15 hover:bg-[#42e4ff]/25 border border-[#42e4ff]/35 text-[#42e4ff] font-mono text-[10.5px] font-bold shrink-0 transition-all"
                >
                  Change File
                </button>
              </div>
            ) : (
              <div className="flex flex-col items-center gap-2 select-none">
                <div className="w-12 h-12 rounded-full bg-[#42e4ff]/10 border border-[#42e4ff]/30 flex items-center justify-center text-[#42e4ff] shadow-[0_0_15px_rgba(66,228,255,0.2)]">
                  <UploadCloud size={24} />
                </div>
                <div>
                  <div className="text-[13px] text-white font-bold tracking-wide">
                    Click / Tap to Select a File from Your Device
                  </div>
                  <div className="text-[11px] text-[#85b6d3] mt-0.5 font-mono">
                    or drag and drop your confidential file here
                  </div>
                </div>

                <div className="mt-1 flex items-center gap-2">
                  <span className="px-3 py-1 rounded bg-[#42e4ff]/20 border border-[#42e4ff]/40 text-[#42e4ff] font-mono text-[11px] font-bold flex items-center gap-1.5 shadow-[0_0_10px_rgba(66,228,255,0.2)]">
                    <FolderOpen size={13} />
                    <span>Browse Files</span>
                  </span>
                  <span className="text-[10px] font-mono text-[#85b6d3]">
                    PDF, XLSX, CSV, ENV (Max 2MB)
                  </span>
                </div>
              </div>
            )}
          </div>

          {/* ── 2. One-Click Sample Presets ──────────────────────────── */}
          <div className="bg-[#030a15]/60 border border-[#42e4ff]/15 rounded-lg p-3">
            <div className="text-[10px] font-mono uppercase text-[#85b6d3] font-bold tracking-wider mb-2 flex items-center gap-1.5">
              <Sparkles size={11} className="text-[#42e4ff]" />
              <span>Or Choose a Sample Confidential Preset</span>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {SAMPLE_PRESETS.map(p => (
                <button
                  key={p.name}
                  type="button"
                  onClick={() => handleSelectPreset(p)}
                  className={`px-2.5 py-1 rounded text-[11px] font-mono transition-all border text-left flex items-center gap-1.5 ${
                    docName === p.name
                      ? 'bg-[#42e4ff]/20 border-[#42e4ff] text-white font-bold shadow-[0_0_8px_rgba(66,228,255,0.3)]'
                      : 'bg-[#071728] border-slate-800 text-[#85b6d3] hover:text-white hover:border-[#42e4ff]/40'
                  }`}
                >
                  <FileText size={11} className="text-[#42e4ff]" />
                  <span>{p.name}</span>
                </button>
              ))}
            </div>
          </div>

          {/* ── 3. Document Name & Properties ────────────────────────── */}
          <div>
            <label className="block text-[11px] font-mono uppercase text-[#85b6d3] font-bold mb-1.5 tracking-wider">
              Document Name
            </label>
            <input
              type="text"
              value={docName}
              onChange={e => setDocName(e.target.value)}
              placeholder="e.g. tax_return_2024.pdf, .env.staging, bank_stmt.pdf"
              required
              className="w-full bg-[#030a15]/80 border border-[#42e4ff]/25 rounded-md px-3 py-2 text-[13px] text-white focus:outline-none focus:border-[#42e4ff] focus:ring-1 focus:ring-[#42e4ff]/40 font-mono transition-all"
            />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-[11px] font-mono uppercase text-[#85b6d3] font-bold mb-1.5 tracking-wider">
                File Type
              </label>
              <select
                value={docType}
                onChange={e => setDocType(e.target.value as any)}
                className="w-full bg-[#030a15]/80 border border-[#42e4ff]/25 rounded-md px-3 py-2 text-[12px] text-white focus:outline-none focus:border-[#42e4ff] font-mono"
              >
                <option value="PDF">PDF (Document / Statement)</option>
                <option value="XLSX">XLSX (Payroll / Spreadsheets)</option>
                <option value="CSV">CSV (Tabular Logs)</option>
                <option value="ENV">ENV (Configuration Secrets)</option>
              </select>
            </div>

            <div>
              <label className="block text-[11px] font-mono uppercase text-[#85b6d3] font-bold mb-1.5 tracking-wider">
                Sensitivity Level
              </label>
              <select
                value={docSens}
                onChange={e => setDocSens(e.target.value)}
                className="w-full bg-[#030a15]/80 border border-[#42e4ff]/25 rounded-md px-3 py-2 text-[12px] text-white focus:outline-none focus:border-[#42e4ff] font-mono"
              >
                <option value="High (PII & Financial)">High (PII &amp; Financial)</option>
                <option value="Critical (Environment Secrets)">Critical (Secrets)</option>
                <option value="High (Salary Data)">High (Salary Data)</option>
                <option value="Internal Operations">Internal Operations</option>
              </select>
            </div>
          </div>

          {/* Protocol Notice */}
          <div className="p-2.5 rounded bg-[#030a15]/70 border border-[#42e4ff]/15 flex items-center gap-2 text-[10.5px] font-mono text-[#85b6d3]">
            <Shield size={13} className="text-[#00f090] shrink-0" />
            <span>
              <strong className="text-white">Protocol 13 Auto-Redaction:</strong> Uploaded documents undergo automated PII masking before storage.
            </span>
          </div>

          {/* Footer Actions */}
          <div className="flex items-center justify-end gap-2.5 pt-1">
            <button
              type="button"
              onClick={onClose}
              disabled={isScanning}
              className="px-4 py-2 rounded-md bg-[#42e4ff]/10 border border-[#42e4ff]/25 text-slate-300 hover:text-white font-mono text-[11px] transition-colors"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={isScanning || !docName.trim()}
              className="px-5 py-2 rounded-md bg-gradient-to-r from-[#168fff] to-[#42e4ff] text-[#030a15] font-extrabold font-mono text-[11px] uppercase tracking-wider shadow-[0_0_15px_rgba(66,228,255,0.4)] hover:shadow-[0_0_25px_#42e4ff] transition-all cursor-pointer disabled:opacity-50 flex items-center gap-2"
            >
              {isScanning ? (
                <>
                  <RefreshCw size={13} className="animate-spin text-[#030a15]" />
                  <span>Scanning &amp; Redacting...</span>
                </>
              ) : (
                <span>Upload &amp; Scan</span>
              )}
            </button>
          </div>
        </form>
      </div>
    </div>
  )
}
