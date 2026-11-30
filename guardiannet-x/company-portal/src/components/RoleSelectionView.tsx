import React from 'react'
import { Users, User, ArrowRight } from 'lucide-react'

interface Props {
  onSelectRole: (role: 'manager' | 'employee') => void
}

export const RoleSelectionView: React.FC<Props> = ({ onSelectRole }) => {
  return (
    <div className="max-w-[960px] mx-auto py-10 px-4 flex flex-col items-center">
      {/* Hero Title */}
      <div className="text-center mb-12 max-w-[680px]">
        <h1 className="text-[30px] sm:text-[34px] font-extrabold tracking-[3px] text-white uppercase mb-2 drop-shadow-[0_0_16px_rgba(66,228,255,0.3)]">
          SELECT YOUR ROLE
        </h1>
        <p className="text-[#85b6d3] text-[15px] tracking-[0.5px]">
          Choose how you want to access the GUARDIANNET X security portal.
        </p>
      </div>

      {/* Role Cards Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-8 w-full max-w-[880px]">
        {/* Card 1: Manager */}
        <div className="relative group bg-gradient-to-b from-[#071728]/90 to-[#0b213a]/80 border border-[#42e4ff]/20 hover:border-[#42e4ff] rounded-xl p-8 flex flex-col items-center text-center shadow-[0_12px_36px_rgba(0,0,0,0.5)] hover:shadow-[0_20px_48px_rgba(66,228,255,0.2)] hover:-translate-y-1 transition-all duration-300 overflow-hidden">
          {/* Top highlight bar */}
          <div className="absolute top-0 left-0 right-0 h-[2px] bg-gradient-to-r from-transparent via-[#42e4ff] to-transparent opacity-0 group-hover:opacity-100 transition-opacity" />

          {/* Badge */}
          <span className="text-[10px] font-mono font-bold tracking-widest text-[#42e4ff] bg-[#168fff]/15 border border-[#168fff]/35 px-3 py-1 rounded-full mb-5 uppercase">
            OPERATIONAL CONTROLLER
          </span>

          {/* Icon Box */}
          <div className="w-[76px] h-[76px] rounded-2xl bg-[#42e4ff]/10 border border-[#42e4ff]/25 flex items-center justify-center text-[#42e4ff] shadow-[0_0_20px_rgba(66,228,255,0.2)] mb-6 group-hover:scale-105 transition-transform">
            <Users size={34} />
          </div>

          <h2 className="text-[22px] font-bold tracking-wide text-white mb-3">Manager</h2>
          <p className="text-[#85b6d3] text-[14px] leading-relaxed mb-7 flex-1">
            Monitor employees, inspect risk scores and weak credential leaks, and review uploaded confidential documents across departments.
          </p>

          <button
            onClick={() => onSelectRole('manager')}
            className="w-full py-3 px-6 rounded-md bg-gradient-to-r from-[#168fff] to-[#42e4ff] hover:from-[#42e4ff] hover:to-[#168fff] text-[#030a15] font-extrabold text-[13px] tracking-wider uppercase flex items-center justify-center gap-2 shadow-[0_0_20px_rgba(66,228,255,0.3)] hover:shadow-[0_0_30px_#42e4ff] transition-all cursor-pointer active:scale-95"
            type="button"
          >
            <span>Continue as Manager</span>
            <ArrowRight size={14} />
          </button>
        </div>

        {/* Card 2: Employee */}
        <div className="relative group bg-gradient-to-b from-[#071728]/90 to-[#0b213a]/80 border border-[#42e4ff]/20 hover:border-[#42e4ff] rounded-xl p-8 flex flex-col items-center text-center shadow-[0_12px_36px_rgba(0,0,0,0.5)] hover:shadow-[0_20px_48px_rgba(66,228,255,0.2)] hover:-translate-y-1 transition-all duration-300 overflow-hidden">
          {/* Top highlight bar */}
          <div className="absolute top-0 left-0 right-0 h-[2px] bg-gradient-to-r from-transparent via-[#42e4ff] to-transparent opacity-0 group-hover:opacity-100 transition-opacity" />

          {/* Badge */}
          <span className="text-[10px] font-mono font-bold tracking-widest text-[#42e4ff] bg-[#168fff]/15 border border-[#168fff]/35 px-3 py-1 rounded-full mb-5 uppercase">
            MEMBER PORTAL
          </span>

          {/* Icon Box */}
          <div className="w-[76px] h-[76px] rounded-2xl bg-[#42e4ff]/10 border border-[#42e4ff]/25 flex items-center justify-center text-[#42e4ff] shadow-[0_0_20px_rgba(66,228,255,0.2)] mb-6 group-hover:scale-105 transition-transform">
            <User size={34} />
          </div>

          <h2 className="text-[22px] font-bold tracking-wide text-white mb-3">Employee</h2>
          <p className="text-[#85b6d3] text-[14px] leading-relaxed mb-7 flex-1">
            Access your personal employee profile, test credential security with password entropy scores, and manage confidential document uploads.
          </p>

          <button
            onClick={() => onSelectRole('employee')}
            className="w-full py-3 px-6 rounded-md bg-gradient-to-r from-[#168fff] to-[#42e4ff] hover:from-[#42e4ff] hover:to-[#168fff] text-[#030a15] font-extrabold text-[13px] tracking-wider uppercase flex items-center justify-center gap-2 shadow-[0_0_20px_rgba(66,228,255,0.3)] hover:shadow-[0_0_30px_#42e4ff] transition-all cursor-pointer active:scale-95"
            type="button"
          >
            <span>Continue as Employee</span>
            <ArrowRight size={14} />
          </button>
        </div>
      </div>
    </div>
  )
}
