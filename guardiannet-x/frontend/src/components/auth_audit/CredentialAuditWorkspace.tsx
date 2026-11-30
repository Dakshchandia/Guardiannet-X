/**
 * GuardianNet X — Credential Audit Workspace
 * Top-level component switching between Manager Console and Employee Portal.
 */
import { useState } from 'react'
import { ShieldAlert, User } from 'lucide-react'
import ManagerAuditDashboard from './ManagerAuditDashboard'
import EmployeeProfilePortal from './EmployeeProfilePortal'

type View = 'manager' | 'employee'

interface CredentialAuditWorkspaceProps {
  onNavigateToTopology?: (targetNodeId?: string) => void
}

export default function CredentialAuditWorkspace({ onNavigateToTopology }: CredentialAuditWorkspaceProps = {}) {
  const [view, setView] = useState<View>('manager')

  return (
    <div className="flex flex-col h-full overflow-hidden bg-canvas">
      {/* Sub-nav */}
      <div className="flex items-center gap-0 border-b border-border bg-card shrink-0">
        {([
          { id: 'manager',  label: 'Manager Audit Console',         icon: <ShieldAlert size={13} /> },
          { id: 'employee', label: 'Employee Profile & Self-Service', icon: <User size={13} /> },
        ] as { id: View; label: string; icon: React.ReactNode }[]).map(tab => (
          <button
            key={tab.id}
            onClick={() => setView(tab.id)}
            className={`flex items-center gap-2 px-5 py-2.5 text-xs font-bold uppercase tracking-wider border-r border-border transition-colors ${
              view === tab.id ? 'text-cyan bg-cyan/5' : 'text-subtext hover:text-white hover:bg-muted/20'
            }`}
          >
            <span className={view === tab.id ? 'text-cyan' : 'text-subtext'}>{tab.icon}</span>
            {tab.label}
          </button>
        ))}

        <div className="ml-auto px-4 text-[10px] text-subtext">
          GuardianNet X · Credential Audit Module
        </div>
      </div>

      {/* Content */}
      <div className="flex-1 overflow-hidden">
        {view === 'manager'  && <ManagerAuditDashboard onNavigateToTopology={onNavigateToTopology} />}
        {view === 'employee' && <EmployeeProfilePortal />}
      </div>
    </div>
  )
}
