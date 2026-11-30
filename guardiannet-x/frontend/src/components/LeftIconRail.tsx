import type { ReactNode } from 'react'

export type NavItemKey =
  | 'war-room'
  | 'credentials'
  | 'documents'
  | 'topology'
  | 'ai-analyst'

interface Props {
  activeItem: NavItemKey
  onSelect: (item: NavItemKey) => void
  crackedCount?: number
  exposedDocsCount?: number
  onNavigateHome?: () => void
}

export default function LeftIconRail({
  activeItem,
  onSelect,
  crackedCount = 0,
  exposedDocsCount = 0,
  onNavigateHome,
}: Props) {
  const items: Array<{
    key: NavItemKey
    label: string
    icon: string
    badge?: number
  }> = [
    {
      key: 'war-room',
      label: 'War Room Command',
      icon: 'terminal',
    },
    {
      key: 'credentials',
      label: 'Credential Audit',
      icon: 'badge',
      badge: crackedCount,
    },
    {
      key: 'documents',
      label: 'Document Exposure',
      icon: 'folder_open',
      badge: exposedDocsCount,
    },
    {
      key: 'topology',
      label: 'Attack Path Graph',
      icon: 'account_tree',
    },
    {
      key: 'ai-analyst',
      label: 'Gemini AI Triage',
      icon: 'neurology',
    },
  ]

  return (
    <aside className="fixed left-0 top-[54px] bottom-0 w-14 hover:w-56 transition-all duration-200 group z-40 bg-[#060c1a]/95 border-r border-slate-800/80 flex flex-col justify-between py-3 backdrop-blur-md select-none overflow-hidden">
      <nav className="flex flex-col gap-1 w-full px-1.5">
        {onNavigateHome && (
          <button
            onClick={onNavigateHome}
            className="flex items-center h-9 px-2 mb-1.5 rounded bg-cyan-950/40 border border-cyan-500/30 text-cyan-300 hover:text-white hover:bg-cyan-900/60 transition-all text-left relative"
            title="Return to Opening Page (/)"
            type="button"
          >
            <span className="material-symbols-outlined text-[18px] shrink-0 text-cyan-400">
              home
            </span>
            <span className="ml-3 font-mono text-[11px] font-bold whitespace-nowrap opacity-0 group-hover:opacity-100 transition-opacity truncate text-cyan-200">
              Opening Page (/)
            </span>
          </button>
        )}
        {items.map(item => {
          const isActive = activeItem === item.key

          return (
            <button
              key={item.key}
              onClick={() => onSelect(item.key)}
              className={`flex items-center h-9 px-2 rounded transition-all text-left relative ${
                isActive
                  ? 'bg-cyan-950/70 text-cyan-300 border-l-2 border-cyan-400 shadow-[0_0_10px_rgba(34,211,238,0.15)]'
                  : 'text-slate-400 hover:text-white hover:bg-slate-900'
              }`}
              type="button"
            >
              <span className="material-symbols-outlined text-[18px] shrink-0">
                {item.icon}
              </span>
              <span className="ml-3 font-mono text-[11px] font-medium whitespace-nowrap opacity-0 group-hover:opacity-100 transition-opacity truncate">
                {item.label}
              </span>

              {/* Badge indicator */}
              {item.badge && item.badge > 0 ? (
                <span className="absolute right-2 w-4 h-4 rounded-full bg-rose-500 text-black text-[9px] font-mono font-bold flex items-center justify-center animate-pulse">
                  {item.badge}
                </span>
              ) : null}
            </button>
          )
        })}
      </nav>

      {/* Bottom DEFENSE ACTIVE status */}
      <div className="flex flex-col gap-1 w-full px-2 pt-2 border-t border-slate-800/80">
        <div className="flex items-center h-8 px-1 rounded text-emerald-400">
          <span className="material-symbols-outlined text-[17px] shrink-0">lock</span>
          <span className="ml-3 font-mono text-[9px] tracking-widest uppercase whitespace-nowrap opacity-0 group-hover:opacity-100 transition-opacity font-bold">
            DEFENSE ACTIVE
          </span>
        </div>
      </div>
    </aside>
  )
}
