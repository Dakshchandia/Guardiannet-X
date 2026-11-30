import { useState, useMemo } from 'react'
import { Search, ChevronDown, ChevronUp } from 'lucide-react'
import type { AssetOut, VulnerabilityOut, VulnSeverity } from '../types/api'

type TabId = 'assets' | 'vulns'

const SEV_ORDER: Record<VulnSeverity, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 }

function SevBadge({ sev }: { sev: VulnSeverity }) {
  const cls = sev === 'CRITICAL' ? 'badge-crit' : sev === 'HIGH' ? 'badge-high' : sev === 'MEDIUM' ? 'badge-med' : 'badge-low'
  return <span className={cls}>{sev}</span>
}

interface Props {
  assets: AssetOut[]
  vulns:  VulnerabilityOut[]
}

export default function AssetVulnExplorer({ assets, vulns }: Props) {
  const [tab,       setTab]       = useState<TabId>('assets')
  const [search,    setSearch]    = useState('')
  const [sevFilter, setSevFilter] = useState<VulnSeverity | null>(null)
  const [expanded,  setExpanded]  = useState(true)

  const filteredAssets = useMemo(() =>
    assets.filter(a => {
      if (!search) return true
      const q = search.toLowerCase()
      return (a.hostname ?? '').toLowerCase().includes(q)
        || a.ip_addresses.some(ip => ip.includes(q))
        || a.role.toLowerCase().includes(q)
    }), [assets, search])

  const filteredVulns = useMemo(() => {
    let v = vulns
    if (sevFilter) v = v.filter(x => x.severity === sevFilter)
    if (search) {
      const q = search.toLowerCase()
      v = v.filter(x =>
        x.vuln_id.toLowerCase().includes(q)
        || (x.package_name ?? '').toLowerCase().includes(q)
        || x.title.toLowerCase().includes(q)
      )
    }
    return [...v].sort((a, b) => (SEV_ORDER[a.severity] ?? 4) - (SEV_ORDER[b.severity] ?? 4))
  }, [vulns, search, sevFilter])

  const assetMap = useMemo(() => Object.fromEntries(assets.map(a => [a.id, a])), [assets])

  return (
    <div className={`bg-card border-t border-border flex flex-col transition-all duration-300 ${expanded ? 'h-56' : 'h-9'}`}>
      {/* Tab bar */}
      <div className="flex items-center gap-0 border-b border-border shrink-0 h-9">
        {(['assets', 'vulns'] as TabId[]).map(t => (
          <button key={t} onClick={() => setTab(t)}
            className={`px-4 h-full text-xs font-bold border-r border-border transition-colors uppercase tracking-wider ${
              tab === t ? 'text-cyan bg-cyan/5' : 'text-subtext hover:text-white'
            }`}>
            {t === 'assets' ? `Assets (${assets.length})` : `CVEs / DAST (${vulns.length})`}
          </button>
        ))}

        {/* Search */}
        <div className="flex items-center gap-1.5 px-3 ml-2">
          <Search size={11} className="text-subtext"/>
          <input value={search} onChange={e => setSearch(e.target.value)}
            placeholder="Search…"
            className="bg-transparent text-xs text-white outline-none w-32 placeholder:text-subtext"/>
        </div>

        {/* Severity filter */}
        {tab === 'vulns' && (
          <div className="flex items-center gap-1 px-2">
            {(['CRITICAL','HIGH','MEDIUM','LOW'] as VulnSeverity[]).map(s => (
              <button key={s} onClick={() => setSevFilter(sevFilter === s ? null : s)}
                className={`text-[9px] font-bold px-2 py-0.5 rounded-full border transition-colors ${
                  sevFilter === s
                    ? (s==='CRITICAL'?'bg-crimson/20 text-crimson border-crimson/50':s==='HIGH'?'bg-orange-500/20 text-orange-400 border-orange-500/50':s==='MEDIUM'?'bg-amber/20 text-amber border-amber/50':'bg-emerald/20 text-emerald border-emerald/50')
                    : 'border-border text-subtext hover:border-muted'
                }`}>{s[0]}</button>
            ))}
          </div>
        )}

        <button onClick={() => setExpanded(v => !v)} className="ml-auto px-3 text-subtext hover:text-white">
          {expanded ? <ChevronDown size={13}/> : <ChevronUp size={13}/>}
        </button>
      </div>

      {expanded && (
        <div className="flex-1 overflow-auto">
          {tab === 'assets' ? (
            <table className="w-full text-xs">
              <thead className="sticky top-0 bg-card z-10">
                <tr className="text-subtext border-b border-border">
                  {['Hostname','IP','Role','Zones','Ports','CVEs','Risk'].map(h => (
                    <th key={h} className="px-3 py-1.5 text-left font-semibold text-[10px] uppercase tracking-wider">{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {filteredAssets.map(a => (
                  <tr key={a.id} className="border-b border-border/50 hover:bg-muted/20">
                    <td className="px-3 py-1.5 text-cyan font-mono">{a.hostname ?? a.container_name ?? '—'}</td>
                    <td className="px-3 py-1.5 text-subtext font-mono text-[10px]">{a.ip_addresses.join(', ')}</td>
                    <td className="px-3 py-1.5">
                      <span className={`text-[9px] font-bold px-1.5 py-0.5 rounded-full ${
                        a.role==='ENTRY_POINT'?'bg-cyan/20 text-cyan':a.role==='PIVOT_SERVER'?'bg-amber/20 text-amber':'bg-crimson/20 text-crimson'
                      }`}>{a.role.replace('_',' ')}</span>
                    </td>
                    <td className="px-3 py-1.5 text-subtext text-[10px]">
                      {a.network_zones.map(z=>z.split('_').pop()).join(', ')}
                    </td>
                    <td className="px-3 py-1.5 text-subtext text-[10px] font-mono">
                      {a.ports.map(p=>`${p.port}/${p.protocol}`).join(' ')}
                    </td>
                    <td className="px-3 py-1.5">
                      {a.vulnerabilities.length > 0
                        ? <span className={`text-[10px] font-bold px-1.5 py-0.5 rounded ${a.vulnerabilities.some(v=>v.severity==='CRITICAL')?'text-crimson':'text-amber'}`}>
                            {a.vulnerabilities.length}
                          </span>
                        : <span className="text-subtext text-[10px]">0</span>
                      }
                    </td>
                    <td className="px-3 py-1.5 font-bold text-[10px]" style={{
                      color: a.risk_score>=75?'#EF4444':a.risk_score>=50?'#F59E0B':'#10B981'
                    }}>{a.risk_score.toFixed(0)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <table className="w-full text-xs">
              <thead className="sticky top-0 bg-card z-10">
                <tr className="text-subtext border-b border-border">
                  {['ID','Asset','Sev','CVSS','Source','Package','Fixed In','Exploit'].map(h => (
                    <th key={h} className="px-3 py-1.5 text-left font-semibold text-[10px] uppercase tracking-wider">{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {filteredVulns.map(v => {
                  const a = assetMap[v.asset_id]
                  return (
                    <tr key={v.id} className="border-b border-border/50 hover:bg-muted/20">
                      <td className="px-3 py-1.5 font-mono text-[10px] text-cyan">{v.vuln_id}</td>
                      <td className="px-3 py-1.5 text-subtext text-[10px]">{a?.hostname ?? a?.container_name ?? v.asset_id.slice(0,8)}</td>
                      <td className="px-3 py-1.5"><SevBadge sev={v.severity}/></td>
                      <td className="px-3 py-1.5 font-bold text-[10px]" style={{
                        color: v.cvss_score>=9?'#EF4444':v.cvss_score>=7?'#F97316':v.cvss_score>=4?'#EAB308':'#22C55E'
                      }}>{v.cvss_score.toFixed(1)}</td>
                      <td className="px-3 py-1.5 text-subtext text-[10px]">{v.source}</td>
                      <td className="px-3 py-1.5 font-mono text-[10px] text-subtext">
                        {v.package_name ? `${v.package_name} ${v.installed_version ?? ''}` : '—'}
                      </td>
                      <td className="px-3 py-1.5 text-emerald font-mono text-[10px]">{v.fixed_version ?? '—'}</td>
                      <td className="px-3 py-1.5 text-[10px]">
                        {v.exploit_available
                          ? <span className="text-crimson font-bold">YES</span>
                          : <span className="text-subtext">—</span>}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          )}
        </div>
      )}
    </div>
  )
}
