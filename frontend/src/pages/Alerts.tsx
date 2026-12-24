import { useEffect, useState } from 'react'
import { Search, RefreshCw, ChevronRight, ShieldAlert } from 'lucide-react'
import { Link } from 'react-router-dom'
import { api } from '../services/api'
import type { Alert } from '../types/security'
import SeverityBadge from '../components/alerts/SeverityBadge'

export default function Alerts() {
  const [alerts, setAlerts] = useState<Alert[]>([])
  const [search, setSearch] = useState('')
  const [severity, setSeverity] = useState('')
  const [agent, setAgent] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  async function loadAlerts() {
    try {
      setAlerts(await api.getAlerts())
      setError('')
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load alerts')
    } finally {
      setLoading(false)
    }
  }

  function refreshAlerts() {
    setLoading(true)
    setError('')
    void loadAlerts()
  }

  useEffect(() => {
    void Promise.resolve().then(() => loadAlerts())
  }, [])

  const agents = [...new Set(alerts.map(alert => alert.agent_name))].sort()
  const filtered = alerts.filter(alert => {
    const searchable = [
      alert.title, alert.agent_name, alert.hostname, alert.username,
      alert.source_ip, alert.event_code, alert.mitre_technique,
    ].join(' ').toLowerCase()
    return (
      searchable.includes(search.toLowerCase()) &&
      (!severity || alert.severity === severity) &&
      (!agent || alert.agent_name === agent)
    )
  })

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <p className="mb-2 text-xs font-semibold uppercase tracking-widest text-cyan-400">Threat Monitoring</p>
          <h2 className="text-3xl font-bold text-white">Security Alerts</h2>
          <p className="mt-2 text-sm text-slate-400">Explore and investigate imported SIEM findings.</p>
        </div>
        <button onClick={refreshAlerts} disabled={loading} className="flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-4 py-2 text-sm hover:bg-slate-800">
          <RefreshCw size={16} className={loading ? 'animate-spin' : ''} />
          Refresh
        </button>
      </div>
      {error && (
        <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-400">{error}</div>
      )}
      <section className="rounded-xl border border-slate-800 bg-[#0d1524]">
        <div className="flex flex-wrap items-center gap-3 border-b border-slate-800 p-5">
          <div className="relative min-w-60 flex-1">
            <Search size={17} className="absolute left-3 top-3 text-slate-500" />
            <input value={search} onChange={e => setSearch(e.target.value)} placeholder="Search alerts, hosts, users, MITRE IDs..." className="w-full rounded-lg border border-slate-700 bg-[#080e19] py-2.5 pl-10 pr-4 text-sm outline-none focus:border-cyan-500" />
          </div>
          <select value={severity} onChange={e => setSeverity(e.target.value)} aria-label="Filter by severity" className="rounded-lg border border-slate-700 bg-[#080e19] px-4 py-2.5 text-sm">
            <option value="">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="informational">Informational</option>
          </select>
          <select value={agent} onChange={e => setAgent(e.target.value)} aria-label="Filter by asset" className="rounded-lg border border-slate-700 bg-[#080e19] px-4 py-2.5 text-sm">
            <option value="">All assets</option>
            {agents.map(name => <option key={name} value={name}>{name}</option>)}
          </select>
          <button onClick={() => { setSearch(''); setSeverity(''); setAgent('') }} className="px-3 text-sm text-cyan-400 hover:text-cyan-300">Clear filters</button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="text-xs uppercase tracking-wider text-slate-500">
              <tr>
                <th className="px-5 py-4">ID</th>
                <th className="px-5 py-4">Security Finding</th>
                <th className="px-5 py-4">Asset</th>
                <th className="px-5 py-4">Severity</th>
                <th className="px-5 py-4">MITRE</th>
                <th className="px-5 py-4">Timestamp</th>
                <th className="px-5 py-4">Action</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map(alert => (
                <tr key={alert.id} className="border-t border-slate-800 hover:bg-slate-800/30">
                  <td className="px-5 py-4 font-mono text-slate-500">#{String(alert.id).padStart(3, '0')}</td>
                  <td className="px-5 py-4">
                    <div className="flex items-center gap-3">
                      <ShieldAlert size={18} className="shrink-0 text-slate-500" />
                      <div>
                        <p className="font-medium text-slate-200">{alert.title}</p>
                        <p className="mt-1 text-xs text-slate-500">{alert.integration || 'Unknown source'}</p>
                      </div>
                    </div>
                  </td>
                  <td className="px-5 py-4 text-slate-400">{alert.agent_name}</td>
                  <td className="px-5 py-4"><SeverityBadge severity={alert.severity} /></td>
                  <td className="px-5 py-4 font-mono text-xs text-slate-400">{alert.mitre_technique || 'â€”'}</td>
                  <td className="whitespace-nowrap px-5 py-4 text-xs text-slate-400">{new Date(alert.timestamp).toLocaleString()}</td>
                  <td className="px-5 py-4">
                    <Link to={`/alerts/${alert.id}`} className="flex items-center gap-1 text-sm text-cyan-400 hover:text-cyan-300">Investigate<ChevronRight size={15} /></Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {loading && <p className="p-10 text-center text-sm text-slate-500">Loading security findings...</p>}
        {!loading && filtered.length === 0 && <p className="p-10 text-center text-sm text-slate-500">No alerts match your filters.</p>}
        <div className="border-t border-slate-800 px-5 py-4 text-xs text-slate-500">Showing {filtered.length} of {alerts.length} alerts</div>
      </section>
    </div>
  )
}

