import { useEffect, useState } from 'react'
import { Search, RefreshCw, ChevronRight, ShieldAlert } from 'lucide-react'
import { Link } from 'react-router-dom'
import { api } from '../services/api'
import type { AlertPage } from '../types/security'
import SeverityBadge from '../components/alerts/SeverityBadge'

export default function Alerts() {
  const [page, setPage] = useState<AlertPage | null>(null)
  const [agents, setAgents] = useState<string[]>([])
  const [cursors, setCursors] = useState<number[]>([])
  const [revision, setRevision] = useState(0)
  const [search, setSearch] = useState('')
  const [severity, setSeverity] = useState('')
  const [agent, setAgent] = useState('')
  const [origin, setOrigin] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  function resetPage() {
    setLoading(true)
    setPage(null)
    setError('')
    setCursors([])
  }

  function refreshAlerts() {
    resetPage()
    setRevision(previous => previous + 1)
  }

  const cursor = cursors.at(-1) ?? null
  useEffect(() => {
    const controller = new AbortController()
    const timer = window.setTimeout(async () => {
      try {
        const result = await api.getAlertPage(
          { search, severity, agent_name: agent, origin }, cursor, controller.signal
        )
        if (!controller.signal.aborted) setPage(result)
      } catch (err) {
        if (!controller.signal.aborted) {
          setError(err instanceof Error ? err.message : 'Failed to load alerts')
        }
      } finally {
        if (!controller.signal.aborted) setLoading(false)
      }
    }, search ? 200 : 0)
    return () => {
      window.clearTimeout(timer)
      controller.abort()
    }
  }, [search, severity, agent, origin, cursor, revision])

  useEffect(() => {
    let active = true
    api.getAlertAgents()
      .then(items => { if (active) setAgents(items) })
      .catch(() => { if (active) setAgents([]) })
    return () => { active = false }
  }, [revision])

  function goToPage(next: number[]) {
    setLoading(true)
    setPage(null)
    setError('')
    setCursors(next)
  }

  const findings = page?.items ?? []
  const next = page?.next_cursor ?? null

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
            <input value={search} maxLength={200} aria-label="Search alerts" onChange={e => { setSearch(e.target.value); resetPage() }} placeholder="Search alerts, hosts, users, MITRE IDs..." className="w-full rounded-lg border border-slate-700 bg-[#080e19] py-2.5 pl-10 pr-4 text-sm outline-none focus:border-cyan-500" />
          </div>
          <select value={severity} onChange={e => { setSeverity(e.target.value); resetPage() }} aria-label="Filter by severity" className="rounded-lg border border-slate-700 bg-[#080e19] px-4 py-2.5 text-sm">
            <option value="">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="informational">Informational</option>
            <option value="unknown">Unknown</option>
          </select>
          <select value={agent} onChange={e => { setAgent(e.target.value); resetPage() }} aria-label="Filter by asset" className="rounded-lg border border-slate-700 bg-[#080e19] px-4 py-2.5 text-sm">
            <option value="">All assets</option>
            {agents.map(name => <option key={name} value={name}>{name}</option>)}
          </select>
          <select value={origin} onChange={e => { setOrigin(e.target.value); resetPage() }} aria-label="Filter by telemetry origin" className="rounded-lg border border-slate-700 bg-[#080e19] px-4 py-2.5 text-sm">
            <option value="">All origins</option>
            <option value="synthetic">Synthetic</option>
            <option value="operational">Operational</option>
            <option value="unknown">Unknown origin</option>
          </select>
          <button onClick={() => { setSearch(''); setSeverity(''); setAgent(''); setOrigin(''); refreshAlerts() }} className="px-3 text-sm text-cyan-400 hover:text-cyan-300">Clear filters</button>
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
              {findings.map(alert => (
                <tr key={alert.id} className="border-t border-slate-800 hover:bg-slate-800/30">
                  <td className="px-5 py-4 font-mono text-slate-500">#{String(alert.id).padStart(3, '0')}</td>
                  <td className="px-5 py-4">
                    <div className="flex items-center gap-3">
                      <ShieldAlert size={18} className="shrink-0 text-slate-500" />
                      <div>
                        <p className="font-medium text-slate-200">{alert.title}</p>
                        <p className="mt-1 text-xs text-slate-500">
                          {alert.integration || alert.source_key} · {alert.origin === 'unknown' ? 'unknown origin' : alert.origin}
                        </p>
                      </div>
                    </div>
                  </td>
                  <td className="px-5 py-4 text-slate-400">{alert.agent_name}</td>
                  <td className="px-5 py-4"><SeverityBadge severity={alert.severity} /></td>
                  <td className="px-5 py-4 font-mono text-xs text-slate-400">{alert.mitre_technique || 'â€”'}</td>
                  <td className="whitespace-nowrap px-5 py-4 text-xs text-slate-400">{alert.normalized_timestamp ? new Date(alert.timestamp).toLocaleString() : 'Unknown'}</td>
                  <td className="px-5 py-4">
                    <Link to={`/alerts/${alert.id}`} className="flex items-center gap-1 text-sm text-cyan-400 hover:text-cyan-300">Investigate<ChevronRight size={15} /></Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {loading && <p className="p-10 text-center text-sm text-slate-500">Loading security findings...</p>}
        {!loading && !error && findings.length === 0 && <p className="p-10 text-center text-sm text-slate-500">No alerts match your filters.</p>}
        <div className="flex items-center justify-between border-t border-slate-800 px-5 py-4 text-xs text-slate-400">
          <span>Page {cursors.length + 1} · {findings.length} alerts</span>
          <div className="flex gap-4 text-cyan-400">
            <button type="button" disabled={loading || !cursors.length} className="disabled:text-slate-600" onClick={() => goToPage(cursors.slice(0, -1))}>Previous</button>
            <button type="button" disabled={loading || next === null} className="disabled:text-slate-600" onClick={() => { if (next !== null) goToPage([...cursors, next]) }}>Next</button>
          </div>
        </div>
      </section>
    </div>
  )
}

