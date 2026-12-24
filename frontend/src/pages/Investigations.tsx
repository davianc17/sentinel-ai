
import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  BrainCircuit,
  Clock,
  ChevronRight,
  Search,
} from 'lucide-react'
import { api } from '../services/api'
import type {
  Alert,
  Investigation,
} from '../types/security'
import SeverityBadge from '../components/alerts/SeverityBadge'

export default function Investigations() {
  const [investigations, setInvestigations] =
    useState<Investigation[]>([])
  const [alerts, setAlerts] = useState<Alert[]>([])
  const [search, setSearch] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    Promise.all([
      api.getAllInvestigations(),
      api.getAlerts(),
    ])
      .then(([history, findings]) => {
        setInvestigations(history)
        setAlerts(findings)
      })
      .catch(err => {
        setError(
          err instanceof Error
            ? err.message
            : 'Failed to load investigations'
        )
      })
      .finally(() => setLoading(false))
  }, [])

  const alertMap = new Map(
    alerts.map(alert => [alert.id, alert])
  )

  const averageDuration = investigations.length
    ? investigations.reduce(
        (sum, item) => sum + item.duration_seconds,
        0
      ) / investigations.length
    : 0

  const uniqueAlerts = new Set(
    investigations.map(item => item.alert_id)
  ).size

  const filtered = investigations.filter(item => {
    const alert = alertMap.get(item.alert_id)

    return [
      item.id,
      item.model,
      item.analysis.assessment,
      item.analysis.risk_level,
      alert?.title,
      alert?.agent_name,
    ]
      .join(' ')
      .toLowerCase()
      .includes(search.toLowerCase())
  })

  const metrics = [
    {
      label: 'Total Investigations',
      value: investigations.length,
      icon: BrainCircuit,
    },
    {
      label: 'Unique Alerts Investigated',
      value: uniqueAlerts,
      icon: Search,
    },
    {
      label: 'Average Analysis Time',
      value: `${averageDuration.toFixed(2)}s`,
      icon: Clock,
    },
  ]

  return (
    <div className="space-y-6">
      <div>
        <p className="mb-2 text-xs font-semibold uppercase tracking-widest text-cyan-400">
          AI-Assisted Triage
        </p>

        <h2 className="text-3xl font-bold text-white">
          Investigations
        </h2>

        <p className="mt-2 text-sm text-slate-400">
          Review historical AI assessments across security findings.
        </p>
      </div>

      {error && (
        <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-400">
          {error}
        </div>
      )}

      <div className="grid gap-4 md:grid-cols-3">
        {metrics.map(metric => (
          <div
            key={metric.label}
            className="rounded-xl border border-slate-800 bg-[#0d1524] p-5"
          >
            <div className="flex items-center justify-between">
              <p className="text-sm text-slate-400">
                {metric.label}
              </p>
              <metric.icon
                size={20}
                className="text-cyan-400"
              />
            </div>

            <p className="mt-4 text-3xl font-bold text-white">
              {loading ? '—' : metric.value}
            </p>
          </div>
        ))}
      </div>

      <section className="rounded-xl border border-slate-800 bg-[#0d1524]">
        <div className="border-b border-slate-800 p-5">
          <div className="relative">
            <Search
              size={17}
              className="absolute left-3 top-3 text-slate-500"
            />

            <input
              value={search}
              onChange={e => setSearch(e.target.value)}
              placeholder="Search investigations, assets, assessments..."
              aria-label="Search investigations"
              className="w-full rounded-lg border border-slate-700 bg-[#080e19] py-2.5 pl-10 pr-4 text-sm outline-none focus:border-cyan-500"
            />
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="text-xs uppercase tracking-wider text-slate-500">
              <tr>
                <th className="px-5 py-4">Investigation</th>
                <th className="px-5 py-4">Finding</th>
                <th className="px-5 py-4">AI Risk</th>
                <th className="px-5 py-4">Assessment</th>
                <th className="px-5 py-4">Duration</th>
                <th className="px-5 py-4">Created</th>
                <th className="px-5 py-4">Action</th>
              </tr>
            </thead>

            <tbody>
              {filtered.map(item => {
                const alert = alertMap.get(item.alert_id)

                return (
                  <tr
                    key={item.id}
                    className="border-t border-slate-800 hover:bg-slate-800/30"
                  >
                    <td className="px-5 py-4">
                      <p className="font-mono text-cyan-400">
                        #{String(item.id).padStart(3, '0')}
                      </p>

                      <p className="mt-1 text-xs text-slate-500">
                        {item.model}
                      </p>
                    </td>

                    <td className="px-5 py-4">
                      <p className="font-medium text-slate-200">
                        {alert?.title || `Alert #${item.alert_id}`}
                      </p>

                      <p className="mt-1 text-xs text-slate-500">
                        {alert?.agent_name || 'Unknown asset'}
                      </p>
                    </td>

                    <td className="px-5 py-4">
                      <SeverityBadge
                        severity={item.analysis.risk_level}
                      />
                    </td>

                    <td className="px-5 py-4 capitalize text-slate-300">
                      {item.analysis.assessment.replaceAll('_', ' ')}
                    </td>

                    <td className="px-5 py-4 text-slate-400">
                      {item.duration_seconds}s
                    </td>

                    <td className="whitespace-nowrap px-5 py-4 text-xs text-slate-400">
                      {new Date(
                        item.created_at.endsWith('Z')
                          ? item.created_at
                          : item.created_at + 'Z'
                      ).toLocaleString()}
                    </td>

                    <td className="px-5 py-4">
                      <Link
                        to={`/alerts/${item.alert_id}?investigation=${item.id}`}
                        className="flex items-center gap-1 text-cyan-400 hover:text-cyan-300"
                      >
                        Review
                        <ChevronRight size={15} />
                      </Link>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>

        {loading && (
          <p className="p-10 text-center text-sm text-slate-500">
            Loading investigations...
          </p>
        )}

        {!loading && filtered.length === 0 && (
          <p className="p-10 text-center text-sm text-slate-500">
            No matching investigations.
          </p>
        )}

        <div className="border-t border-slate-800 px-5 py-4 text-xs text-slate-500">
          Showing {filtered.length} of {investigations.length} investigations
        </div>
      </section>
    </div>
  )
}
