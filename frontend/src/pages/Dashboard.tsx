import { useEffect, useState } from 'react'
import {
  ShieldAlert,
  AlertTriangle,
  Server,
  BrainCircuit,
  RefreshCw,
  ArrowUpRight,
} from 'lucide-react'
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  Cell,
} from 'recharts'
import { Link } from 'react-router-dom'
import { api } from '../services/api'
import type { AIHealthResponse, DashboardSummary } from '../types/security'

const severityColors: Record<string, string> = {
  critical: '#dc2626',
  high: '#f87171',
  medium: '#facc15',
  low: '#38bdf8',
  informational: '#64748b',
  unknown: '#94a3b8',
}

export default function Dashboard() {
  const [summary, setSummary] = useState<DashboardSummary | null>(null)
  const [healthy, setHealthy] = useState(false)
  const [aiHealth, setAIHealth] = useState<AIHealthResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  async function loadDashboard() {

    try {
      const [dashboardResult, healthResult, aiResult] = await Promise.allSettled([
        api.getDashboard(),
        api.getHealth(),
        api.getAIHealth(),
      ])

      if (dashboardResult.status === 'fulfilled') {
        setSummary(dashboardResult.value)
        setError('')
      } else {
        setError(
          dashboardResult.reason instanceof Error
            ? dashboardResult.reason.message
            : 'Failed to load dashboard'
        )
      }

      setHealthy(
        healthResult.status === 'fulfilled' &&
        healthResult.value.status === 'healthy'
      )

      setAIHealth(aiResult.status === 'fulfilled' ? aiResult.value : null)

    } catch (err) {
      setHealthy(false)
      setAIHealth(null)
      setError(
        err instanceof Error
          ? err.message
          : 'Failed to load dashboard'
      )
    } finally {
      setLoading(false)
    }
  }

  function handleRefresh() {
    setLoading(true)
    setError('')
    void loadDashboard()
  }

  useEffect(() => {
    void Promise.resolve().then(() => loadDashboard())
  }, [])

  const alerts = summary?.recent_alerts ?? []
  const counts = summary?.severity_counts
  const highSeverity = (counts?.high ?? 0) + (counts?.critical ?? 0)

  const metrics = [
    {
      label: 'Total Alerts',
      value: summary?.total_alerts ?? 0,
      icon: ShieldAlert,
      color: 'text-cyan-400',
      description: 'Imported security findings',
    },
    {
      label: 'High Priority',
      value: highSeverity,
      icon: AlertTriangle,
      color: 'text-red-400',
      description: 'High and critical severity',
    },
    {
      label: 'Investigated Alerts',
      value: summary?.investigated_alerts ?? 0,
      icon: BrainCircuit,
      color: 'text-violet-400',
      description: 'Alerts with AI analysis',
    },
    {
      label: 'Observed Assets',
      value: summary?.observed_assets ?? 0,
      icon: Server,
      color: 'text-emerald-400',
      description: 'Hosts represented in findings',
    },
  ]

  const severityData = Object.keys(severityColors).map(
    severity => ({
      name: severity.charAt(0).toUpperCase() + severity.slice(1),
      count: counts?.[severity] ?? 0,
      color: severityColors[severity],
    })
  )

  return (
    <div className="space-y-7">
      <div className="flex items-center justify-between">
        <div>
          <p className="mb-2 text-xs font-semibold uppercase tracking-widest text-cyan-400">
            Security Operations
          </p>

          <h2 className="text-3xl font-bold text-white">
            Security Overview
          </h2>

          <p className="mt-2 text-sm text-slate-400">
            Monitor imported security findings and AI investigations.
          </p>
          {summary && (
            <p className="mt-2 text-xs text-slate-400">
              {summary.origin_counts.operational ?? 0} operational
              {' · '}{summary.origin_counts.synthetic ?? 0} synthetic
              {' · '}{summary.origin_counts.unknown ?? 0} unknown origin
            </p>
          )}
        </div>

        <button
          onClick={handleRefresh}
          disabled={loading}
          className="flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-4 py-2 text-sm text-slate-300 hover:bg-slate-800"
        >
          <RefreshCw
            size={16}
            className={loading ? 'animate-spin' : ''}
          />
          Refresh
        </button>
      </div>

      {error && (
        <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-400">
          {error}
        </div>
      )}

      <div className="grid grid-cols-2 gap-4 xl:grid-cols-4">
        {metrics.map(metric => (
          <div
            key={metric.label}
            className="rounded-xl border border-slate-800 bg-[#0d1524] p-5"
          >
            <div className="flex items-center justify-between">
              <span className="text-sm text-slate-400">
                {metric.label}
              </span>
              <metric.icon
                size={21}
                className={metric.color}
              />
            </div>

            <div className="mt-4 text-4xl font-bold text-white">
              {loading ? '—' : metric.value}
            </div>

            <p className="mt-2 text-xs text-slate-400">
              {metric.description}
            </p>
          </div>
        ))}
      </div>

      {summary && (
        <div className="grid gap-4 md:grid-cols-2">
          <Link
            to="/correlations"
            className="flex items-center justify-between rounded-xl border border-slate-800 bg-[#0d1524] p-5 hover:border-cyan-500/40"
          >
            <div>
              <p className="text-sm text-slate-400">Correlated Cases</p>
              <p className="mt-2 text-3xl font-bold text-white">{summary.correlation_cases ?? 0}</p>
              <p className="mt-1 text-xs text-slate-400">Deterministic rule findings (observed patterns)</p>
            </div>
            <ArrowUpRight size={18} className="text-cyan-400" />
          </Link>
          <Link
            to="/correlations"
            className="flex items-center justify-between rounded-xl border border-slate-800 bg-[#0d1524] p-5 hover:border-cyan-500/40"
          >
            <div>
              <p className="text-sm text-slate-400">Unreviewed Correlation Cases</p>
              <p className="mt-2 text-3xl font-bold text-white">{summary.unreviewed_correlation_cases ?? 0}</p>
              <p className="mt-1 text-xs text-slate-400">Awaiting analyst disposition</p>
            </div>
            <ArrowUpRight size={18} className="text-amber-400" />
          </Link>
        </div>
      )}

      <div className="grid gap-5 xl:grid-cols-3">
        <section className="rounded-xl border border-slate-800 bg-[#0d1524] p-6 xl:col-span-2">
          <h3 className="font-semibold text-white">
            Alert Severity Distribution
          </h3>
          <p className="mt-1 text-xs text-slate-500">
            Normalized SIEM severity classifications
          </p>

          <div className="mt-6 h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={severityData}>
                <CartesianGrid
                  strokeDasharray="3 3"
                  stroke="#1e293b"
                  vertical={false}
                />
                <XAxis
                  dataKey="name"
                  tick={{ fill: '#94a3b8', fontSize: 12 }}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  allowDecimals={false}
                  tick={{ fill: '#94a3b8', fontSize: 12 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  cursor={{ fill: '#1e293b' }}
                  contentStyle={{
                    background: '#0f172a',
                    border: '1px solid #334155',
                    borderRadius: '8px',
                  }}
                  labelStyle={{ color: '#e2e8f0' }}
                  itemStyle={{ color: '#e2e8f0' }}
                />
                <Bar
                  dataKey="count"
                  name="Alerts"
                  radius={[5, 5, 0, 0]}
                  maxBarSize={55}
                  isAnimationActive={false}
                >
                  {severityData.map(item => (
                    <Cell
                      key={item.name}
                      fill={item.color}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>

        <section className="rounded-xl border border-slate-800 bg-[#0d1524] p-6">
          <h3 className="font-semibold text-white">
            System Status
          </h3>

          <div className="mt-6 space-y-5 text-sm">
            <div className="flex justify-between">
              <span className="text-slate-400">Backend API</span>
              <span className={healthy ? 'text-emerald-400' : 'text-slate-500'}>
                {healthy ? 'Operational' : 'Unverified'}
              </span>
            </div>

            <div className="flex justify-between">
              <span className="text-slate-400">Database</span>
              <span className={healthy ? 'text-emerald-400' : 'text-slate-500'}>
                {healthy ? 'Connected' : 'Unverified'}
              </span>
            </div>

            <div className="flex justify-between">
              <span className="text-slate-400">AI Provider</span>
              <span className={aiHealth ? 'capitalize text-cyan-400' : 'text-slate-500'}>
                {loading ? 'Checking...' : aiHealth?.provider || 'Unavailable'}
              </span>
            </div>

            <div className="flex justify-between">
              <span className="text-slate-400">AI Model</span>
              <span className={aiHealth?.model ? 'font-mono text-slate-200' : 'text-slate-500'}>
                {loading ? 'Checking...' : aiHealth?.model || 'Unavailable'}
              </span>
            </div>

            <div className="flex justify-between">
              <span className="text-slate-400">AI Status</span>
              <span className={
                aiHealth?.status === 'ready'
                  ? 'capitalize text-emerald-400'
                  : 'capitalize text-slate-500'
              }>
                {loading
                  ? 'Checking...'
                  : aiHealth?.status.replaceAll('_', ' ') || 'Unavailable'}
              </span>
            </div>
          </div>

          <div className="mt-6 rounded-lg border border-cyan-500/20 bg-cyan-500/5 p-3 text-xs leading-relaxed text-slate-400">
            AI-generated assessments require human verification.
            Security findings do not necessarily indicate compromise.
          </div>
        </section>
      </div>

      <section className="rounded-xl border border-slate-800 bg-[#0d1524]">
        <div className="flex items-center justify-between border-b border-slate-800 p-5">
          <h3 className="font-semibold text-white">
            Recent Security Findings
          </h3>

          <Link
            to="/alerts"
            className="flex items-center gap-1 text-sm text-cyan-400"
          >
            View all alerts
            <ArrowUpRight size={15} />
          </Link>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="text-xs uppercase tracking-wider text-slate-500">
              <tr>
                <th className="px-5 py-4">Finding</th>
                <th className="px-5 py-4">Asset</th>
                <th className="px-5 py-4">Severity</th>
                <th className="px-5 py-4">Timestamp</th>
              </tr>
            </thead>

            <tbody>
              {alerts.map(alert => (
                <tr
                  key={alert.id}
                  className="border-t border-slate-800 hover:bg-slate-800/30"
                >
                  <td className="px-5 py-4 font-medium text-slate-200">
                    {alert.title}
                    <span className="mt-1 block text-xs font-normal text-slate-400">
                      {alert.origin === 'unknown' ? 'unknown origin' : alert.origin}
                    </span>
                  </td>
                  <td className="px-5 py-4 text-slate-400">
                    {alert.agent_name}
                  </td>
                  <td className="px-5 py-4">
                    <span
                      className="rounded-md px-2 py-1 text-xs font-semibold uppercase"
                      style={{
                        color: severityColors[alert.severity] || '#94a3b8',
                        backgroundColor:
                          (severityColors[alert.severity] || '#94a3b8') + '15',
                      }}
                    >
                      {alert.severity}
                    </span>
                  </td>
                  <td className="whitespace-nowrap px-5 py-4 text-slate-400">
                    {alert.normalized_timestamp ? new Date(alert.timestamp).toLocaleString() : 'Unknown'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>

          {!loading && alerts.length === 0 && (
            <p className="p-8 text-center text-sm text-slate-500">
              No security findings imported.
            </p>
          )}
        </div>
      </section>
    </div>
  )
}

