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
import type { Alert } from '../types/security'

const severityColors: Record<string, string> = {
  critical: '#dc2626',
  high: '#f87171',
  medium: '#facc15',
  low: '#38bdf8',
  informational: '#64748b',
}

export default function Dashboard() {
  const [alerts, setAlerts] = useState<Alert[]>([])
  const [investigated, setInvestigated] = useState(0)
  const [healthy, setHealthy] = useState(false)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  async function loadDashboard() {

    try {
      const [data, health] = await Promise.all([
        api.getAlerts(),
        api.getHealth(),
      ])

      setError('')
      setAlerts(data)
      setHealthy(health.status === 'healthy')

      const histories = await Promise.all(
        data.map(alert => api.getInvestigations(alert.id))
      )

      setInvestigated(
        histories.filter(history => history.length > 0).length
      )
    } catch (err) {
      setHealthy(false)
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

  const highSeverity = alerts.filter(
    alert =>
      alert.severity === 'high' ||
      alert.severity === 'critical'
  ).length

  const assets = new Set(
    alerts.map(alert => alert.agent_name)
  ).size

  const metrics = [
    {
      label: 'Total Alerts',
      value: alerts.length,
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
      value: investigated,
      icon: BrainCircuit,
      color: 'text-violet-400',
      description: 'Alerts with AI analysis',
    },
    {
      label: 'Observed Assets',
      value: assets,
      icon: Server,
      color: 'text-emerald-400',
      description: 'Hosts represented in findings',
    },
  ]

  const severityData = Object.keys(severityColors).map(
    severity => ({
      name: severity.charAt(0).toUpperCase() + severity.slice(1),
      count: alerts.filter(a => a.severity === severity).length,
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
              {loading ? 'â€”' : metric.value}
            </div>

            <p className="mt-2 text-xs text-slate-500">
              {metric.description}
            </p>
          </div>
        ))}
      </div>

      <div className="grid gap-5 xl:grid-cols-3">
        <section className="rounded-xl border border-slate-800 bg-[#0d1524] p-6 xl:col-span-2">
          <h3 className="font-semibold text-white">
            Alert Severity Distribution
          </h3>
          <p className="mt-1 text-xs text-slate-500">
            Original SIEM severity classifications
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
              <span className="text-cyan-400">Ollama</span>
            </div>

            <div className="flex justify-between">
              <span className="text-slate-400">AI Model</span>
              <span>Qwen3 8B</span>
            </div>

            <div className="flex justify-between">
              <span className="text-slate-400">Inference</span>
              <span>Local</span>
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
              {alerts.slice(0, 5).map(alert => (
                <tr
                  key={alert.id}
                  className="border-t border-slate-800 hover:bg-slate-800/30"
                >
                  <td className="px-5 py-4 font-medium text-slate-200">
                    {alert.title}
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
                    {new Date(alert.timestamp).toLocaleString()}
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

