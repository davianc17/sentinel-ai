import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  Monitor,
  Server,
  ShieldAlert,
  Activity,
  ChevronRight,
} from 'lucide-react'
import { api } from '../services/api'
import type { Alert } from '../types/security'

function detectPlatform(findings: Alert[]): string {
  const windows = findings.some(alert => {
    const integration = (alert.integration || '').toLowerCase()

    return (
      integration === 'windows' ||
      integration.startsWith('windows-') ||
      integration === 'sysmon'
    )
  })

  const linux = findings.some(alert => {
    const integration = (alert.integration || '').toLowerCase()
    const message = (alert.message || '').toLowerCase()

    return (
      integration === 'linux' ||
      integration.startsWith('linux-') ||
      (
        integration === 'system-auth' &&
        (
          message.includes('sshd') ||
          message.includes('ssh2')
        )
      )
    )
  })

  if (windows && linux) return 'Mixed evidence'
  if (windows) return 'Windows'
  if (linux) return 'Linux'

  return 'Unknown'
}

export default function Assets() {
  const [alerts, setAlerts] = useState<Alert[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    let active = true

    api.getAlerts()
      .then(data => {
        if (active) setAlerts(data)
      })
      .catch(err => {
        if (active) {
          setError(
            err instanceof Error
              ? err.message
              : 'Failed to load assets'
          )
        }
      })
      .finally(() => {
        if (active) setLoading(false)
      })

    return () => {
      active = false
    }
  }, [])

  const assets = Array.from(
    new Set(alerts.map(alert => alert.agent_name))
  ).map(name => {
    const findings = alerts.filter(
      alert => alert.agent_name === name
    )

    const latest = [...findings].sort(
      (a, b) =>
        new Date(b.timestamp).getTime() -
        new Date(a.timestamp).getTime()
    )[0]

    return {
      name,
      hostname: latest.hostname,
      platform: detectPlatform(findings),
      total: findings.length,
      high: findings.filter(
        alert =>
          alert.severity === 'high' ||
          alert.severity === 'critical'
      ).length,
      latest,
    }
  })

  return (
    <div className="space-y-6">
      <div>
        <p className="mb-2 text-xs font-semibold uppercase tracking-widest text-cyan-400">
          Endpoint Visibility
        </p>

        <h2 className="text-3xl font-bold text-white">
          Assets
        </h2>

        <p className="mt-2 text-sm text-slate-400">
          Endpoints observed in imported security events.
        </p>
      </div>

      {error && (
        <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-400">
          {error}
        </div>
      )}

      <div className="grid gap-4 md:grid-cols-3">
        {[
          {
            label: 'Observed Assets',
            value: assets.length,
            icon: Monitor,
          },
          {
            label: 'Security Findings',
            value: alerts.length,
            icon: Activity,
          },
          {
            label: 'Assets with High-Risk Findings',
            value: assets.filter(asset => asset.high > 0).length,
            icon: ShieldAlert,
          },
        ].map(metric => (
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

      <div className="grid gap-5 lg:grid-cols-2">
        {assets.map(asset => (
          <section
            key={asset.name}
            className="rounded-xl border border-slate-800 bg-[#0d1524] p-6"
          >
            <div className="flex items-center gap-4">
              <div className="rounded-xl bg-cyan-500/10 p-3 text-cyan-400">
                {asset.platform === 'Windows' ? (
                  <Monitor size={26} />
                ) : (
                  <Server size={26} />
                )}
              </div>

              <div>
                <h3 className="text-lg font-semibold text-white">
                  {asset.name}
                </h3>

                <p className="text-xs text-slate-400">
                  {asset.hostname || asset.name}
                </p>
              </div>
            </div>

            <dl className="mt-6 grid grid-cols-2 gap-5">
              <div>
                <dt className="text-xs text-slate-500">
                  Platform
                </dt>
                <dd className="mt-1 text-sm text-white">
                  {asset.platform}
                </dd>
              </div>

              <div>
                <dt className="text-xs text-slate-500">
                  Visibility
                </dt>
                <dd className="mt-1 text-sm text-cyan-400">
                  Observed in SIEM data
                </dd>
              </div>

              <div>
                <dt className="text-xs text-slate-500">
                  Total Findings
                </dt>
                <dd className="mt-1 text-xl font-bold text-white">
                  {asset.total}
                </dd>
              </div>

              <div>
                <dt className="text-xs text-slate-500">
                  High / Critical
                </dt>
                <dd className={`mt-1 text-xl font-bold ${
                  asset.high > 0
                    ? 'text-red-400'
                    : 'text-slate-300'
                }`}>
                  {asset.high}
                </dd>
              </div>
            </dl>

            <div className="mt-6 border-t border-slate-800 pt-4">
              <p className="text-xs text-slate-500">
                Latest observed finding
              </p>

              <p className="mt-2 text-sm text-slate-200">
                {asset.latest.title}
              </p>

              <p className="mt-1 text-xs text-slate-500">
                {new Date(
                  asset.latest.timestamp
                ).toLocaleString()}
              </p>

              <Link
                to={`/alerts/${asset.latest.id}`}
                className="mt-4 flex items-center gap-1 text-sm text-cyan-400 hover:text-cyan-300"
              >
                Investigate latest finding
                <ChevronRight size={16} />
              </Link>
            </div>
          </section>
        ))}
      </div>

      {loading && (
        <p className="text-sm text-slate-400">
          Loading assets...
        </p>
      )}

      {!loading && !error && assets.length === 0 && (
        <p className="text-sm text-slate-400">
          No assets observed. Import security events to begin.
        </p>
      )}

      <div className="rounded-lg border border-slate-800 bg-[#0d1524] p-4 text-xs leading-relaxed text-slate-500">
        Asset visibility and platform classifications are
        inferred from imported security findings. This page
        does not represent a live agent inventory or endpoint
        connectivity status.
      </div>
    </div>
  )
}