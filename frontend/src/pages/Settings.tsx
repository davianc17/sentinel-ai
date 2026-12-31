import { useEffect, useState } from 'react'
import {
  BrainCircuit,
  Database,
  Upload,
  RefreshCw,
  ShieldCheck,
  LoaderCircle,
} from 'lucide-react'
import { api } from '../services/api'
import type {
  AIHealthResponse,
  HealthResponse,
  ImportResponse,
  TelemetryOrigin,
  WazuhSourceStatus,
} from '../types/security'
import { formatReadableUtc } from '../utils/labels'

export default function Settings() {
  const [health, setHealth] =
    useState<HealthResponse | null>(null)

  const [aiHealth, setAIHealth] =
    useState<AIHealthResponse | null>(null)

  const [wazuhSources, setWazuhSources] =
    useState<WazuhSourceStatus[] | null>(null)

  const [files, setFiles] = useState<File[]>([])
  const [origin, setOrigin] = useState<TelemetryOrigin>('unknown')
  const [sourceKey, setSourceKey] = useState('manual')
  const [result, setResult] =
    useState<ImportResponse | null>(null)

  const [loading, setLoading] = useState(true)
  const [importing, setImporting] = useState(false)
  const [healthError, setHealthError] = useState('')
  const [importError, setImportError] = useState('')

  async function refreshHealth() {

    const [backend, ai, sources] = await Promise.allSettled([
      api.getHealth(),
      api.getAIHealth(),
      api.getWazuhSources(),
    ])

    setHealthError('')
    if (backend.status === 'fulfilled') {
      setHealth(backend.value)
    }

    if (ai.status === 'fulfilled') {
      setAIHealth(ai.value)
    }

    setWazuhSources(sources.status === 'fulfilled' ? sources.value : null)

    if (
      backend.status === 'rejected' ||
      ai.status === 'rejected'
    ) {
      setHealthError(
        'Unable to retrieve one or more health checks.'
      )
    }

    setLoading(false)
  }

  function handleRefresh() {
    setLoading(true)
    setHealthError('')
    setHealth(null)
    setAIHealth(null)
    void refreshHealth()
  }

  useEffect(() => {
    void Promise.resolve().then(() => refreshHealth())
  }, [])

  async function importFiles() {
    setImporting(true)
    setImportError('')
    setResult(null)

    try {
      const documents: Record<string, unknown>[] = []

      for (const file of files) {
        if (file.size > 10 * 1024 * 1024) {
          throw new Error(
            `${file.name} exceeds the 10 MB file limit.`
          )
        }

        const content = await file.text()
        const parsed = JSON.parse(
          content.replace(/^\uFEFF/, '')
        )

        const entries = Array.isArray(parsed)
          ? parsed
          : [parsed]

        for (const entry of entries) {
          if (
            !entry ||
            typeof entry !== 'object' ||
            Array.isArray(entry)
          ) {
            throw new Error(
              `Invalid alert document in ${file.name}`
            )
          }

          documents.push(entry)
        }
      }

      if (documents.length === 0) {
        throw new Error('No alert documents found.')
      }

      if (!/^[a-z0-9][a-z0-9._-]{0,79}$/.test(sourceKey)) {
        throw new Error('Source key must start with a lowercase letter or digit and contain only lowercase letters, digits, dots, hyphens or underscores.')
      }
      const response = await api.importAlerts(documents, origin, sourceKey)
      setResult(response)

    } catch (err) {
      setImportError(
        err instanceof Error
          ? err.message
          : 'Alert import failed'
      )
    } finally {
      setImporting(false)
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <p className="mb-2 text-xs font-semibold uppercase tracking-widest text-cyan-400">
            System Administration
          </p>

          <h2 className="text-3xl font-bold text-white">
            Settings
          </h2>

          <p className="mt-2 text-sm text-slate-400">
            System health, local inference and data ingestion.
          </p>
        </div>

        <button
          onClick={handleRefresh}
          disabled={loading}
          className="flex items-center gap-2 rounded-lg border border-slate-700 px-4 py-2 text-sm text-slate-300 hover:bg-slate-800"
        >
          <RefreshCw
            size={16}
            className={loading ? 'animate-spin' : ''}
          />
          Refresh Status
        </button>
      </div>

      {healthError && (
        <p className="rounded-lg border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-400">
          {healthError}
        </p>
      )}

      <div className="grid gap-5 lg:grid-cols-2">
        <section className="rounded-xl border border-slate-800 bg-[#0d1524] p-6">
          <h3 className="flex items-center gap-3 font-semibold text-white">
            <Database size={22} className="text-cyan-400" />
            Backend Infrastructure
          </h3>

          <dl className="mt-6 space-y-4 text-sm">
            <div className="flex justify-between">
              <dt className="text-slate-400">API</dt>
              <dd className={
                health?.status === 'healthy'
                  ? 'text-emerald-400'
                  : 'text-slate-400'
              }>
                {loading
                  ? 'Checking...'
                  : health?.status || 'Unavailable'}
              </dd>
            </div>

            <div className="flex justify-between">
              <dt className="text-slate-400">Database</dt>
              <dd className="text-slate-200">SQLite</dd>
            </div>

            <div className="flex justify-between">
              <dt className="text-slate-400">Connection</dt>
              <dd className={
                health?.database === 'connected'
                  ? 'text-emerald-400'
                  : 'text-slate-400'
              }>
                {loading
                  ? 'Checking...'
                  : health?.database || 'Unavailable'}
              </dd>
            </div>
          </dl>
        </section>

        <section className="rounded-xl border border-slate-800 bg-[#0d1524] p-6">
          <h3 className="flex items-center gap-3 font-semibold text-white">
            <BrainCircuit
              size={22}
              className="text-cyan-400"
            />
            AI Inference Engine
          </h3>

          <dl className="mt-6 space-y-4 text-sm">
            <div className="flex justify-between">
              <dt className="text-slate-400">Provider</dt>
              <dd className="capitalize text-slate-200">
                {aiHealth?.provider || 'Unavailable'}
              </dd>
            </div>

            <div className="flex justify-between">
              <dt className="text-slate-400">Model</dt>
              <dd className="font-mono text-slate-200">
                {aiHealth?.model || 'Unavailable'}
              </dd>
            </div>

            <div className="flex justify-between">
              <dt className="text-slate-400">Status</dt>
              <dd className={
                aiHealth?.status === 'ready'
                  ? 'text-emerald-400'
                  : 'text-amber-400'
              }>
                {loading
                  ? 'Checking...'
                  : aiHealth?.status.replaceAll('_', ' ')
                    || 'Unavailable'}
              </dd>
            </div>

            <div className="flex justify-between">
              <dt className="text-slate-400">
                Model installed
              </dt>
              <dd className="text-slate-200">
                {aiHealth
                  ? aiHealth.model_available ? 'Yes' : 'No'
                  : 'Unknown'}
              </dd>
            </div>
          </dl>
        </section>
      </div>

      <section className="rounded-xl border border-slate-800 bg-[#0d1524] p-6">
        <h3 className="flex items-center gap-3 font-semibold text-white">
          <Upload size={22} className="text-cyan-400" />
          Import Security Findings
        </h3>

        <p className="mt-3 text-sm text-slate-400">
          Upload individual Wazuh JSON findings or JSON
          arrays containing multiple findings.
          Each batch supports up to 500 findings and a 10 MiB JSON request.
          Reuse the same origin and source key when importing from the same feed.
        </p>

        <div className="mt-5 rounded-xl border border-dashed border-slate-700 bg-[#080e19] p-6">
          <div className="mb-5 flex flex-wrap gap-4 text-sm text-slate-300">
            <label className="flex flex-col gap-2">
              Telemetry origin
              <select value={origin} disabled={importing} onChange={e => setOrigin(e.target.value as TelemetryOrigin)} className="rounded-lg border border-slate-700 bg-[#0d1524] px-3 py-2">
                <option value="unknown">Unknown origin</option>
                <option value="synthetic">Synthetic or demo</option>
                <option value="operational">Operational</option>
              </select>
            </label>
            <label className="flex flex-col gap-2">
              Source key
              <input value={sourceKey} maxLength={80} disabled={importing} onChange={e => setSourceKey(e.target.value)} className="rounded-lg border border-slate-700 bg-[#0d1524] px-3 py-2" />
            </label>
          </div>
          <p className="mb-4 text-xs text-slate-400">Select Synthetic or demo only for data created for testing. New AI analysis is available for synthetic telemetry.</p>
          <input
            type="file"
            accept=".json,application/json"
            multiple
            disabled={importing}
            onChange={e => {
              setFiles(Array.from(e.target.files || []))
              setResult(null)
              setImportError('')
            }}
            className="w-full text-sm text-slate-400 file:mr-4 file:rounded-lg file:border-0 file:bg-cyan-500/10 file:px-4 file:py-2 file:text-cyan-400"
          />

          {files.length > 0 && (
            <div className="mt-4 space-y-2">
              {files.map((file, index) => (
                <p
                  key={`${file.name}-${index}`}
                  className="text-xs text-slate-400"
                >
                  {file.name} ·
                  {' '}{(file.size / 1024).toFixed(1)} KB
                </p>
              ))}
            </div>
          )}

          <button
            onClick={() => void importFiles()}
            disabled={importing || files.length === 0}
            className="mt-5 flex items-center gap-2 rounded-lg bg-cyan-500 px-5 py-3 text-sm font-semibold text-slate-950 hover:bg-cyan-400"
          >
            {importing ? (
              <LoaderCircle
                size={18}
                className="animate-spin"
              />
            ) : (
              <Upload size={18} />
            )}

            {importing
              ? 'Importing...'
              : 'Import Selected Files'}
          </button>
        </div>

        {importError && (
          <p className="mt-4 text-sm text-red-400">
            {importError}
          </p>
        )}

        {result && (
          <div className="mt-5 space-y-4">
            <div className="grid grid-cols-3 gap-3">
              {[
                {
                  label: 'Imported',
                  value: result.imported,
                  color: 'text-emerald-400',
                },
                {
                  label: 'Duplicates',
                  value: result.duplicates,
                  color: 'text-amber-400',
                },
                {
                  label: 'Failed',
                  value: result.failed,
                  color: 'text-red-400',
                },
              ].map(item => (
                <div
                  key={item.label}
                  className="rounded-lg border border-slate-800 bg-[#080e19] p-4"
                >
                  <p className="text-xs text-slate-400">
                    {item.label}
                  </p>

                  <p className={`mt-2 text-2xl font-bold ${item.color}`}>
                    {item.value}
                  </p>
                </div>
              ))}
            </div>

            {result.errors.map((error, index) => (
              <p key={index} className="text-xs text-red-400">
                {error}
              </p>
            ))}
          </div>
        )}
      </section>

      <section className="rounded-xl border border-slate-800 bg-[#0d1524] p-6">
        <h3 className="flex items-center gap-3 font-semibold text-white">
          <Database size={22} className="text-cyan-400" />
          Persisted Wazuh Connector State (Read-Only)
        </h3>
        <p className="mt-2 text-xs text-slate-400">
          Shows locally stored checkpoint metadata only. Does not initiate live Wazuh requests or expose credentials.
          Connector freshness reflects completed polls, not endpoint connectivity or complete telemetry.
        </p>
        {loading ? (
          <p className="mt-4 text-sm text-slate-400">Loading locally stored checkpoints…</p>
        ) : wazuhSources === null ? (
          <p className="mt-4 text-sm text-red-400">Unable to load connector checkpoints.</p>
        ) : wazuhSources.length === 0 ? (
          <p className="mt-4 text-sm text-slate-400">No persisted Wazuh connector checkpoints in this database.</p>
        ) : (
          <div className="mt-4 space-y-3">
            {wazuhSources.map(src => (
              <div key={src.source_key} className="rounded-lg border border-slate-800 bg-[#080e19] p-4 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-sm text-cyan-400">{src.source_key}</span>
                  <span className={src.window_in_progress ? 'text-amber-400' : 'text-slate-300'}>
                    {src.window_in_progress ? 'Incomplete window saved' : src.completed_until ? 'Completed window saved' : 'No completed window'}
                  </span>
                </div>
                <dl className="mt-3 grid gap-2 sm:grid-cols-3 text-slate-300">
                  <div>
                    <dt className="text-slate-400">Completed until</dt>
                    <dd className="mt-0.5 font-mono">{formatReadableUtc(src.completed_until)}</dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">Last success</dt>
                    <dd className="mt-0.5 font-mono">{formatReadableUtc(src.last_success_at)}</dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">Newest finding</dt>
                    <dd className="mt-0.5 font-mono">{formatReadableUtc(src.newest_finding_at)}</dd>
                  </div>
                </dl>
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="rounded-xl border border-slate-800 bg-[#0d1524] p-6">
        <h3 className="flex items-center gap-3 font-semibold text-white">
          <ShieldCheck
            size={22}
            className="text-cyan-400"
          />
          Privacy and Deployment
        </h3>

        <p className="mt-4 text-sm leading-relaxed text-slate-400">
          Sentinel is designed for local deployment.
          With the default Ollama configuration, security
          evidence and AI inference remain on your machine.
          No external AI API key is required.
        </p>

        <p className="mt-3 text-xs text-slate-500">
          Version 0.1.0 | Local development environment
        </p>
      </section>
    </div>
  )
}

