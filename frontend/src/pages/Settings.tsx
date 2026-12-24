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
} from '../types/security'

export default function Settings() {
  const [health, setHealth] =
    useState<HealthResponse | null>(null)

  const [aiHealth, setAIHealth] =
    useState<AIHealthResponse | null>(null)

  const [files, setFiles] = useState<File[]>([])
  const [result, setResult] =
    useState<ImportResponse | null>(null)

  const [loading, setLoading] = useState(true)
  const [importing, setImporting] = useState(false)
  const [healthError, setHealthError] = useState('')
  const [importError, setImportError] = useState('')

  async function refreshHealth() {

    const [backend, ai] = await Promise.allSettled([
      api.getHealth(),
      api.getAIHealth(),
    ])

    setHealthError('')
    if (backend.status === 'fulfilled') {
      setHealth(backend.value)
    }

    if (ai.status === 'fulfilled') {
      setAIHealth(ai.value)
    }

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

      const response = await api.importAlerts(documents)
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
          Duplicate events are automatically skipped.
        </p>

        <div className="mt-5 rounded-xl border border-dashed border-slate-700 bg-[#080e19] p-6">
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
                  {file.name} Â·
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

