
import { useEffect, useState } from 'react'
import {
  Link,
  useParams,
  useSearchParams,
} from 'react-router-dom'
import {
  ArrowLeft,
  BrainCircuit,
  LoaderCircle,
  FileJson,
  History,
  Download,
} from 'lucide-react'
import { api } from '../services/api'
import type {
  AlertDetail,
  Investigation,
} from '../types/security'
import SeverityBadge from '../components/alerts/SeverityBadge'
import AnalysisPanel from '../components/investigations/AnalysisPanel'
import { downloadIncidentReport } from '../utils/report'

export default function AlertInvestigation() {
  const { id } = useParams()
  const alertId = id && /^\d+$/.test(id) ? Number(id) : NaN
  const isValidAlertId = Number.isSafeInteger(alertId) && alertId > 0
  const [searchParams] = useSearchParams()
  const requestedParam = searchParams.get('investigation')
  const requestedInvestigation =
    requestedParam && /^\d+$/.test(requestedParam)
      ? Number(requestedParam)
      : NaN
  const [alert, setAlert] = useState<AlertDetail | null>(null)
  const [history, setHistory] = useState<Investigation[]>([])
  const [selected, setSelected] = useState<Investigation | null>(null)
  const [loading, setLoading] = useState(true)
  const [analyzing, setAnalyzing] = useState(false)
  const [showRaw, setShowRaw] = useState(false)
  const [error, setError] = useState('')
  const [disposition, setDisposition] = useState('unreviewed')
  const [notes, setNotes] = useState('')
  const [savingReview, setSavingReview] = useState(false)

  useEffect(() => {
    let active = true

    async function load() {
      setLoading(true)
      setError('')
      setAlert(null)
      setHistory([])
      setSelected(null)

      if (!isValidAlertId) {
        setError('Invalid alert ID.')
        setLoading(false)
        return
      }

      try {
        const [detail, investigations] = await Promise.all([
          api.getAlert(alertId),
          api.getInvestigations(alertId),
        ])

        if (!active) return

        setAlert(detail)
        setDisposition(detail.disposition || 'unreviewed')
        setNotes(detail.analyst_notes || '')
        setHistory(investigations)
        setSelected(
            investigations.find(
                item => item.id === requestedInvestigation
            ) || investigations[0] || null
            )
    } catch (err) {
        if (active) {
          setError(
            err instanceof Error
              ? err.message
              : 'Failed to load investigation'
          )
        }
      } finally {
        if (active) setLoading(false)
      }
    }

    void load()

    return () => {
      active = false
    }
  }, [alertId, isValidAlertId, requestedInvestigation])

  async function runAnalysis() {
    setAnalyzing(true)
    setError('')

    try {
      const result = await api.analyzeAlert(alertId)

      setHistory(previous => [result, ...previous])
      setSelected(result)
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'AI analysis failed'
      )
    } finally {
      setAnalyzing(false)
    }
  }

  async function saveReview() {
    setSavingReview(true)
    setError('')
    try {
      const updated = await api.updateReview(alertId, {
        disposition,
        analyst_notes: notes,
      })
      setAlert(previous => previous ? { ...previous, ...updated } : previous)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save analyst review')
    } finally {
      setSavingReview(false)
    }
  }

  if (loading) {
    return (
      <p className="text-sm text-slate-400">
        Loading investigation...
      </p>
    )
  }

  if (!alert) {
    return (
      <div className="space-y-4">
        <Link to="/alerts" className="text-cyan-400">
          Back to alerts
        </Link>
        <p className="text-red-400">
          {error || 'Alert not found'}
        </p>
      </div>
    )
  }

  const metadata = [
    ['Asset', alert.agent_name],
    ['Hostname', alert.hostname],
    ['Username', alert.username],
    ['Source IP', alert.source_ip],
    ['Event Code', alert.event_code],
    ['Integration', alert.integration],
    ['MITRE Tactic', alert.mitre_tactic],
    ['MITRE Technique', alert.mitre_technique],
    ['Status', alert.status],
    ['Telemetry origin', alert.origin],
    ['Source key', alert.source_key],
    ['Original finding timestamp', alert.original_timestamp],
    ['Normalized finding timestamp (UTC)', alert.normalized_timestamp],
    ['Original severity', alert.original_severity],
    ['Imported into Sentinel', alert.imported_at ? new Date(alert.imported_at).toLocaleString() : 'Unknown'],
  ]

  return (
    <div className="space-y-6">
      <Link
        to="/alerts"
        className="inline-flex items-center gap-2 text-sm text-slate-400 hover:text-cyan-400"
      >
        <ArrowLeft size={16} />
        Back to security alerts
      </Link>

      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <p className="mb-2 text-xs font-semibold uppercase tracking-widest text-cyan-400">
            Alert #{String(alert.id).padStart(3, '0')}
          </p>

          <h2 className="text-2xl font-bold text-white">
            {alert.title}
          </h2>

          <p className="mt-2 text-sm text-slate-400">
            Evidence review and AI-assisted incident triage
          </p>
        </div>

        {alert.origin === 'synthetic' ? <button
          onClick={() => void runAnalysis()}
          disabled={analyzing}
          className="flex items-center gap-2 rounded-lg bg-cyan-500 px-5 py-3 text-sm font-semibold text-slate-950 hover:bg-cyan-400"
        >
          {analyzing ? (
            <LoaderCircle size={18} className="animate-spin" />
          ) : (
            <BrainCircuit size={18} />
          )}

          {analyzing ? 'Analyzing...' : 'Run AI Analysis'}
        </button> : (
          <p className="text-sm text-slate-400">New AI analysis is available for synthetic telemetry only.</p>
        )}
      </div>

      {error && (
        <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-400">
          {error}
        </div>
      )}

      {analyzing && (
        <div className="rounded-lg border border-cyan-500/20 bg-cyan-500/5 p-4 text-sm text-cyan-300">
          Analyzing security evidence using the local Ollama model.
          This may take several seconds.
        </div>
      )}

      <div className="grid items-start gap-6 xl:grid-cols-5">
        <div className="space-y-5 xl:col-span-2">
          <section className="rounded-xl border border-slate-800 bg-[#0d1524] p-5">
            <h3 className="font-semibold text-white">
              Original Alert
            </h3>

            <div className="mb-5 mt-4">
              <SeverityBadge severity={alert.severity} />
            </div>

            <dl className="space-y-4">
              {metadata.map(([label, value]) => (
                <div key={label}>
                  <dt className="text-xs text-slate-500">
                    {label}
                  </dt>

                  <dd className="mt-1 break-words text-sm text-slate-200">
                    {value || 'Not available'}
                  </dd>
                </div>
              ))}
            </dl>
          </section>

          <section className="rounded-xl border border-slate-800 bg-[#0d1524] p-5">
            <h3 className="font-semibold text-white">Analyst Review</h3>
            <label className="mt-4 block text-xs text-slate-500">
              Disposition
              <select value={disposition} onChange={event => setDisposition(event.target.value)} className="mt-2 w-full rounded-lg border border-slate-700 bg-[#080e19] px-3 py-2 text-sm text-slate-200">
                <option value="unreviewed">Unreviewed</option>
                <option value="benign">Benign</option>
                <option value="suspicious">Suspicious</option>
                <option value="confirmed">Confirmed</option>
                <option value="inconclusive">Inconclusive</option>
              </select>
            </label>
            <label className="mt-4 block text-xs text-slate-500">
              Analyst notes
              <textarea value={notes} maxLength={10000} onChange={event => setNotes(event.target.value)} rows={5} className="mt-2 w-full rounded-lg border border-slate-700 bg-[#080e19] p-3 text-sm text-slate-200" />
            </label>
            <button onClick={() => void saveReview()} disabled={savingReview} className="mt-4 rounded-lg bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950 disabled:opacity-50">
              {savingReview ? 'Saving...' : 'Save review'}
            </button>
          </section>

          <section className="rounded-xl border border-slate-800 bg-[#0d1524] p-5">
            <h3 className="mb-4 font-semibold text-white">
              Event Message
            </h3>

            <pre className="max-h-80 overflow-auto whitespace-pre-wrap break-all rounded-lg bg-[#080e19] p-4 text-xs leading-relaxed text-slate-300">
              {alert.message || 'No message available'}
            </pre>

            <button
              onClick={() => setShowRaw(!showRaw)}
              className="mt-4 flex items-center gap-2 text-sm text-cyan-400"
            >
              <FileJson size={16} />
              {showRaw ? 'Hide raw evidence' : 'View raw evidence'}
            </button>

            {showRaw && (
              <pre className="mt-4 max-h-96 overflow-auto rounded-lg bg-[#080e19] p-4 text-xs text-slate-300">
                {JSON.stringify(alert.raw_document ?? alert.raw_data, null, 2)}
              </pre>
            )}
          </section>

          <section className="rounded-xl border border-slate-800 bg-[#0d1524] p-5">
            <h3 className="mb-4 flex items-center gap-2 font-semibold text-white">
              <History size={18} />
              Investigation History
            </h3>

            <div className="space-y-2">
              {history.map(item => (
                <button
                  key={item.id}
                  onClick={() => setSelected(item)}
                  className={`w-full rounded-lg border p-3 text-left ${
                    selected?.id === item.id
                      ? 'border-cyan-500/40 bg-cyan-500/10'
                      : 'border-slate-800 hover:bg-slate-800'
                  }`}
                >
                  <p className="text-sm font-medium">
                    Investigation #{item.id}
                  </p>

                  <p className="mt-1 text-xs text-slate-400">
                    {item.model} · {item.duration_seconds}s
                  </p>

                  <p className="mt-1 text-xs text-slate-500">
                    {new Date(
                      item.created_at.endsWith('Z')
                        ? item.created_at
                        : item.created_at + 'Z'
                    ).toLocaleString()}
                  </p>
                </button>
              ))}

              {history.length === 0 && (
                <p className="text-sm text-slate-500">
                  No saved investigations.
                </p>
              )}
            </div>
          </section>
        </div>

        <div className="min-w-0 xl:col-span-3">
          
{selected ? (
  <div className="space-y-4">
    <div className="flex justify-end">
      <button
        onClick={() =>
          downloadIncidentReport(alert, selected)
        }
        className="flex items-center gap-2 rounded-lg border border-slate-700 bg-[#0d1524] px-4 py-2.5 text-sm text-slate-300 hover:border-cyan-500 hover:text-cyan-400"
      >
        <Download size={17} />
        Export Incident Report
      </button>
    </div>

    <AnalysisPanel investigation={selected} />
  </div>
) : (

            <div className="rounded-xl border border-dashed border-slate-700 p-12 text-center">
              <BrainCircuit
                size={40}
                className="mx-auto mb-4 text-cyan-400"
              />

              <h3 className="font-semibold text-white">
                No AI Investigation Yet
              </h3>

              <p className="mt-2 text-sm text-slate-400">
                Run AI Analysis to generate an evidence-based
                assessment of this security finding.
              </p>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
