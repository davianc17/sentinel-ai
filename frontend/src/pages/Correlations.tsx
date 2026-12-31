import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { GitMerge, ShieldAlert, Clock, ArrowUpRight, BrainCircuit, LoaderCircle } from 'lucide-react'
import { api } from '../services/api'
import type { CorrelationAssessment, CorrelationCaseDetail, CorrelationCasePage } from '../types/security'
import SeverityBadge from '../components/alerts/SeverityBadge'
import AnalysisPanel from '../components/investigations/AnalysisPanel'
import {
  authRoleLabel,
  coverageLabel,
  formatReadableUtc,
  ruleDisplayName,
  telemetryCompletenessLabel,
} from '../utils/labels'

export default function Correlations() {
  const [page, setPage] = useState<CorrelationCasePage | null>(null)
  const [cursors, setCursors] = useState<number[]>([])
  const [ruleId, setRuleId] = useState('')
  const [origin, setOrigin] = useState('')
  const [disposition, setDisposition] = useState('')
  const [selectedId, setSelectedId] = useState<number | null>(null)
  const [loadedDetail, setDetail] = useState<CorrelationCaseDetail | null>(null)
  const [failedDetailId, setFailedDetailId] = useState<number | null>(null)
  const [loadingList, setLoadingList] = useState(true)
  const [listRevision, setListRevision] = useState(0)
  const [error, setError] = useState('')
  const [reviewDisposition, setReviewDisposition] = useState('unreviewed')
  const [reviewNotes, setReviewNotes] = useState('')
  const [saving, setSaving] = useState(false)

  const cursor = cursors.at(-1) ?? null
  const detail = loadedDetail?.id === selectedId ? loadedDetail : null
  const loadingDetail = selectedId !== null && !detail && failedDetailId !== selectedId

  useEffect(() => {
    const controller = new AbortController()
    api.getCorrelationCases({ rule_id: ruleId, origin, disposition }, cursor, controller.signal)
      .then(result => {
        if (controller.signal.aborted) return
        setPage(result)
        setError('')
        setSelectedId(prev => result.items.some(item => item.id === prev) ? prev : (result.items[0]?.id ?? null))
      })
      .catch(err => {
        if (!controller.signal.aborted) {
          setPage(null)
          setSelectedId(null)
          setError(err instanceof Error ? err.message : 'Failed to load correlation cases')
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoadingList(false)
      })
    return () => controller.abort()
  }, [ruleId, origin, disposition, cursor, listRevision])

  useEffect(() => {
    if (selectedId === null) return
    const controller = new AbortController()
    api.getCorrelationCase(selectedId, controller.signal)
      .then(item => {
        if (controller.signal.aborted) return
        setFailedDetailId(null)
        setDetail(item)
        setReviewDisposition(item.analyst_disposition)
        setReviewNotes(item.analyst_notes || '')
      })
      .catch(err => {
        if (!controller.signal.aborted) {
          setFailedDetailId(selectedId)
          setError(err instanceof Error ? err.message : 'Failed to load case detail')
        }
      })
    return () => controller.abort()
  }, [selectedId])

  function selectCase(id: number) {
    if (id === selectedId) return
    setFailedDetailId(null)
    setDetail(null)
    setSelectedId(id)
  }

  function resetFilters(setter: (v: string) => void, value: string) {
    navigateList([])
    setter(value)
  }

  function navigateList(nextCursors: number[]) {
    setLoadingList(true)
    setSelectedId(null)
    setDetail(null)
    setFailedDetailId(null)
    setCursors(nextCursors)
  }

  async function saveReview() {
    if (!detail || saving) return
    setSaving(true)
    setError('')
    try {
      const updated = await api.updateCorrelationCaseReview(detail.id, {
        analyst_disposition: reviewDisposition,
        analyst_notes: reviewNotes,
      })
      if (disposition && updated.analyst_disposition !== disposition) {
        navigateList([])
        setListRevision(previous => previous + 1)
        return
      }
      setDetail(prev => prev?.id === updated.id ? { ...prev, ...updated } : prev)
      setPage(prev => prev ? {
        ...prev,
        items: prev.items.map(item => item.id === updated.id ? updated : item),
      } : prev)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save correlation review')
    } finally {
      setSaving(false)
    }
  }

  const items = page?.items ?? []

  return (
    <div className="space-y-6">
      <div>
        <p className="mb-2 text-xs font-semibold uppercase tracking-widest text-cyan-400">
          Deterministic Correlation
        </p>
        <h2 className="text-3xl font-bold text-white">Correlated Investigations</h2>
        <p className="mt-2 text-sm text-slate-400">
          Observed authentication patterns from deterministic rules — kept separate from AI interpretations.
        </p>
      </div>

      <div className="flex gap-3 rounded-xl border border-yellow-500/20 bg-yellow-500/5 p-4 text-xs text-yellow-200/80">
        <ShieldAlert size={18} className="shrink-0 text-yellow-400" />
        <span>
          Rule matches reflect observed authentication patterns in ingested findings only.
          They are not proof of attack, account compromise, or complete endpoint telemetry.
        </span>
      </div>

      {error && (
        <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-400">
          {error}
        </div>
      )}

      <div className="flex flex-wrap gap-3">
        <select
          value={ruleId} disabled={saving}
          aria-label="Filter by rule"
          onChange={e => resetFilters(setRuleId, e.target.value)}
          className="rounded-lg border border-slate-700 bg-[#0d1524] px-3 py-2 text-sm"
        >
          <option value="">All rules</option>
          <option value="CORR-001">CORR-001</option>
          <option value="CORR-002">CORR-002</option>
        </select>
        <select
          value={origin} disabled={saving}
          aria-label="Filter by origin"
          onChange={e => resetFilters(setOrigin, e.target.value)}
          className="rounded-lg border border-slate-700 bg-[#0d1524] px-3 py-2 text-sm"
        >
          <option value="">All origins</option>
          <option value="synthetic">Synthetic demo</option>
          <option value="operational">Operational</option>
          <option value="unknown">Unknown</option>
        </select>
        <select
          value={disposition} disabled={saving}
          aria-label="Filter by disposition"
          onChange={e => resetFilters(setDisposition, e.target.value)}
          className="rounded-lg border border-slate-700 bg-[#0d1524] px-3 py-2 text-sm"
        >
          <option value="">All dispositions</option>
          <option value="unreviewed">Unreviewed</option>
          <option value="benign">Benign</option>
          <option value="suspicious">Suspicious</option>
          <option value="confirmed">Confirmed</option>
          <option value="inconclusive">Inconclusive</option>
        </select>
      </div>

      <div className="grid items-start gap-6 xl:grid-cols-5">
        <section className="rounded-xl border border-slate-800 bg-[#0d1524] xl:col-span-2">
          <div className="border-b border-slate-800 p-4 text-sm font-semibold text-white">
            Cases ({items.length})
          </div>
          {loadingList && <p className="p-6 text-sm text-slate-500">Loading correlation cases...</p>}
          {!loadingList && items.length === 0 && (
            <p className="p-6 text-sm text-slate-500">No persisted correlation cases match your filters.</p>
          )}
          <div className="divide-y divide-slate-800">
            {!loadingList && items.map(item => (
              <button
                key={item.id}
                disabled={saving}
                onClick={() => selectCase(item.id)}
                className={`w-full p-4 text-left hover:bg-slate-800/40 ${
                  selectedId === item.id ? 'bg-cyan-500/10' : ''
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5 font-mono text-xs text-cyan-400">
                    <GitMerge size={14} /> {item.rule_id} v{item.rule_version}
                  </span>
                  <span className={`rounded px-2 py-0.5 text-[10px] uppercase ${
                    item.origin === 'synthetic'
                      ? 'bg-violet-500/15 text-violet-300'
                      : 'bg-amber-500/15 text-amber-300'
                  }`}>
                    {item.origin}
                  </span>
                </div>
                <p className="mt-1.5 text-xs font-medium text-slate-300">
                  {ruleDisplayName(item.rule_id, item.rule_name)}
                </p>
                <p className="mt-1 text-sm font-semibold text-white">{item.target_account}</p>
                <p className="mt-1 text-xs text-slate-400">
                  {item.destination_host} · {item.source_ip}
                </p>
                <p className="mt-1 text-xs text-slate-400">
                  {item.observed_failure_records} fail · {item.observed_success_records} success · {item.analyst_disposition}
                </p>
              </button>
            ))}
          </div>
          <div className="flex items-center justify-between border-t border-slate-800 px-4 py-3 text-xs text-slate-400">
            <span>Page {cursors.length + 1}</span>
            <div className="flex gap-3 text-cyan-400">
              <button type="button" disabled={!cursors.length || loadingList || saving} onClick={() => navigateList(cursors.slice(0, -1))} className="disabled:text-slate-600">Previous</button>
              <button type="button" disabled={page?.next_cursor === null || page === null || loadingList || saving} onClick={() => { if (page?.next_cursor !== null && page) navigateList([...cursors, page.next_cursor]) }} className="disabled:text-slate-600">Next</button>
            </div>
          </div>
        </section>

        <section className="space-y-5 xl:col-span-3">
          {loadingDetail && <p className="rounded-xl border border-slate-800 bg-[#0d1524] p-6 text-sm text-slate-400">Loading case details...</p>}
          {!loadingDetail && !detail && (
            <div className="rounded-xl border border-dashed border-slate-700 p-10 text-center text-sm text-slate-500">
              Select a correlation case to inspect its chronological evidence timeline.
            </div>
          )}
          {!loadingDetail && detail && (
            <>
              <div className="rounded-xl border border-slate-800 bg-[#0d1524] p-5">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <p className="font-mono text-xs text-cyan-400">{detail.rule_id} v{detail.rule_version}</p>
                    <h3 className="mt-1 text-lg font-semibold text-white">
                      {ruleDisplayName(detail.rule_id, detail.rule_name)} — {detail.target_account}
                    </h3>
                  </div>
                  <span className="rounded bg-slate-800 px-2.5 py-1 text-xs text-slate-300">
                    {coverageLabel(detail.coverage_status)}
                  </span>
                </div>
                <p className="mt-3 text-sm text-slate-300">{detail.explanation}</p>
                <p className="mt-2 text-xs text-slate-400">
                  Endpoint telemetry completeness: {telemetryCompletenessLabel(detail.endpoint_telemetry_completeness)} · Source: {detail.source_key} ({detail.origin})
                </p>
                <p className="mt-2 flex flex-wrap items-center gap-1.5 text-xs text-slate-300">
                  <Clock size={14} className="shrink-0 text-cyan-400" />
                  <span title={detail.occurrence_start}>{formatReadableUtc(detail.occurrence_start)}</span>
                  <span>→</span>
                  <span title={detail.occurrence_end}>{formatReadableUtc(detail.occurrence_end)}</span>
                </p>
                <p className="mt-1 font-mono text-[11px] text-slate-400">
                  Exact: {detail.occurrence_start} → {detail.occurrence_end}
                </p>
              </div>

              <div className="rounded-xl border border-slate-800 bg-[#0d1524] p-5">
                <h4 className="mb-1 font-semibold text-white">Supporting Findings ({detail.supporting_evidence.length})</h4>
                <p className="mb-4 text-xs text-slate-400">Multiple findings can support one observed record. Receipt time is shown when occurrence time is unavailable.</p>
                {detail.supporting_evidence_incomplete && <p className="mb-4 text-xs text-amber-300">Some saved finding references could not be verified.</p>}
                <div className="space-y-3">
                  {detail.supporting_evidence.map(ev => (
                    <div key={ev.alert_id} className="rounded-lg border border-slate-800 bg-[#080e19] p-3 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-slate-300" title={ev.event_time_utc_nanos || ev.normalized_timestamp}>
                          {formatReadableUtc(ev.event_time_utc_nanos || ev.normalized_timestamp)}{!ev.event_time_utc_nanos && ' (receipt)'}
                        </span>
                        <div className="flex items-center gap-2">
                          <span className="rounded bg-cyan-500/15 px-2 py-0.5 text-cyan-300">{authRoleLabel(ev.auth_role)}</span>
                          <SeverityBadge severity={ev.severity} />
                        </div>
                      </div>
                      <p className="mt-0.5 font-mono text-[11px] text-slate-400">{ev.event_time_utc_nanos || ev.normalized_timestamp}</p>
                      <p className="mt-2 text-sm text-slate-200">{ev.title}</p>
                      <div className="mt-1 flex items-center justify-between text-slate-400">
                        <span>{ev.outcome} · {ev.mechanism || 'unspecified'} · {ev.agent_name}</span>
                        <Link to={`/alerts/${ev.alert_id}`} className="inline-flex items-center gap-1 text-cyan-400 hover:text-cyan-300">
                          Alert #{ev.alert_id} <ArrowUpRight size={13} />
                        </Link>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {detail.companion_scan_truncated && <p className="text-xs text-amber-300">The bounded companion search was incomplete. More related findings may exist.</p>}
              {(detail.companion_evidence?.length ?? 0) > 0 && (
                <details className="rounded-xl border border-slate-800 bg-[#0d1524] p-5">
                  <summary className="cursor-pointer font-semibold text-white">
                    Related PAM Companion Evidence ({detail.companion_evidence?.length ?? 0}) — not counted toward thresholds
                  </summary>
                  <p className="mt-2 text-xs text-slate-400">
                    Same source, host, IP, account, and occurrence bounds. Displayed separately to preserve provenance without implying one-to-one pairing with primary records.
                  </p>
                  <div className="mt-4 space-y-2">
                    {(detail.companion_evidence ?? []).map(ev => (
                      <div key={ev.alert_id} className="rounded-lg border border-slate-800 bg-[#080e19] p-3 text-xs">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-mono text-slate-400">{ev.event_time_utc_nanos || ev.normalized_timestamp}</span>
                          <span className="rounded bg-slate-800 px-2 py-0.5 text-slate-300">{authRoleLabel(ev.auth_role)}</span>
                        </div>
                        <div className="mt-1 flex items-center justify-between text-slate-300">
                          <span>{ev.title}</span>
                          <Link to={`/alerts/${ev.alert_id}`} className="inline-flex items-center gap-1 text-cyan-400 hover:text-cyan-300">
                            Alert #{ev.alert_id} <ArrowUpRight size={13} />
                          </Link>
                        </div>
                      </div>
                    ))}
                  </div>
                </details>
              )}

              <CaseAssessments key={detail.id} caseId={detail.id} origin={detail.origin} />

              <div className="rounded-xl border border-slate-800 bg-[#0d1524] p-5">
                <h4 className="font-semibold text-white">Analyst Disposition</h4>
                <label className="mt-3 block text-xs text-slate-400">
                  Disposition
                  <select disabled={saving} value={reviewDisposition} onChange={e => setReviewDisposition(e.target.value)} className="mt-1 w-full rounded-lg border border-slate-700 bg-[#080e19] px-3 py-2 text-sm text-slate-200">
                    <option value="unreviewed">Unreviewed</option>
                    <option value="benign">Benign</option>
                    <option value="suspicious">Suspicious</option>
                    <option value="confirmed">Confirmed</option>
                    <option value="inconclusive">Inconclusive</option>
                  </select>
                </label>
                <label className="mt-3 block text-xs text-slate-400">
                  Notes
                  <textarea disabled={saving} value={reviewNotes} maxLength={10000} rows={3} onChange={e => setReviewNotes(e.target.value)} className="mt-1 w-full rounded-lg border border-slate-700 bg-[#080e19] p-3 text-sm text-slate-200" />
                </label>
                <button onClick={() => void saveReview()} disabled={saving} className="mt-3 rounded-lg bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950 disabled:opacity-50">
                  {saving ? 'Saving...' : 'Save case review'}
                </button>
              </div>
            </>
          )}
        </section>
      </div>
    </div>
  )
}

function CaseAssessments({ caseId, origin }: { caseId: number; origin: CorrelationCaseDetail['origin'] }) {
  const [assessments, setAssessments] = useState<CorrelationAssessment[]>([])
  const [selectedAssessment, setSelectedAssessment] = useState<CorrelationAssessment | null>(null)
  const [loading, setLoading] = useState(true)
  const [analyzing, setAnalyzing] = useState(false)
  const [error, setError] = useState('')
  const lifetime = useRef<AbortSignal | null>(null)

  useEffect(() => {
    const controller = new AbortController()
    lifetime.current = controller.signal
    api.getCorrelationAssessments(caseId, controller.signal)
      .then(history => {
        if (controller.signal.aborted) return
        setAssessments(history)
        setSelectedAssessment(history[0] ?? null)
      })
      .catch(err => {
        if (!controller.signal.aborted) {
          setError(err instanceof Error ? err.message : 'Failed to load assessment history')
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })
    return () => controller.abort()
  }, [caseId])

  async function runAIAnalysis() {
    const signal = lifetime.current
    if (!signal || signal.aborted || analyzing || loading) return
    setAnalyzing(true)
    setError('')
    try {
      const created = await api.analyzeCorrelationCase(caseId, signal)
      if (signal.aborted) return
      setAssessments(prev => [created, ...prev].slice(0, 20))
      setSelectedAssessment(created)
    } catch (err) {
      if (!signal.aborted) {
        setError(err instanceof Error ? err.message : 'AI correlation analysis failed')
      }
    } finally {
      if (!signal.aborted) setAnalyzing(false)
    }
  }

  return (
    <div className="rounded-xl border border-slate-800 bg-[#0d1524] p-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 className="font-semibold text-white">AI-Assisted Case Assessment</h4>
        {origin === 'synthetic' ? (
          <button
            onClick={() => void runAIAnalysis()}
            disabled={analyzing || loading}
            className="inline-flex items-center gap-2 rounded-lg bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
          >
            {analyzing ? <LoaderCircle size={15} className="animate-spin" /> : <BrainCircuit size={15} />}
            {analyzing ? 'Analyzing...' : 'Analyze with AI'}
          </button>
        ) : (
          <span className="text-xs text-slate-400">Synthetic telemetry only</span>
        )}
      </div>
      {error && <p role="alert" className="mt-3 text-xs text-red-300">{error}</p>}
      {loading ? (
        <p className="mt-3 text-xs text-slate-400">Loading assessment history...</p>
      ) : assessments.length > 0 ? (
        <div className="mt-4 space-y-4">
          <div className="flex flex-wrap gap-2">
            {assessments.map(a => (
              <button
                key={a.id}
                onClick={() => setSelectedAssessment(a)}
                className={`rounded-md border px-2.5 py-1 text-xs ${
                  selectedAssessment?.id === a.id
                    ? 'border-cyan-500/40 bg-cyan-500/10 text-cyan-300'
                    : 'border-slate-700 text-slate-400 hover:bg-slate-800'
                }`}
              >
                #{a.id} · {a.model} · {a.duration_seconds}s
              </button>
            ))}
          </div>
          {selectedAssessment && (
            <AnalysisPanel
              investigation={{
                ...selectedAssessment,
                alert_id: selectedAssessment.case_id,
              }}
            />
          )}
        </div>
      ) : !error && (
        <p className="mt-3 text-xs text-slate-400">
          No AI assessments saved for this case yet. AI output is advisory and kept separate from deterministic rule results and analyst dispositions.
        </p>
      )}
    </div>
  )
}
