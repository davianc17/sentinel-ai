import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { GitMerge, ShieldAlert, Clock, ArrowUpRight } from 'lucide-react'
import { api } from '../services/api'
import type { CorrelationCaseDetail, CorrelationCasePage } from '../types/security'
import SeverityBadge from '../components/alerts/SeverityBadge'

export default function Correlations() {
  const [page, setPage] = useState<CorrelationCasePage | null>(null)
  const [cursors, setCursors] = useState<number[]>([])
  const [ruleId, setRuleId] = useState('')
  const [origin, setOrigin] = useState('')
  const [disposition, setDisposition] = useState('')
  const [selectedId, setSelectedId] = useState<number | null>(null)
  const [detail, setDetail] = useState<CorrelationCaseDetail | null>(null)
  const [loadingList, setLoadingList] = useState(true)
  const [loadingDetail, setLoadingDetail] = useState(false)
  const [error, setError] = useState('')
  const [reviewDisposition, setReviewDisposition] = useState('unreviewed')
  const [reviewNotes, setReviewNotes] = useState('')
  const [saving, setSaving] = useState(false)

  const cursor = cursors.at(-1) ?? null

  useEffect(() => {
    const controller = new AbortController()
    api.getCorrelationCases({ rule_id: ruleId, origin, disposition }, cursor, controller.signal)
      .then(result => {
        if (controller.signal.aborted) return
        setPage(result)
        setError('')
        setSelectedId(prev => (prev === null && result.items.length > 0 ? result.items[0].id : prev))
      })
      .catch(err => {
        if (!controller.signal.aborted) {
          setError(err instanceof Error ? err.message : 'Failed to load correlation cases')
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoadingList(false)
      })
    return () => controller.abort()
  }, [ruleId, origin, disposition, cursor])

  useEffect(() => {
    if (selectedId === null) return
    let active = true
    api.getCorrelationCase(selectedId)
      .then(item => {
        if (!active) return
        setDetail(item)
        setReviewDisposition(item.analyst_disposition)
        setReviewNotes(item.analyst_notes || '')
      })
      .catch(err => {
        if (active) setError(err instanceof Error ? err.message : 'Failed to load case detail')
      })
      .finally(() => {
        if (active) setLoadingDetail(false)
      })
    return () => { active = false }
  }, [selectedId])

  function selectCase(id: number) {
    if (id === selectedId) return
    setLoadingDetail(true)
    setSelectedId(id)
  }

  function resetFilters(setter: (v: string) => void, value: string) {
    setLoadingList(true)
    setDetail(null)
    setSelectedId(null)
    setCursors([])
    setter(value)
  }

  async function saveReview() {
    if (selectedId === null) return
    setSaving(true)
    setError('')
    try {
      const updated = await api.updateCorrelationCaseReview(selectedId, {
        analyst_disposition: reviewDisposition,
        analyst_notes: reviewNotes,
      })
      setDetail(prev => prev ? { ...prev, ...updated } : prev)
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
          value={ruleId}
          aria-label="Filter by rule"
          onChange={e => resetFilters(setRuleId, e.target.value)}
          className="rounded-lg border border-slate-700 bg-[#0d1524] px-3 py-2 text-sm"
        >
          <option value="">All rules</option>
          <option value="CORR-001">CORR-001</option>
          <option value="CORR-002">CORR-002</option>
        </select>
        <select
          value={origin}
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
          value={disposition}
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
            {items.map(item => (
              <button
                key={item.id}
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
                <p className="mt-2 text-sm font-medium text-slate-200">{item.target_account}</p>
                <p className="mt-1 text-xs text-slate-400">
                  {item.destination_host} · {item.source_ip}
                </p>
                <p className="mt-1 text-xs text-slate-500">
                  {item.observed_failure_records} fail · {item.observed_success_records} success · {item.analyst_disposition}
                </p>
              </button>
            ))}
          </div>
          <div className="flex items-center justify-between border-t border-slate-800 px-4 py-3 text-xs text-slate-400">
            <span>Page {cursors.length + 1}</span>
            <div className="flex gap-3 text-cyan-400">
              <button type="button" disabled={!cursors.length || loadingList} onClick={() => setCursors(cursors.slice(0, -1))} className="disabled:text-slate-600">Previous</button>
              <button type="button" disabled={page?.next_cursor === null || page === null || loadingList} onClick={() => { if (page?.next_cursor !== null && page) setCursors([...cursors, page.next_cursor]) }} className="disabled:text-slate-600">Next</button>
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
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-lg font-semibold text-white">
                    {detail.rule_id} · {detail.target_account}
                  </h3>
                  <span className="rounded bg-slate-800 px-2.5 py-1 text-xs text-slate-300">
                    Coverage: {detail.coverage_status}
                  </span>
                </div>
                <p className="mt-3 text-sm text-slate-300">{detail.explanation}</p>
                <p className="mt-2 text-xs text-slate-500">
                  Endpoint telemetry completeness: {detail.endpoint_telemetry_completeness} · Source: {detail.source_key} ({detail.origin})
                </p>
                <p className="mt-2 flex items-center gap-1.5 text-xs text-slate-400">
                  <Clock size={14} /> {detail.occurrence_start} → {detail.occurrence_end}
                </p>
              </div>

              <div className="rounded-xl border border-slate-800 bg-[#0d1524] p-5">
                <h4 className="mb-4 font-semibold text-white">Supporting Authentication Timeline</h4>
                <div className="space-y-3">
                  {detail.supporting_evidence.map(ev => (
                    <div key={ev.alert_id} className="rounded-lg border border-slate-800 bg-[#080e19] p-3 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono text-slate-400">{ev.event_time_utc_nanos || ev.normalized_timestamp}</span>
                        <div className="flex items-center gap-2">
                          <span className="rounded bg-slate-800 px-2 py-0.5 text-slate-300">{ev.auth_role}</span>
                          <SeverityBadge severity={ev.severity} />
                        </div>
                      </div>
                      <p className="mt-2 text-sm text-slate-200">{ev.title}</p>
                      <div className="mt-1 flex items-center justify-between text-slate-500">
                        <span>{ev.outcome} · {ev.mechanism || 'unspecified'} · {ev.agent_name}</span>
                        <Link to={`/alerts/${ev.alert_id}`} className="inline-flex items-center gap-1 text-cyan-400 hover:text-cyan-300">
                          Alert #{ev.alert_id} <ArrowUpRight size={13} />
                        </Link>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              <div className="rounded-xl border border-slate-800 bg-[#0d1524] p-5">
                <h4 className="font-semibold text-white">Analyst Disposition</h4>
                <label className="mt-3 block text-xs text-slate-400">
                  Disposition
                  <select value={reviewDisposition} onChange={e => setReviewDisposition(e.target.value)} className="mt-1 w-full rounded-lg border border-slate-700 bg-[#080e19] px-3 py-2 text-sm text-slate-200">
                    <option value="unreviewed">Unreviewed</option>
                    <option value="benign">Benign</option>
                    <option value="suspicious">Suspicious</option>
                    <option value="confirmed">Confirmed</option>
                    <option value="inconclusive">Inconclusive</option>
                  </select>
                </label>
                <label className="mt-3 block text-xs text-slate-400">
                  Notes
                  <textarea value={reviewNotes} maxLength={10000} rows={3} onChange={e => setReviewNotes(e.target.value)} className="mt-1 w-full rounded-lg border border-slate-700 bg-[#080e19] p-3 text-sm text-slate-200" />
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
