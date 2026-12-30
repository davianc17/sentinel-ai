
import { BrainCircuit, Clock, ShieldCheck } from 'lucide-react'
import type { Investigation } from '../../types/security'
import SeverityBadge from '../alerts/SeverityBadge'

function ListSection({
  title,
  items,
}: {
  title: string
  items: string[]
}) {
  return (
    <section className="rounded-xl border border-slate-800 bg-[#0d1524] p-5">
      <h3 className="mb-4 font-semibold text-white">
        {title}
      </h3>

      <ul className="space-y-3">
        {items.map((item, index) => (
          <li
            key={index}
            className="flex gap-3 text-sm leading-relaxed text-slate-300"
          >
            <span className="font-mono text-cyan-400">
              {String(index + 1).padStart(2, '0')}
            </span>
            {item}
          </li>
        ))}
      </ul>
    </section>
  )
}

export default function AnalysisPanel({
  investigation,
}: {
  investigation: Investigation
}) {
  const { analysis } = investigation
  const structured = 'observed_facts' in analysis
  const snapshot = investigation.evidence_snapshot ?? []
  const observedFacts = structured
    ? snapshot.filter(item => analysis.observed_facts.includes(item.evidence_id))
    : []

  return (
    <div className="space-y-5">
      <section className="rounded-xl border border-cyan-500/20 bg-[#0d1524] p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <BrainCircuit className="text-cyan-400" />
            <h3 className="font-semibold text-white">
              AI Investigation
            </h3>
          </div>

          <span className="flex items-center gap-2 text-xs text-slate-400">
            <Clock size={14} />
            {investigation.duration_seconds}s
          </span>
        </div>

        <div className="mt-5 grid grid-cols-2 gap-4">
          <div>
            <p className="mb-2 text-xs text-slate-500">
              AI-Assessed Risk
            </p>
            <SeverityBadge severity={analysis.risk_level} />
          </div>

          <div>
            <p className="mb-2 text-xs text-slate-500">
              Assessment
            </p>
            <p className="text-sm font-medium capitalize text-slate-200">
              {analysis.assessment.replaceAll('_', ' ')}
            </p>
          </div>
        </div>

        {structured ? (
          analysis.insufficient_evidence && (
            <p className="mt-4 text-sm text-yellow-200">Insufficient evidence for a disposition.</p>
          )
        ) : (
          <p className="mt-4 text-sm text-slate-300">{analysis.summary}</p>
        )}

        <p className="mt-5 text-xs text-slate-500">
          Generated locally by {investigation.model}
          {' · '}Investigation #{investigation.id}
        </p>
      </section>

      {structured ? (
        <>
          <ListSection title="Observed source values" items={observedFacts.map(
            item => `[${item.evidence_id}] ${item.field}: ${item.value}${item.truncated ? ' (excerpt)' : ''}`,
          )} />
          <ListSection title="AI inferences" items={analysis.inferred_conclusions.map(
            claim => `${claim.text} [${claim.evidence_ids.join(', ')}]`,
          )} />
          <ListSection title="AI hypotheses" items={analysis.hypotheses.map(
            claim => `${claim.text} [${claim.evidence_ids.join(', ')}]`,
          )} />
          <details className="rounded-xl border border-slate-800 bg-[#0d1524] p-5">
            <summary className="cursor-pointer font-semibold">Evidence snapshot</summary>
            <dl className="mt-4 space-y-3 break-words text-sm">
              {snapshot.map(item => (
                <div key={item.evidence_id}>
                  <dt className="text-cyan-400">[{item.evidence_id}] {item.field}{item.truncated && ' (excerpt)'}</dt>
                  <dd className="whitespace-pre-wrap text-slate-300">{item.value}</dd>
                </div>
              ))}
            </dl>
          </details>
        </>
      ) : (
        <>
          <ListSection title="Supporting Evidence" items={analysis.evidence} />
          <ListSection title="Possible Benign Explanations" items={analysis.possible_benign_explanations} />
          <ListSection title="MITRE ATT&CK Analysis" items={[analysis.mitre_analysis]} />
        </>
      )}

      <ListSection
        title="Recommended Investigation Steps"
        items={analysis.investigation_steps}
      />

      <ListSection
        title="Advisory Actions"
        items={structured ? analysis.recommended_actions : analysis.remediation_steps}
      />

      <ListSection
        title="Uncertainties and Missing Evidence"
        items={analysis.uncertainties}
      />

      <div className="flex gap-3 rounded-xl border border-yellow-500/20 bg-yellow-500/5 p-4">
        <ShieldCheck
          size={20}
          className="shrink-0 text-yellow-400"
        />

        <p className="text-xs leading-relaxed text-yellow-200/80">
          AI-generated analysis is advisory and may contain
          factual errors. Verify conclusions against original
          evidence before taking remediation actions.
        </p>
      </div>
    </div>
  )
}
