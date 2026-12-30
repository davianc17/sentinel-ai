import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { escapeMarkdownText, formatIncidentReport } from '../src/utils/report.ts'
import type { AlertDetail, Investigation } from '../src/types/security.ts'

function makeAlert(overrides: Partial<AlertDetail> = {}): AlertDetail {
  return {
    id: 42,
    event_id: 'ev-42',
    timestamp: '2026-12-29T15:00:00.000000Z',
    normalized_timestamp: '2026-12-29T15:00:00.000000Z',
    original_timestamp: '2026-12-29T15:00:00Z',
    original_severity: '10',
    origin: 'synthetic',
    source_key: 'sentinel-demo',
    imported_at: '2026-12-29T15:05:00.000000Z',
    agent_name: 'ws-01',
    hostname: 'ws-01.example.test',
    title: 'Synthetic logon failure',
    severity: 'high',
    rule_id: '60122',
    event_code: '4625',
    integration: 'windows',
    source_ip: '192.0.2.10',
    username: 'demo-user',
    message: 'Failed logon attempt.',
    mitre_tactic: 'Credential Access',
    mitre_technique: 'T1110',
    status: 'new',
    disposition: null,
    analyst_notes: null,
    raw_data: {},
    raw_document: null,
    ...overrides,
  }
}

function makeStructuredInvestigation(overrides: Partial<Investigation> = {}): Investigation {
  return {
    id: 7,
    alert_id: 42,
    provider: 'ollama',
    model: 'qwen3:8b',
    duration_seconds: 1.25,
    created_at: '2026-12-29T15:06:00Z',
    analysis: {
      schema_version: '2',
      risk_level: 'low',
      assessment: 'inconclusive',
      observed_facts: ['e06', 'e09'],
      inferred_conclusions: [],
      hypotheses: [{ text: 'Typo during testing.', evidence_ids: ['e06'] }],
      investigation_steps: ['Check surrounding auth events.'],
      recommended_actions: ['Verify user intent.'],
      uncertainties: ['Single event does not prove compromise.'],
      insufficient_evidence: true,
    },
    evidence_snapshot: [
      { evidence_id: 'e06', field: 'event_code', value: '4625', truncated: false },
      { evidence_id: 'e09', field: 'username', value: 'demo-user', truncated: false },
    ],
    assessment_schema_version: '2',
    prompt_version: '2',
    evidence_projection_version: '1',
    analysis_timestamp: '2026-12-29T15:06:00Z',
    ...overrides,
  }
}

describe('escapeMarkdownText', () => {
  it('flattens newlines and escapes Markdown control characters', () => {
    const raw = '# Heading\r\n[click](https://example.test) <script>*bold* `code` | !'
    const escaped = escapeMarkdownText(raw)
    assert.equal(escaped.includes('\n'), false)
    assert.equal(escaped.includes('\r'), false)
    assert.equal(escaped.includes('\\# Heading'), true)
    assert.equal(escaped.includes('\\[click\\]\\(https\\://example\\.test\\)'), true)
    assert.equal(escaped.includes('\\<script\\>\\*bold\\* \\`code\\` \\| \\!'), true)
  })
})

describe('formatIncidentReport', () => {
  it('includes saved analyst status, disposition, and escaped notes', () => {
    const alert = makeAlert({
      status: 'reviewed',
      disposition: 'benign',
      analyst_notes: '## Verified\nApproved maintenance [ticket](https://example.test)',
    })
    const report = formatIncidentReport(alert, makeStructuredInvestigation(), '2026-12-30T12:00:00Z')
    assert.equal(report.includes('- Review Status: Reviewed'), true)
    assert.equal(report.includes('- Status: reviewed'), true)
    assert.equal(report.includes('- Saved Disposition: benign'), true)
    assert.equal(
      report.includes('- Analyst Notes: \\#\\# Verified Approved maintenance \\[ticket\\]\\(https\\://example\\.test\\)'),
      true
    )
    assert.equal(report.includes('## Verified'), false)
  })

  it('uses safe defaults when analyst review has not been saved', () => {
    const report = formatIncidentReport(makeAlert(), makeStructuredInvestigation(), '2026-12-30T12:00:00Z')
    assert.equal(report.includes('- Review Status: Pending human verification'), true)
    assert.equal(report.includes('- Status: new'), true)
    assert.equal(report.includes('- Saved Disposition: Unreviewed'), true)
    assert.equal(report.includes('- Analyst Notes: None recorded.'), true)
  })

  it('resolves schema v2 observed_facts IDs from the evidence snapshot', () => {
    const report = formatIncidentReport(makeAlert(), makeStructuredInvestigation(), '2026-12-30T12:00:00Z')
    assert.equal(report.includes('1. \\[e06\\] event\\_code\\: 4625'), true)
    assert.equal(report.includes('2. \\[e09\\] username\\: demo\\-user'), true)
  })

  it('renders legacy investigations without a snapshot', () => {
    const legacy: Investigation = {
      ...makeStructuredInvestigation(),
      evidence_snapshot: null,
      assessment_schema_version: null,
      prompt_version: null,
      evidence_projection_version: null,
      analysis_timestamp: null,
      analysis: {
        summary: 'Legacy summary line.',
        risk_level: 'low',
        assessment: 'likely_benign',
        evidence: ['Original evidence item'],
        possible_benign_explanations: ['Routine check'],
        mitre_analysis: 'None',
        investigation_steps: ['Verify locally'],
        remediation_steps: ['Close if benign'],
        uncertainties: ['Limited context'],
      },
    }
    const report = formatIncidentReport(makeAlert(), legacy, '2026-12-30T12:00:00Z')
    assert.equal(report.includes('- Assessment version: Legacy'), true)
    assert.equal(report.includes('### Executive summary'), true)
    assert.equal(report.includes('Legacy summary line\\.'), true)
  })
})
