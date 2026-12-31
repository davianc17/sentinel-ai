
export type TelemetryOrigin = 'synthetic' | 'operational' | 'unknown'

export interface Alert {
  id: number
  event_id: string
  timestamp: string
  normalized_timestamp: string
  original_timestamp: string
  original_severity: string | null
  origin: TelemetryOrigin
  source_key: string
  imported_at: string | null
  agent_name: string
  hostname: string | null
  title: string
  severity: string
  rule_id: string | null
  event_code: string | null
  integration: string | null
  source_ip: string | null
  username: string | null
  message: string | null
  mitre_tactic: string | null
  mitre_technique: string | null
  status: string
  disposition: 'benign' | 'suspicious' | 'confirmed' | 'inconclusive' | 'unreviewed' | null
  analyst_notes: string | null
}

export interface AlertDetail extends Alert {
  raw_data: Record<string, unknown>
  raw_document: Record<string, unknown> | null
}

export interface AlertPage {
  items: Alert[]
  next_cursor: number | null
}

export interface DashboardSummary {
  severity_counts: Record<string, number>
  origin_counts: Partial<Record<TelemetryOrigin, number>>
  total_alerts: number
  observed_assets: number
  investigated_alerts: number
  recent_alerts: Alert[]
  correlation_cases?: number
  unreviewed_correlation_cases?: number
}

export interface WazuhSourceStatus {
  source_key: string
  completed_until: string | null
  last_success_at: string | null
  newest_finding_at: string | null
  window_in_progress: boolean
}

export interface LegacyAlertAnalysis {
  summary: string
  risk_level: 'low' | 'medium' | 'high' | 'critical'
  assessment:
    | 'likely_benign'
    | 'suspicious'
    | 'likely_malicious'
    | 'inconclusive'
  evidence: string[]
  possible_benign_explanations: string[]
  mitre_analysis: string
  investigation_steps: string[]
  remediation_steps: string[]
  uncertainties: string[]
}

export interface EvidenceClaim {
  text: string
  evidence_ids: string[]
}

export interface StructuredAlertAnalysis {
  schema_version: '2'
  risk_level: 'low' | 'medium' | 'high' | 'critical'
  assessment: 'likely_benign' | 'suspicious' | 'likely_malicious' | 'inconclusive'
  observed_facts: string[]
  inferred_conclusions: EvidenceClaim[]
  hypotheses: EvidenceClaim[]
  investigation_steps: string[]
  recommended_actions: string[]
  uncertainties: string[]
  insufficient_evidence: boolean
}

export type AlertAnalysis = LegacyAlertAnalysis | StructuredAlertAnalysis

export interface Investigation {
  id: number
  alert_id: number
  provider: string
  model: string
  duration_seconds: number
  created_at: string
  analysis: AlertAnalysis
  evidence_snapshot: { evidence_id: string; field: string; value: string; truncated: boolean }[] | null
  assessment_schema_version: string | null
  prompt_version: string | null
  evidence_projection_version: string | null
  analysis_timestamp: string | null
}

export interface HealthResponse {
  status: string
  database: string
}

export interface ImportResponse {
  imported: number
  duplicates: number
  failed: number
  errors: string[]
}

export interface AIHealthResponse {
  provider: string
  model: string
  status: string
  model_available: boolean
}

export interface AssetSummary {
  name: string
  hostname: string | null
  platform: 'Windows' | 'Linux' | 'Mixed evidence' | 'Unknown'
  total: number
  high: number
  latest_alert_id: number
  latest_title: string
  latest_timestamp: string
  latest_normalized_timestamp: string
}

export interface AssetsResponse {
  items: AssetSummary[]
  total_assets: number
  total_findings: number
  assets_with_high_risk: number
}

export interface InvestigationSummary {
  id: number
  alert_id: number
  provider: string
  model: string
  duration_seconds: number
  created_at: string
  risk_level: string
  assessment: string
  alert_title: string | null
  agent_name: string | null
}

export interface InvestigationPage {
  items: InvestigationSummary[]
  next_cursor: number | null
  total_investigations: number
  unique_alerts: number
  average_duration_seconds: number
}

export interface CorrelationCaseSummary {
  id: number
  case_key: string
  rule_id: string
  rule_version: string
  rule_name?: string
  origin: TelemetryOrigin
  source_key: string
  destination_host: string
  source_ip: string
  target_account: string
  occurrence_start: string
  occurrence_end: string
  observed_failure_records: number
  observed_success_records: number
  coverage_status: string
  endpoint_telemetry_completeness: string
  explanation: string
  analyst_disposition: string
  analyst_notes: string | null
  created_at: string
  updated_at: string
}

export interface CorrelationCasePage {
  items: CorrelationCaseSummary[]
  next_cursor: number | null
}

export interface CorrelationEvidenceItem {
  alert_id: number
  finding_event_id: string
  origin: TelemetryOrigin
  source_key: string
  title: string
  agent_name: string
  severity: string
  event_time_utc_nanos: string | null
  normalized_timestamp: string
  auth_role: string
  outcome: string
  mechanism: string | null
}

export interface CorrelationCaseDetail extends CorrelationCaseSummary {
  supporting_alert_ids: number[]
  supporting_finding_ids: string[]
  supporting_evidence: CorrelationEvidenceItem[]
  companion_evidence?: CorrelationEvidenceItem[]
  supporting_evidence_incomplete: boolean
  companion_scan_truncated: boolean
  caveat: string
}

export interface CorrelationAssessment {
  id: number
  case_id: number
  provider: string
  model: string
  duration_seconds: number
  analysis: StructuredAlertAnalysis
  evidence_snapshot: { evidence_id: string; field: string; value: string; truncated: boolean }[]
  assessment_schema_version: string
  prompt_version: string
  evidence_projection_version: string
  analysis_timestamp: string
  created_at: string
}
