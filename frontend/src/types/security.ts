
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
}

export interface AlertAnalysis {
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

export interface Investigation {
  id: number
  alert_id: number
  provider: string
  model: string
  duration_seconds: number
  created_at: string
  analysis: AlertAnalysis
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
