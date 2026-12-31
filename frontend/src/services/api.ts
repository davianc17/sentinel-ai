
import type {
  Alert,
  AlertDetail,
  Investigation,
  HealthResponse,
  AIHealthResponse,
  ImportResponse,
  AlertPage,
  AssetsResponse,
  CorrelationAssessment,
  CorrelationCaseDetail,
  CorrelationCasePage,
  CorrelationCaseSummary,
  DashboardSummary,
  InvestigationPage,
  TelemetryOrigin,
  WazuhSourceStatus,
} from '../types/security'

async function request<T>(
  path: string,
  options?: RequestInit
): Promise<T> {
  const response = await fetch(path, options)

  if (!response.ok) {
    const error = await response.json().catch(() => null)

    throw new Error(
      typeof error?.detail === 'string'
        ? error.detail
        : `Request failed (${response.status})`
    )
  }

  return response.json() as Promise<T>
}

export const api = {
  getHealth: () =>
    request<HealthResponse>('/health'),

  getAIHealth: () =>
    request<AIHealthResponse>('/health/ai'),

  getDashboard: () => request<DashboardSummary>('/api/dashboard'),

  getWazuhSources: () => request<WazuhSourceStatus[]>('/api/wazuh-sources'),

  getAssets: () => request<AssetsResponse>('/api/assets'),

  getInvestigationsPage: (
    search: string,
    cursor: number | null,
    signal: AbortSignal
  ) => {
    const params = new URLSearchParams()
    if (search.trim()) params.set('search', search.trim())
    if (cursor !== null) params.set('cursor', String(cursor))
    const query = params.toString()
    return request<InvestigationPage>(
      `/api/investigations-page${query ? `?${query}` : ''}`,
      { signal }
    )
  },

  getAlertAgents: () => request<string[]>('/api/alert-agents'),

  getAlertPage: (
    filters: Record<string, string>, cursor: number | null, signal: AbortSignal
  ) => {
    const params = new URLSearchParams()
    for (const [key, value] of Object.entries(filters)) {
      if (value) params.set(key, value)
    }
    if (cursor !== null) params.set('cursor', String(cursor))
    return request<AlertPage>(`/api/alert-page?${params}`, { signal })
  },

  getAlerts: (severity?: string, agentName?: string) => {
    const params = new URLSearchParams()

    if (severity) params.set('severity', severity)
    if (agentName) params.set('agent_name', agentName)

    const query = params.toString()

    return request<Alert[]>(
      `/api/alerts${query ? `?${query}` : ''}`
    )
  },

  getAllInvestigations: () =>
    request<Investigation[]>('/api/investigations'),

  getAlert: (id: number) =>
    request<AlertDetail>(`/api/alerts/${id}`),

  analyzeAlert: (id: number) =>
    request<Investigation>(
      `/api/alerts/${id}/analyze`,
      { method: 'POST' }
    ),

  getInvestigations: (id: number) =>
    request<Investigation[]>(
      `/api/alerts/${id}/investigations`
    ),

  importAlerts: (
    documents: Record<string, unknown>[], origin: TelemetryOrigin, sourceKey: string
  ) =>
    request<ImportResponse>(`/api/alerts/import?${new URLSearchParams({
      origin, source_key: sourceKey,
    })}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(documents),
    }),
  updateReview: (id: number, review: { disposition: string; analyst_notes: string }) =>
    request<Alert>(`/api/alerts/${id}/review`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(review),
    }),

  getCorrelationCases: (
    filters: Record<string, string>,
    cursor: number | null,
    signal: AbortSignal
  ) => {
    const params = new URLSearchParams()
    for (const [key, value] of Object.entries(filters)) {
      if (value) params.set(key, value)
    }
    if (cursor !== null) params.set('cursor', String(cursor))
    const query = params.toString()
    return request<CorrelationCasePage>(
      `/api/correlation-cases${query ? `?${query}` : ''}`,
      { signal }
    )
  },

  getCorrelationCase: (id: number, signal: AbortSignal) =>
    request<CorrelationCaseDetail>(`/api/correlation-cases/${id}`, { signal }),

  updateCorrelationCaseReview: (
    id: number,
    review: { analyst_disposition: string; analyst_notes: string }
  ) =>
    request<CorrelationCaseSummary>(`/api/correlation-cases/${id}/review`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(review),
    }),

  getCorrelationAssessments: (id: number, signal: AbortSignal) =>
    request<CorrelationAssessment[]>(`/api/correlation-cases/${id}/assessments`, { signal }),

  analyzeCorrelationCase: (id: number, signal: AbortSignal) =>
    request<CorrelationAssessment>(`/api/correlation-cases/${id}/analyze`, {
      method: 'POST',
      signal,
    }),
}
