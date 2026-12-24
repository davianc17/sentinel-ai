
import type {
  Alert,
  AlertDetail,
  Investigation,
  HealthResponse,
  AIHealthResponse,
  ImportResponse,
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

  importAlerts: (documents: Record<string, unknown>[]) =>
    request<ImportResponse>('/api/alerts/import', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(documents),
    }),
}
