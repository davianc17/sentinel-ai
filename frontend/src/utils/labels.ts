const RULE_NAME_MAP: Record<string, string> = {
  'CORR-001': 'Repeated SSH password failures',
  'CORR-002': 'SSH password failures followed by success',
}

const COVERAGE_LABELS: Record<string, string> = {
  complete_ingested_findings_only: 'Ingested findings complete (endpoint telemetry not guaranteed)',
  insufficient: 'Insufficient coverage — evaluation abstained',
}

const ROLE_LABELS: Record<string, string> = {
  primary_attempt: 'Primary record',
  companion: 'Companion (not counted)',
  contextual: 'Contextual',
  excluded: 'Excluded',
  ambiguous: 'Ambiguous',
}

export function ruleDisplayName(ruleId: string, provided?: string): string {
  return provided?.trim() || RULE_NAME_MAP[ruleId] || ruleId
}

export function coverageLabel(status: string): string {
  return COVERAGE_LABELS[status] || status.replaceAll('_', ' ')
}

export function telemetryCompletenessLabel(status: string): string {
  if (status === 'unknown_not_guaranteed') {
    return 'Unknown / not guaranteed (endpoint drops possible)'
  }
  return status.replaceAll('_', ' ')
}

export function authRoleLabel(role: string): string {
  return ROLE_LABELS[role] || role.replaceAll('_', ' ')
}

export function formatReadableUtc(isoTimestamp: string | null | undefined): string {
  if (!isoTimestamp) return 'Unknown'
  const date = new Date(isoTimestamp)
  if (Number.isNaN(date.getTime())) return isoTimestamp
  return date.toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC')
}
