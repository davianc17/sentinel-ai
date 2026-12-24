
const styles: Record<string, string> = {
  critical: 'bg-red-600/15 text-red-500 border-red-600/20',
  high: 'bg-red-500/10 text-red-400 border-red-500/20',
  medium: 'bg-yellow-500/10 text-yellow-400 border-yellow-500/20',
  low: 'bg-cyan-500/10 text-cyan-400 border-cyan-500/20',
  informational: 'bg-slate-500/10 text-slate-400 border-slate-500/20',
}

export default function SeverityBadge({
  severity,
}: {
  severity: string
}) {
  return (
    <span
      className={`inline-flex rounded-md border px-2.5 py-1 text-xs font-semibold uppercase ${
        styles[severity.toLowerCase()] ||
        styles.informational
      }`}
    >
      {severity}
    </span>
  )
}
