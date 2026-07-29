import { Badge } from '@/components/ui/badge'
import { severityLabel, severityVariant, vulnTypeLabel } from '@/lib/vuln'
import { cn } from '@/lib/utils'

const severityClass: Record<string, string> = {
  critical: 'bg-red-950/50 text-red-400 border-red-700/60',
  high: 'bg-orange-950/40 text-orange-400 border-orange-700/60',
  medium: 'bg-yellow-900/40 text-yellow-400 border-yellow-700/60',
  low: 'bg-slate-800/60 text-slate-300 border-slate-600/60',
  default: 'bg-muted text-muted-foreground border-border',
}

export function SeverityBadge({ severity }: { severity: string | null | undefined }) {
  if (!severity) return null
  const v = severityVariant(severity)
  return (
    <Badge variant="outline" className={cn('font-mono text-xs shrink-0', severityClass[v])}>
      {severityLabel(severity)}
    </Badge>
  )
}

export function VulnTypeBadge({ vulnType }: { vulnType: string | null | undefined }) {
  return (
    <Badge variant="outline" className="font-mono text-xs shrink-0 bg-muted/40 text-foreground border-border">
      {vulnTypeLabel(vulnType)}
    </Badge>
  )
}

/** 受影响组件标签（discover 标注） */
export function ComponentBadge({ component }: { component: string | null | undefined }) {
  if (!component?.trim()) return null
  return (
    <Badge
      variant="outline"
      className="font-mono text-xs shrink-0 bg-sky-950/40 text-sky-300 border-sky-700/50"
      title={`组件：${component.trim()}`}
    >
      {component.trim()}
    </Badge>
  )
}
