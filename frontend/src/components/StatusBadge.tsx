import { Badge } from '@/components/ui/badge'
import { statusVariant } from '@/lib/status'
import { cn } from '@/lib/utils'

const variantClass: Record<string, string> = {
  ok: 'bg-green-900/40 text-green-400 border-green-700/60',
  warn: 'bg-yellow-900/40 text-yellow-400 border-yellow-700/60',
  err: 'bg-red-900/40 text-red-400 border-red-700/60',
  default: 'bg-muted text-muted-foreground border-border',
}

export function StatusBadge({ status }: { status: string }) {
  const v = statusVariant(status)
  return (
    <Badge
      variant="outline"
      className={cn('font-mono text-xs shrink-0', variantClass[v])}
    >
      {status}
    </Badge>
  )
}
