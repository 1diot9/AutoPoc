import { memo, useCallback, useEffect, useMemo, useRef, useState, startTransition } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { Download, Package, Search } from 'lucide-react'
import { api, vulnDisplayName, type HostStats, type VulnerabilityListItem } from '../api'
import VulnDetailPanel from '../components/VulnDetailPanel'
import { KbExportDialog } from '@/components/KbExportDialog'
import { StatusBadge } from '@/components/StatusBadge'
import { SeverityBadge, VulnTypeBadge, ComponentBadge } from '@/components/VulnBadges'
import { ComponentFilterCombobox } from '@/components/ComponentFilterCombobox'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Separator } from '@/components/ui/separator'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { vulnMatchesQuery } from '@/lib/fuzzy'
import {
  VULN_STATUS_FILTER_OPTIONS,
  vulnStatusGroup,
  type VulnStatusFilter,
} from '@/lib/status'
import { SEVERITY_LABELS, normalizeVulnTypeFilter, runtimeLabel, VULN_TYPE_LABELS } from '@/lib/vuln'
import { formatDateTime } from '@/lib/utils'

type SeverityFilter = 'all' | keyof typeof SEVERITY_LABELS
type StatusFilter = 'all' | VulnStatusFilter
type VulnTypeFilter = 'all' | keyof typeof VULN_TYPE_LABELS

const SEVERITY_FILTER_OPTIONS: { value: SeverityFilter; label: string }[] = [
  { value: 'all', label: '全部严重度' },
  ...Object.entries(SEVERITY_LABELS).map(([value, label]) => ({
    value: value as SeverityFilter,
    label,
  })),
]

const STATUS_FILTER_OPTIONS: { value: StatusFilter; label: string }[] = [
  { value: 'all', label: '全部状态' },
  ...VULN_STATUS_FILTER_OPTIONS.map((o) => ({ value: o.value, label: o.label })),
]

const VULN_TYPE_FILTER_OPTIONS: { value: VulnTypeFilter; label: string }[] = [
  { value: 'all', label: '全部类型' },
  ...Object.entries(VULN_TYPE_LABELS).map(([value, label]) => ({
    value: value as VulnTypeFilter,
    label,
  })),
]

function listFingerprint(rows: VulnerabilityListItem[]): string {
  return rows
    .map(
      (v) =>
        `${v.id}:${v.updated_at}:${v.status}:${v.target_url ?? ''}:${v.vuln_type ?? ''}:${v.runtime ?? ''}`,
    )
    .join('|')
}

type VulnRowProps = {
  v: VulnerabilityListItem
  selected: boolean
  checked: boolean
  onSelect: (id: number) => void
  onToggleChecked: (id: number, next?: boolean) => void
}

const VulnRow = memo(function VulnRow({
  v,
  selected,
  checked,
  onSelect,
  onToggleChecked,
}: VulnRowProps) {
  return (
    <div
      className={`flex items-start gap-2 rounded-md px-2 py-2 transition-colors text-sm ${
        selected ? 'bg-muted ring-1 ring-primary/40' : 'hover:bg-muted/60'
      }`}
    >
      <Checkbox
        className="mt-0.5"
        checked={checked}
        onCheckedChange={(next) => onToggleChecked(v.id, next === true)}
        onClick={(e) => e.stopPropagation()}
      />
      <button type="button" className="min-w-0 flex-1 text-left" onClick={() => onSelect(v.id)}>
        <div className="flex items-center justify-between gap-1.5 mb-0.5">
          <code className="text-xs font-mono truncate" title={v.identifier}>
            {vulnDisplayName(v)}
          </code>
          <StatusBadge status={v.status} />
        </div>
        <div className="flex flex-wrap items-center gap-1 mb-0.5">
          <ComponentBadge component={v.component} />
          <VulnTypeBadge vulnType={v.vuln_type} />
          <SeverityBadge severity={v.severity} />
        </div>
        <div className="text-xs text-muted-foreground line-clamp-1">{v.title}</div>
        {v.target_url && (
          <div className="text-xs text-muted-foreground/70 truncate mt-0.5">{v.target_url}</div>
        )}
        <div
          className="text-[11px] text-muted-foreground/60 tabular-nums mt-0.5"
          title={v.updated_at}
        >
          修改 {formatDateTime(v.updated_at)}
        </div>
      </button>
    </div>
  )
})

export default function VulnsPage() {
  const { id } = useParams()
  const navigate = useNavigate()
  const [vulnRows, setVulnRows] = useState<VulnerabilityListItem[]>([])
  const [stats, setStats] = useState<HostStats | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [selectedId, setSelectedId] = useState<number | null>(id ? Number(id) : null)
  const [checkedIds, setCheckedIds] = useState<Set<number>>(new Set())
  const [downloading, setDownloading] = useState(false)
  const [exportOpen, setExportOpen] = useState<null | 'selected' | 'completed'>(null)
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>('all')
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all')
  const [vulnTypeFilter, setVulnTypeFilter] = useState<VulnTypeFilter>('all')
  const [runtimeFilter, setRuntimeFilter] = useState<string>('all')
  const [componentFilter, setComponentFilter] = useState<string>('all')
  const [searchQuery, setSearchQuery] = useState('')
  const listFpRef = useRef('')
  const statsFpRef = useRef('')

  const refresh = async () => {
    const [v, s] = await Promise.all([api.listVulns(), api.stats()])
    const nextFp = listFingerprint(v)
    if (nextFp !== listFpRef.current) {
      listFpRef.current = nextFp
      startTransition(() => setVulnRows(v))
    }
    const nextStatsFp = `${s.cpu_percent}|${s.memory_used_gb}|${s.docker_containers_running}|${s.docker_containers_total}`
    if (nextStatsFp !== statsFpRef.current) {
      statsFpRef.current = nextStatsFp
      setStats(s)
    }
  }

  useEffect(() => {
    refresh().catch((e) => setError(String(e)))
    const t = setInterval(() => refresh().catch(() => undefined), 5000)
    return () => clearInterval(t)
  }, [])

  useEffect(() => {
    const routeId = id ? Number(id) : null
    if (routeId) {
      setSelectedId(routeId)
      return
    }
    if (!selectedId && vulnRows.length > 0) {
      // 先让侧栏列表完成绘制，再挂载详情（report Markdown 较重）
      startTransition(() => setSelectedId(vulnRows[0].id))
    }
  }, [id, vulnRows, selectedId])

  const componentOptions = useMemo(() => {
    const set = new Set<string>()
    for (const v of vulnRows) {
      const c = v.component?.trim()
      if (c) set.add(c)
    }
    return [...set].sort((a, b) => a.localeCompare(b, 'en', { sensitivity: 'base' }))
  }, [vulnRows])

  const runtimeOptions = useMemo(() => {
    const set = new Set<string>()
    for (const v of vulnRows) {
      const rt = v.runtime?.trim()
      if (rt) set.add(rt)
    }
    return [...set].sort((a, b) => a.localeCompare(b, 'en', { sensitivity: 'base' }))
  }, [vulnRows])

  useEffect(() => {
    if (componentFilter !== 'all' && !componentOptions.includes(componentFilter)) {
      setComponentFilter('all')
    }
  }, [componentFilter, componentOptions])

  useEffect(() => {
    if (runtimeFilter !== 'all' && !runtimeOptions.includes(runtimeFilter)) {
      setRuntimeFilter('all')
    }
  }, [runtimeFilter, runtimeOptions])

  const sorted = useMemo(() => {
    let rows = vulnRows
    if (searchQuery.trim()) {
      rows = rows.filter((v) => vulnMatchesQuery(v, searchQuery))
    }
    if (severityFilter !== 'all') {
      rows = rows.filter((v) => (v.severity || '').toLowerCase() === severityFilter)
    }
    if (statusFilter !== 'all') {
      rows = rows.filter((v) => vulnStatusGroup(v.status) === statusFilter)
    }
    if (componentFilter !== 'all') {
      rows = rows.filter((v) => (v.component || '').trim() === componentFilter)
    }
    if (vulnTypeFilter !== 'all') {
      rows = rows.filter((v) => normalizeVulnTypeFilter(v.vuln_type) === vulnTypeFilter)
    }
    if (runtimeFilter !== 'all') {
      rows = rows.filter((v) => (v.runtime || '').trim() === runtimeFilter)
    }
    return [...rows].sort((a, b) => b.id - a.id)
  }, [vulnRows, searchQuery, severityFilter, statusFilter, componentFilter, vulnTypeFilter, runtimeFilter])

  const completedCount = useMemo(
    () => vulnRows.filter((v) => v.status === 'completed').length,
    [vulnRows],
  )
  const checkedCount = checkedIds.size
  const allVisibleChecked = sorted.length > 0 && sorted.every((v) => checkedIds.has(v.id))
  const hasActiveFilter =
    Boolean(searchQuery.trim()) ||
    severityFilter !== 'all' ||
    statusFilter !== 'all' ||
    vulnTypeFilter !== 'all' ||
    runtimeFilter !== 'all' ||
    componentFilter !== 'all'
  const severityFilterLabel =
    SEVERITY_FILTER_OPTIONS.find((o) => o.value === severityFilter)?.label ?? '全部严重度'
  const statusFilterDisplay =
    STATUS_FILTER_OPTIONS.find((o) => o.value === statusFilter)?.label ?? '全部状态'
  const vulnTypeFilterLabel =
    VULN_TYPE_FILTER_OPTIONS.find((o) => o.value === vulnTypeFilter)?.label ?? '全部类型'
  const runtimeFilterLabel =
    runtimeFilter === 'all' ? '全部运行时' : runtimeLabel(runtimeFilter)

  const toggleChecked = useCallback((vulnId: number, next?: boolean) => {
    setCheckedIds((prev) => {
      const copy = new Set(prev)
      const shouldCheck = next ?? !copy.has(vulnId)
      if (shouldCheck) copy.add(vulnId)
      else copy.delete(vulnId)
      return copy
    })
  }, [])

  const toggleCheckAll = (next: boolean) => {
    if (!next) {
      setCheckedIds(new Set())
      return
    }
    setCheckedIds(new Set(sorted.map((v) => v.id)))
  }

  const onSelectVuln = useCallback(
    (vulnId: number) => {
      setSelectedId(vulnId)
      navigate(`/vulns/${vulnId}`)
    },
    [navigate],
  )

  const runDownload = async (action: () => Promise<void>) => {
    setDownloading(true)
    setError(null)
    try {
      await action()
      return true
    } catch (e) {
      setError(String(e))
      return false
    } finally {
      setDownloading(false)
    }
  }

  return (
    <div className="flex h-[calc(100vh-3.25rem)] overflow-hidden">
      <aside className="w-72 shrink-0 flex flex-col border-r border-border bg-background">
        <div className="px-3 pt-3 pb-2 shrink-0 space-y-1.5">
          <div className="flex items-center justify-between">
            <span className="text-sm font-semibold">漏洞目录</span>
            <span className="text-xs text-muted-foreground">
              {hasActiveFilter
                ? `${sorted.length} / ${vulnRows.length} 条`
                : `${sorted.length} 条`}
            </span>
          </div>
          {stats && (
            <div className="flex gap-3 font-mono text-xs text-muted-foreground">
              <span>
                CPU <b className="text-foreground">{stats.cpu_percent.toFixed(0)}%</b>
              </span>
              <span>
                MEM <b className="text-foreground">{stats.memory_used_gb}G</b>
              </span>
              <span>
                Docker{' '}
                <b className="text-foreground">
                  {stats.docker_containers_running}/{stats.docker_containers_total}
                </b>
              </span>
            </div>
          )}
          <div className="grid grid-cols-1 gap-1.5">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="搜索 CVE / 简介 / 组件…"
                className="h-7 pl-7 text-xs"
                aria-label="搜索漏洞"
              />
            </div>
            <ComponentFilterCombobox
              options={componentOptions}
              value={componentFilter}
              onValueChange={setComponentFilter}
            />
            <Select
              value={vulnTypeFilter}
              onValueChange={(value) => {
                if (value == null) return
                setVulnTypeFilter(value as VulnTypeFilter)
              }}
            >
              <SelectTrigger size="sm" className="w-full">
                <SelectValue placeholder="按漏洞类型筛选">{vulnTypeFilterLabel}</SelectValue>
              </SelectTrigger>
              <SelectContent alignItemWithTrigger={false} align="start" className="w-(--anchor-width)">
                {VULN_TYPE_FILTER_OPTIONS.map((opt) => (
                  <SelectItem key={opt.value} value={opt.value}>
                    {opt.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Select
              value={runtimeFilter}
              onValueChange={(value) => {
                if (value == null) return
                setRuntimeFilter(value)
              }}
            >
              <SelectTrigger size="sm" className="w-full">
                <SelectValue placeholder="按运行时筛选">{runtimeFilterLabel}</SelectValue>
              </SelectTrigger>
              <SelectContent alignItemWithTrigger={false} align="start" className="w-(--anchor-width)">
                <SelectItem value="all">全部运行时</SelectItem>
                {runtimeOptions.map((rt) => (
                  <SelectItem key={rt} value={rt}>
                    {runtimeLabel(rt)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Select
              value={severityFilter}
              onValueChange={(value) => {
                if (value == null) return
                setSeverityFilter(value as SeverityFilter)
              }}
            >
              <SelectTrigger size="sm" className="w-full">
                <SelectValue placeholder="按严重度筛选">{severityFilterLabel}</SelectValue>
              </SelectTrigger>
              <SelectContent alignItemWithTrigger={false} align="start" className="w-(--anchor-width)">
                {SEVERITY_FILTER_OPTIONS.map((opt) => (
                  <SelectItem key={opt.value} value={opt.value}>
                    {opt.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Select
              value={statusFilter}
              onValueChange={(value) => {
                if (value == null) return
                setStatusFilter(value as StatusFilter)
              }}
            >
              <SelectTrigger size="sm" className="w-full">
                <SelectValue placeholder="按状态筛选">{statusFilterDisplay}</SelectValue>
              </SelectTrigger>
              <SelectContent alignItemWithTrigger={false} align="start" className="w-(--anchor-width)">
                {STATUS_FILTER_OPTIONS.map((opt) => (
                  <SelectItem key={opt.value} value={opt.value}>
                    {opt.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="flex flex-wrap gap-1.5 pt-0.5">
            <Button
              size="sm"
              variant="outline"
              className="h-7 px-2 text-xs"
              disabled={downloading || checkedCount === 0}
              title={checkedCount === 0 ? '请先勾选漏洞' : `导出选中 ${checkedCount} 条为 kb/ 知识库包`}
              onClick={() => setExportOpen('selected')}
            >
              <Download className="size-3" />
              导出选中{checkedCount > 0 ? ` (${checkedCount})` : ''}
            </Button>
            <Button
              size="sm"
              variant="outline"
              className="h-7 px-2 text-xs"
              disabled={downloading || completedCount === 0}
              title={
                completedCount === 0
                  ? '暂无 completed 漏洞'
                  : `导出 ${completedCount} 条已完成为可提交的 kb/ 知识库包`
              }
              onClick={() => setExportOpen('completed')}
            >
              <Package className="size-3" />
              导出知识库{completedCount > 0 ? ` (${completedCount})` : ''}
            </Button>
          </div>
          {sorted.length > 0 && (
            <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
              <Checkbox
                checked={allVisibleChecked}
                onCheckedChange={(v) => toggleCheckAll(v === true)}
              />
              全选当前列表
              {checkedCount > 0 && (
                <button
                  type="button"
                  className="text-primary hover:underline ml-auto"
                  onClick={() => setCheckedIds(new Set())}
                >
                  清空
                </button>
              )}
            </label>
          )}
          <p className="text-xs text-muted-foreground">
            自动流水线请前往{' '}
            <Link to="/auto" className="text-primary hover:underline">
              自动模式
            </Link>
            ；新建任务请前往{' '}
            <Link to="/jobs" className="text-primary hover:underline">
              任务列表
            </Link>
          </p>
          {error && <p className="text-xs text-destructive break-all">{error}</p>}
        </div>

        <Separator />

        <div className="flex-1 min-h-0 overflow-y-auto overscroll-contain px-2 py-2 space-y-1">
          {sorted.length === 0 && !error && (
            <p className="text-xs text-muted-foreground px-2 py-1">
              {vulnRows.length === 0 ? '暂无漏洞。' : '当前筛选条件下无匹配漏洞。'}
            </p>
          )}
          {sorted.map((v) => (
            <VulnRow
              key={v.id}
              v={v}
              selected={selectedId === v.id}
              checked={checkedIds.has(v.id)}
              onSelect={onSelectVuln}
              onToggleChecked={toggleChecked}
            />
          ))}
        </div>
      </aside>

      <main className="flex-1 min-w-0 overflow-y-auto bg-background/50">
        {selectedId ? (
          <div className="p-4">
            <VulnDetailPanel
              vulnId={selectedId}
              onDeleted={(id) => {
                setCheckedIds((prev) => {
                  const next = new Set(prev)
                  next.delete(id)
                  return next
                })
                setSelectedId(null)
                navigate('/vulns', { replace: true })
                refresh().catch(() => undefined)
              }}
            />
          </div>
        ) : (
          <div className="flex items-center justify-center h-full text-muted-foreground text-sm">
            请选择一个漏洞查看详情
          </div>
        )}
      </main>
      <KbExportDialog
        open={exportOpen !== null}
        onOpenChange={(open) => {
          if (!open && !downloading) setExportOpen(null)
        }}
        title={
          exportOpen === 'selected'
            ? `导出选中（${checkedCount}）`
            : `导出知识库（${completedCount}）`
        }
        busy={downloading}
        onConfirm={async (parts) => {
          const mode = exportOpen
          if (!mode) return
          const ok = await runDownload(() =>
            mode === 'selected'
              ? api.downloadVulnPacks([...checkedIds], parts)
              : api.downloadCompletedPacks(parts),
          )
          if (ok) setExportOpen(null)
        }}
      />
    </div>
  )
}
