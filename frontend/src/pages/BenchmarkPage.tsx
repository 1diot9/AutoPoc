import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  api,
  type BenchmarkQueueItem,
  type BenchmarkRunSummary,
  type BenchmarkStatus,
  type BenchmarkSuite,
  type BenchmarkSwitches,
  type BenchmarkTokenIO,
  type BenchmarkTokensDetail,
  type LogEvent,
  type VulnerabilityListItem,
} from '../api'
import LiveLogPanel from '@/components/LiveLogPanel'
import { BenchmarkRunChartsDialog } from '@/components/BenchmarkRunChartsDialog'
import { useModelPrices } from '@/components/ModelPriceProvider'
import { ComponentFilterCombobox } from '@/components/ComponentFilterCombobox'
import { StatusBadge } from '@/components/StatusBadge'
import { SeverityBadge } from '@/components/VulnBadges'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Separator } from '@/components/ui/separator'
import { BarChart3 } from 'lucide-react'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import {
  VULN_STATUS_FILTER_OPTIONS,
  vulnStatusGroup,
  type VulnStatusFilter,
} from '@/lib/status'
import { SEVERITY_LABELS } from '@/lib/vuln'
import { cn, formatDateTime } from '@/lib/utils'
import { PHASE_ROLE, type UsageRole } from '@/lib/modelPrices'

const DEFAULT_SWITCHES: BenchmarkSwitches = {
  docker_memory: true,
  poc_memory: true,
  reviewer: true,
  observer: true,
}

type SeverityFilter = 'all' | keyof typeof SEVERITY_LABELS
type StatusFilter = 'all' | VulnStatusFilter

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

function groupSelected(vulns: VulnerabilityListItem[], ids: Set<number>) {
  const groups = new Map<string, VulnerabilityListItem[]>()
  for (const v of vulns) {
    if (!ids.has(v.id)) continue
    const key = (v.component || '').trim() || 'unknown'
    const list = groups.get(key) || []
    list.push(v)
    groups.set(key, list)
  }
  return groups
}

function switchesLabel(s: BenchmarkSwitches | null | undefined) {
  if (!s) return '无开关'
  const on: string[] = []
  if (s.docker_memory) on.push('DM')
  if (s.poc_memory) on.push('PM')
  if (s.reviewer) on.push('Rev')
  if (s.observer) on.push('Obs')
  return on.length ? on.join('+') : '全关'
}

function suiteDisplayName(
  item: { suite_id: string; label?: string | null },
  suites: BenchmarkSuite[],
) {
  const fromLabel = (item.label || '').trim()
  if (fromLabel && !fromLabel.startsWith('suite-')) return fromLabel
  const suite = suites.find((s) => s.id === item.suite_id)
  return suite?.name || fromLabel || item.suite_id
}

const ROLE_LABELS: Record<string, string> = {
  worker: 'Worker',
  reviewer: 'Reviewer',
  observer: 'Observer',
  tools_builder: 'Tools Builder',
  docker: 'docker',
  poc: 'poc',
  review: 'review',
}

type SpendLabels = {
  enabled: boolean
  amount: (detail: BenchmarkTokensDetail | null | undefined, tokensTotal?: number | null) => string
  io: (io: BenchmarkTokenIO | null | undefined, role: UsageRole) => string
}

function formatTokenIO(io: BenchmarkTokenIO | null | undefined) {
  if (!io) return 'in0/out0/cache0'
  return `in${io.input ?? 0}/out${io.output ?? 0}/cache${io.cached ?? 0}`
}

function ioText(io: BenchmarkTokenIO | null | undefined, role: UsageRole, spend?: SpendLabels) {
  if (spend?.enabled) return spend.io(io, role)
  return `${formatTokenIO(io)} (Σ${io?.total ?? 0})`
}

function formatRolesLine(detail: BenchmarkTokensDetail | null | undefined, spend?: SpendLabels) {
  if (!detail?.roles) return null
  return (['worker', 'reviewer', 'observer', 'tools_builder'] as const)
    .map((k) => {
      const io = detail.roles?.[k]
      if (!io || !(io.total || io.input || io.output || io.cached)) return null
      return `${ROLE_LABELS[k]} ${ioText(io, k, spend)}`
    })
    .filter(Boolean)
    .join(' · ')
}

function formatPhasesLine(detail: BenchmarkTokensDetail | null | undefined, spend?: SpendLabels) {
  if (!detail?.phases) return null
  return (['docker', 'poc', 'review', 'tools_builder', 'observer'] as const)
    .map((k) => {
      const io = detail.phases?.[k]
      if (!io || !(io.total || io.input || io.output || io.cached)) return null
      const role = PHASE_ROLE[k] || 'worker'
      const text = spend?.enabled ? spend.io(io, role) : formatTokenIO(io)
      return `${ROLE_LABELS[k]} ${text}`
    })
    .filter(Boolean)
    .join(' · ')
}

function rowTokensDetail(row: Record<string, unknown>): BenchmarkTokensDetail | null {
  const d = row.tokens_detail
  if (d && typeof d === 'object') return d as BenchmarkTokensDetail
  return null
}

type BenchmarkRunGroup = {
  key: string
  batch_id: string | null
  runs: BenchmarkRunSummary[]
}

/** 同一次队列启动（共享 batch_id）合并为一组；旧记录无 batch_id 则各自独立。 */
function groupBenchmarkRuns(runs: BenchmarkRunSummary[]): BenchmarkRunGroup[] {
  const batches = new Map<string, BenchmarkRunSummary[]>()
  const singles: BenchmarkRunSummary[] = []
  for (const r of runs) {
    const bid = (r.batch_id || '').trim()
    if (bid) {
      const list = batches.get(bid) || []
      list.push(r)
      batches.set(bid, list)
    } else {
      singles.push(r)
    }
  }

  const groups: BenchmarkRunGroup[] = []
  for (const [batch_id, items] of batches) {
    items.sort((a, b) => (a.queue_index ?? 0) - (b.queue_index ?? 0))
    groups.push({ key: batch_id, batch_id, runs: items })
  }
  for (const r of singles) {
    groups.push({ key: r.run_id, batch_id: null, runs: [r] })
  }
  groups.sort((a, b) => {
    const ta = a.runs[0]?.started_at || a.runs[0]?.run_id || ''
    const tb = b.runs[0]?.started_at || b.runs[0]?.run_id || ''
    return tb.localeCompare(ta)
  })
  return groups
}

function groupTitle(group: BenchmarkRunGroup) {
  const head = group.runs[0]
  if (!head) return '未知跑分'
  if (group.runs.length > 1) {
    const suiteIds = new Set(
      group.runs.map((r) => r.suite_id || r.suite_name || '').filter(Boolean),
    )
    if (suiteIds.size > 1) {
      return `队列对比 · ${group.runs.length} 项`
    }
    const name = head.label || head.suite_name || head.suite_id || head.run_id
    return `${name} · ${group.runs.length} 组开关对比`
  }
  return head.label || head.suite_name || head.suite_id || head.run_id
}

function groupStatusLine(group: BenchmarkRunGroup) {
  const statuses = group.runs.map((r) => r.status || 'unknown')
  if (statuses.some((s) => s === 'running')) return 'running'
  if (statuses.some((s) => s === 'paused')) return 'paused'
  if (statuses.every((s) => s === 'completed' || s === 'success')) return 'completed'
  if (statuses.some((s) => s === 'error' || s === 'failed' || s === 'cancelled')) {
    return statuses.find((s) => s === 'error' || s === 'failed' || s === 'cancelled') || 'mixed'
  }
  return statuses[0] || 'unknown'
}

function groupMetaLine(group: BenchmarkRunGroup, spend?: SpendLabels) {
  const status = groupStatusLine(group)
  if (group.runs.length === 1) {
    const r = group.runs[0]
    return r.totals
      ? `${status} · ${r.totals.success_count}/${r.totals.vuln_count} · ${spend?.amount(r.totals.tokens_detail, r.totals.tokens_total) ?? `${r.totals.tokens_total} tok`} · ${r.totals.duration_total_s}s · ${switchesLabel(r.switches)}`
      : `${status} · ${formatDateTime(r.started_at)} · ${switchesLabel(r.switches)}`
  }
  const done = group.runs.filter((r) => r.totals).length
  const started = group.runs[0]?.started_at
  return `${status} · ${done}/${group.runs.length} 项完成 · ${formatDateTime(started)}`
}

function variantOptionLabel(r: BenchmarkRunSummary, index: number, total: number, spend?: SpendLabels) {
  const sw = switchesLabel(r.switches)
  const idx = (r.queue_index ?? index) + 1
  const parts = [`#${idx}/${total}`, sw]
  if (r.totals) {
    parts.push(
      `${r.totals.success_count}/${r.totals.vuln_count}`,
      `${r.totals.duration_total_s}s`,
      spend?.amount(r.totals.tokens_detail, r.totals.tokens_total) ?? `${r.totals.tokens_total} tok`,
    )
  } else if (r.status) {
    parts.push(r.status)
  }
  return parts.join(' · ')
}

export default function BenchmarkPage() {
  const prices = useModelPrices()
  const spend = useMemo<SpendLabels>(() => {
    return {
      enabled: prices.enabled,
      amount: (detail, tokensTotal) => {
        const cost = detail ? prices.costOfDetail(detail) : null
        if (cost) return prices.formatCost(cost.total)
        return `${tokensTotal ?? 0} tok`
      },
      io: (io, role) => {
        const cost = prices.costForRole(role, io)
        if (!cost) return formatTokenIO(io)
        return prices.formatCost(cost.total)
      },
    }
  }, [prices])
  const [tab, setTab] = useState<'suites' | 'queue' | 'runs'>('suites')
  const [vulns, setVulns] = useState<VulnerabilityListItem[]>([])
  const [suites, setSuites] = useState<BenchmarkSuite[]>([])
  const [queue, setQueue] = useState<BenchmarkQueueItem[]>([])
  const [runs, setRuns] = useState<BenchmarkRunSummary[]>([])
  const [selectedRun, setSelectedRun] = useState<BenchmarkRunSummary | null>(null)
  const [selectedGroupKey, setSelectedGroupKey] = useState<string | null>(null)
  const [chartsOpen, setChartsOpen] = useState(false)
  const [chartsFocusCloneId, setChartsFocusCloneId] = useState<number | null>(null)
  const [startAutoAfter, setStartAutoAfter] = useState(false)
  const [status, setStatus] = useState<BenchmarkStatus | null>(null)
  const [events, setEvents] = useState<LogEvent[]>([])
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  // suite editor
  const [suiteName, setSuiteName] = useState('')
  const [checkedIds, setCheckedIds] = useState<Set<number>>(() => new Set())
  const [editingId, setEditingId] = useState<string | null>(null)
  const [filter, setFilter] = useState('')
  const [componentFilter, setComponentFilter] = useState('all')
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>('all')
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all')

  // queue add form
  const [qSuiteId, setQSuiteId] = useState('')
  const [qLabel, setQLabel] = useState('')
  const [qSwitches, setQSwitches] = useState<BenchmarkSwitches>({ ...DEFAULT_SWITCHES })

  // 日志：摘要 vs 单漏洞 Codex
  const [logMode, setLogMode] = useState<'summary' | 'vuln'>('summary')
  const [logVulnId, setLogVulnId] = useState<number | null>(null)
  const [vulnEvents, setVulnEvents] = useState<LogEvent[]>([])
  const [logRunDetail, setLogRunDetail] = useState<BenchmarkRunSummary | null>(null)

  const running = Boolean(status?.running)
  const stopping = Boolean(status?.stopping)
  const paused = Boolean(status?.paused || status?.active?.paused)

  const logRunId =
    (status?.active?.run_id as string | undefined) || selectedRun?.run_id || null

  const logVulnOptions = useMemo(() => {
    type Row = {
      clone_id: number
      identifier: string
      component: string
      status?: string
      success?: boolean
    }
    const merge = (target: Map<number, Row>, rows: Array<Record<string, unknown>>) => {
      for (const row of rows) {
        const id = Number(row.clone_id)
        if (!id) continue
        const prev = target.get(id)
        const next: Row = {
          clone_id: id,
          identifier: String(row.identifier || prev?.identifier || id),
          component: String(row.component || prev?.component || ''),
          status:
            row.status != null && String(row.status)
              ? String(row.status)
              : prev?.status,
          success:
            typeof row.success === 'boolean'
              ? row.success
              : prev?.success,
        }
        target.set(id, next)
      }
    }

    const map = new Map<number, Row>()
    // 先 manifest/列表骨架，再用 summary / active / results 覆盖状态
    merge(
      map,
      ((selectedRun?.manifest?.vulns ||
        logRunDetail?.manifest?.vulns ||
        []) as Array<Record<string, unknown>>) || [],
    )
    merge(map, (selectedRun?.vulns as Array<Record<string, unknown>>) || [])
    merge(map, (logRunDetail?.vulns as Array<Record<string, unknown>>) || [])
    merge(map, (status?.active?.vulns as Array<Record<string, unknown>>) || [])
    // results 终态最后盖
    const results = (logRunDetail?.results || selectedRun?.results || []) as Array<
      Record<string, unknown>
    >
    merge(map, results)

    return [...map.values()].sort((a, b) => a.clone_id - b.clone_id)
  }, [status?.active?.vulns, logRunDetail, selectedRun])

  const runGroups = useMemo(() => groupBenchmarkRuns(runs), [runs])

  const selectedGroup = useMemo(() => {
    if (!selectedGroupKey) return null
    return runGroups.find((g) => g.key === selectedGroupKey) || null
  }, [runGroups, selectedGroupKey])

  const refresh = useCallback(async () => {
    const [v, s, q, st, r] = await Promise.all([
      api.listVulns(),
      api.listBenchmarkSuites(),
      api.getBenchmarkQueue(),
      api.getBenchmarkStatus(),
      api.listBenchmarkRuns(30),
    ])
    setVulns(v.filter((x) => x.job_mode !== 'closed_source'))
    setSuites(s)
    setQueue(q.items)
    setStatus(st)
    setRuns(r)
    if (!qSuiteId && s.length) setQSuiteId(s[0].id)
  }, [qSuiteId])

  useEffect(() => {
    refresh().catch((e) => setError(String(e)))
    const t = setInterval(() => refresh().catch(() => undefined), 2500)
    return () => clearInterval(t)
  }, [refresh])

  useEffect(() => {
    let cancelled = false
    let offset = 0
    setEvents([])
    if (!logRunId) return
    const tick = async () => {
      try {
        const chunk = await api.getBenchmarkEvents(offset, logRunId)
        if (cancelled) return
        offset = chunk.offset
        if (chunk.events.length) {
          setEvents((prev) => [...prev, ...chunk.events])
        }
      } catch {
        // ignore
      }
    }
    tick()
    const t = setInterval(tick, 1200)
    return () => {
      cancelled = true
      clearInterval(t)
    }
  }, [logRunId, running])

  useEffect(() => {
    if (!logRunId) {
      setLogRunDetail(null)
      return
    }
    let cancelled = false
    const tick = async () => {
      try {
        const detail = await api.getBenchmarkRun(logRunId)
        if (!cancelled) setLogRunDetail(detail)
      } catch {
        // ignore
      }
    }
    tick()
    const t = setInterval(tick, 3000)
    return () => {
      cancelled = true
      clearInterval(t)
    }
  }, [logRunId])

  useEffect(() => {
    if (logMode !== 'vuln' || logVulnId == null) {
      setVulnEvents([])
      return
    }
    let cancelled = false
    let offset = 0
    setVulnEvents([])
    const tick = async () => {
      try {
        const chunk = await api.getVulnEvents(logVulnId, offset)
        if (cancelled) return
        offset = chunk.offset
        if (chunk.events.length) {
          setVulnEvents((prev) => [...prev, ...chunk.events])
        }
      } catch {
        // ignore
      }
    }
    tick()
    const t = setInterval(tick, 1200)
    return () => {
      cancelled = true
      clearInterval(t)
    }
  }, [logMode, logVulnId])

  useEffect(() => {
    if (logVulnId != null && !logVulnOptions.some((v) => v.clone_id === logVulnId)) {
      setLogVulnId(logVulnOptions[0]?.clone_id ?? null)
    }
  }, [logVulnOptions, logVulnId])

  const componentOptions = useMemo(() => {
    const set = new Set<string>()
    for (const v of vulns) {
      const c = v.component?.trim()
      if (c) set.add(c)
    }
    return [...set].sort((a, b) => a.localeCompare(b))
  }, [vulns])

  useEffect(() => {
    if (componentFilter !== 'all' && !componentOptions.includes(componentFilter)) {
      setComponentFilter('all')
    }
  }, [componentFilter, componentOptions])

  const filteredVulns = useMemo(() => {
    let rows = vulns
    const q = filter.trim().toLowerCase()
    if (q) {
      rows = rows.filter(
        (v) =>
          v.identifier.toLowerCase().includes(q) ||
          (v.component || '').toLowerCase().includes(q) ||
          (v.title || '').toLowerCase().includes(q) ||
          (v.summary || '').toLowerCase().includes(q),
      )
    }
    if (componentFilter !== 'all') {
      rows = rows.filter((v) => (v.component || '').trim() === componentFilter)
    }
    if (severityFilter !== 'all') {
      rows = rows.filter((v) => (v.severity || '').toLowerCase() === severityFilter)
    }
    if (statusFilter !== 'all') {
      rows = rows.filter((v) => vulnStatusGroup(v.status) === statusFilter)
    }
    return rows
  }, [vulns, filter, componentFilter, severityFilter, statusFilter])

  const severityFilterLabel =
    SEVERITY_FILTER_OPTIONS.find((o) => o.value === severityFilter)?.label ?? '全部严重度'
  const statusFilterDisplay =
    STATUS_FILTER_OPTIONS.find((o) => o.value === statusFilter)?.label ?? '全部状态'
  const hasActiveFilters =
    Boolean(filter.trim()) ||
    componentFilter !== 'all' ||
    severityFilter !== 'all' ||
    statusFilter !== 'all'

  const groups = useMemo(
    () => groupSelected(vulns, checkedIds),
    [vulns, checkedIds],
  )

  const selectionOk = checkedIds.size > 0

  const toggleId = (id: number, on: boolean) => {
    setCheckedIds((prev) => {
      const next = new Set(prev)
      if (on) next.add(id)
      else next.delete(id)
      return next
    })
  }

  const loadSuiteToEditor = (s: BenchmarkSuite) => {
    setEditingId(s.id)
    setSuiteName(s.name)
    // 强制 number，避免 JSON/历史数据里 id 成 string 导致 has() 对不上
    setCheckedIds(new Set((s.vuln_ids || []).map((id) => Number(id)).filter((id) => id > 0)))
    // 清筛选，避免已选漏洞被藏在过滤结果外，看起来像「无法编辑」
    setFilter('')
    setComponentFilter('all')
    setSeverityFilter('all')
    setStatusFilter('all')
    setTab('suites')
  }

  const onSaveSuite = async () => {
    setBusy(true)
    setError(null)
    try {
      const body = {
        name: suiteName.trim() || '未命名套件',
        vuln_ids: [...checkedIds],
      }
      if (editingId) {
        await api.updateBenchmarkSuite(editingId, body)
      } else {
        await api.createBenchmarkSuite(body)
      }
      setEditingId(null)
      setSuiteName('')
      setCheckedIds(new Set())
      await refresh()
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  const onDeleteSuite = async (id: string) => {
    if (!confirm('删除该预设？')) return
    setBusy(true)
    try {
      await api.deleteBenchmarkSuite(id)
      if (editingId === id) {
        setEditingId(null)
        setCheckedIds(new Set())
      }
      await refresh()
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  const persistQueue = async (items: BenchmarkQueueItem[]) => {
    const saved = await api.putBenchmarkQueue(items)
    setQueue(saved.items)
  }

  const onAddQueueItem = async () => {
    if (!qSuiteId) {
      setError('请选择预设')
      return
    }
    setBusy(true)
    setError(null)
    try {
      const suite = suites.find((s) => s.id === qSuiteId)
      const name = qLabel.trim() || suite?.name || qSuiteId
      await persistQueue([
        ...queue,
        {
          suite_id: qSuiteId,
          label: name,
          switches: { ...qSwitches },
        },
      ])
      setQLabel('')
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  const onRemoveQueueItem = async (idx: number) => {
    setBusy(true)
    try {
      const next = queue.filter((_, i) => i !== idx)
      await persistQueue(next)
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  const onRunQueue = async () => {
    setBusy(true)
    setError(null)
    try {
      setEvents([])
      setStatus(await api.runBenchmarkQueue(0, startAutoAfter))
      setTab('runs')
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  const onStartSuite = async (suiteId: string, switches: BenchmarkSwitches) => {
    setBusy(true)
    setError(null)
    try {
      setEvents([])
      setStatus(
        await api.startBenchmark({
          suite_id: suiteId,
          switches,
          start_auto_after: startAutoAfter,
        }),
      )
      setTab('runs')
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  const onStop = async () => {
    setBusy(true)
    try {
      setStatus(await api.stopBenchmark())
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  const onPause = async () => {
    setBusy(true)
    try {
      setStatus(await api.pauseBenchmark())
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  const onResume = async () => {
    setBusy(true)
    try {
      setStatus(await api.resumeBenchmark())
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  const openRun = async (runId: string, groupKey?: string) => {
    try {
      const detail = await api.getBenchmarkRun(runId)
      setSelectedRun(detail)
      if (groupKey) {
        setSelectedGroupKey(groupKey)
      } else if (detail.batch_id) {
        setSelectedGroupKey(detail.batch_id)
      } else {
        setSelectedGroupKey(detail.run_id)
      }
    } catch (e) {
      setError(String(e))
    }
  }

  const openGroup = async (group: BenchmarkRunGroup) => {
    setSelectedGroupKey(group.key)
    const prefer =
      group.runs.find((r) => r.run_id === selectedRun?.run_id) ||
      group.runs.find((r) => r.status === 'running') ||
      group.runs[0]
    if (prefer) {
      await openRun(prefer.run_id, group.key)
    }
  }

  const statusLabel = stopping
    ? '停止中…'
    : paused
      ? '已暂停'
      : running
        ? '运行中'
        : '空闲'
  const active = status?.active

  return (
    <div className="space-y-4 p-4 max-w-6xl mx-auto">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Benchmark 跑分</h1>
          <p className="text-sm text-muted-foreground mt-1">
            人工选题组成预设；独立开关组合排队依次跑分。每次克隆到隔离工作区，不改原产物与全局设置。
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3 justify-end">
          <label
            className={cn(
              'flex items-center gap-2 text-sm',
              running ? 'text-muted-foreground/70' : 'text-muted-foreground',
            )}
          >
            <Checkbox
              checked={startAutoAfter}
              disabled={running || busy}
              onCheckedChange={(v) => setStartAutoAfter(v === true)}
            />
            跑分完开启自动模式
          </label>
          <span
            className={cn(
              'text-sm px-2 py-1 rounded-md',
              stopping
                ? 'bg-destructive/15 text-destructive'
                : paused
                  ? 'bg-sky-500/15 text-sky-400'
                  : running
                    ? 'bg-amber-500/15 text-amber-400'
                    : 'bg-muted text-muted-foreground',
            )}
          >
            {statusLabel}
          </span>
          {running && !stopping ? (
            paused ? (
              <Button variant="secondary" size="sm" disabled={busy} onClick={onResume}>
                继续
              </Button>
            ) : (
              <Button variant="secondary" size="sm" disabled={busy} onClick={onPause}>
                暂停
              </Button>
            )
          ) : null}
          {running ? (
            <Button variant="destructive" size="sm" disabled={busy || stopping} onClick={onStop}>
              停止
            </Button>
          ) : null}
        </div>
      </div>

      {error ? (
        <div className="text-sm text-destructive bg-destructive/10 rounded-md px-3 py-2">
          {error}
        </div>
      ) : null}

      {active ? (
        <Card>
          <CardHeader className="py-3">
            <CardTitle className="text-base">当前跑分</CardTitle>
            <CardDescription>
              {String(active.label || active.suite_name || active.run_id || '')} · 队列{' '}
              {Number(active.queue_index ?? 0) + 1}/{Number(active.queue_total ?? 1)}
              {active.start_auto_after ? ' · 结束后开自动模式' : ''}
              {paused
                ? ' · 已暂停（已杀 Codex，继续后接续 session）'
                : stopping
                  ? ' · 停止中'
                  : ''}
            </CardDescription>
          </CardHeader>
          {paused && active.pause_snapshot ? (
            <CardContent className="pt-0 text-xs text-muted-foreground space-y-1">
              {(() => {
                const snap = active.pause_snapshot as {
                  totals?: {
                    vuln_count?: number
                    duration_total_s?: number
                    tokens_total?: number
                    tokens_docker?: number
                    tokens_poc?: number
                    tokens_review?: number
                    tokens_observer?: number
                  }
                  vulns?: Array<{
                    identifier?: string
                    phase?: string
                    duration_total_s?: number
                    tokens_total?: number
                    codex_session?: string
                  }>
                }
                const t = snap.totals || {}
                const detail = (t as { tokens_detail?: BenchmarkTokensDetail }).tokens_detail
                const rolesLine = formatRolesLine(detail, spend)
                const head = spend.amount(detail, t.tokens_total)
                return (
                  <>
                    <div>
                      暂停快照：进行中 {t.vuln_count ?? 0} 条 · 耗时{' '}
                      {t.duration_total_s ?? 0}s · {head}
                      {!spend.enabled &&
                      (t.tokens_docker || t.tokens_poc || t.tokens_review || t.tokens_observer)
                        ? `（docker ${t.tokens_docker ?? 0} / poc ${t.tokens_poc ?? 0} / review ${t.tokens_review ?? 0} / obs ${t.tokens_observer ?? 0}）`
                        : ''}
                    </div>
                    {rolesLine ? <div>{spend.enabled ? '角色花费' : '角色 Token'}：{rolesLine}</div> : null}
                    {(snap.vulns || []).slice(0, 8).map((v) => {
                      const vd = (v as { tokens_detail?: BenchmarkTokensDetail }).tokens_detail
                      const role = formatRolesLine(vd, spend)
                      return (
                        <div key={`${v.identifier}-${v.phase}`}>
                          {v.identifier} · {v.phase || '-'} · {v.duration_total_s ?? 0}s ·{' '}
                          {spend.amount(vd, v.tokens_total)}
                          {!spend.enabled && vd?.total ? `（${formatTokenIO(vd.total)}）` : ''}
                          {role ? ` · ${role}` : ''}
                          {v.codex_session
                            ? ` · session ${String(v.codex_session).slice(0, 8)}…`
                            : ''}
                        </div>
                      )
                    })}
                  </>
                )
              })()}
            </CardContent>
          ) : null}
        </Card>
      ) : null}

      <div className="flex gap-1 border-b border-border">
        {(
          [
            ['suites', '预设'],
            ['queue', '队列'],
            ['runs', '结果'],
          ] as const
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            className={cn(
              'px-3 py-2 text-sm border-b-2 -mb-px transition-colors',
              tab === id
                ? 'border-primary text-foreground'
                : 'border-transparent text-muted-foreground hover:text-foreground',
            )}
            onClick={() => setTab(id)}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === 'suites' ? (
        <div className="grid gap-4 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">
                {editingId ? '编辑预设' : '新建预设'}
              </CardTitle>
              <CardDescription>
                勾选任意漏洞组成预设；同组件按选题顺序串行跑分，不同组件可并行
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <Input
                placeholder="预设名称"
                value={suiteName}
                onChange={(e) => setSuiteName(e.target.value)}
              />
              <div className="text-xs text-muted-foreground">
                已选 {checkedIds.size} 条 · {groups.size} 组件 ·{' '}
                {[...groups.entries()]
                  .map(([c, list]) => `${c}(${list.length})`)
                  .join('、') || '无'}
                {selectionOk ? (
                  <span className="text-emerald-400 ml-2">可保存</span>
                ) : (
                  <span className="text-amber-400 ml-2">请至少选一条</span>
                )}
                {running ? (
                  <span className="text-muted-foreground ml-2">
                    （跑分中仍可改预设，不影响本轮）
                  </span>
                ) : null}
              </div>
              <div className="grid grid-cols-1 gap-1.5">
                <Input
                  placeholder="搜索 CVE / 简介 / 组件…"
                  value={filter}
                  onChange={(e) => setFilter(e.target.value)}
                  className="h-7 text-xs"
                  aria-label="搜索漏洞"
                />
                <ComponentFilterCombobox
                  options={componentOptions}
                  value={componentFilter}
                  onValueChange={setComponentFilter}
                />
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
                  <SelectContent
                    alignItemWithTrigger={false}
                    align="start"
                    className="w-(--anchor-width)"
                  >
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
                  <SelectContent
                    alignItemWithTrigger={false}
                    align="start"
                    className="w-(--anchor-width)"
                  >
                    {STATUS_FILTER_OPTIONS.map((opt) => (
                      <SelectItem key={opt.value} value={opt.value}>
                        {opt.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground">
                <span>
                  列表 {filteredVulns.length}/{vulns.length}
                  {hasActiveFilters ? '（已筛选）' : ''}
                </span>
                {hasActiveFilters ? (
                  <button
                    type="button"
                    className="text-primary hover:underline"
                    onClick={() => {
                      setFilter('')
                      setComponentFilter('all')
                      setSeverityFilter('all')
                      setStatusFilter('all')
                    }}
                  >
                    清除筛选
                  </button>
                ) : null}
              </div>
              <div className="max-h-80 overflow-auto border border-border rounded-md divide-y divide-border">
                {filteredVulns.length === 0 ? (
                  <p className="px-2 py-3 text-xs text-muted-foreground">无匹配漏洞</p>
                ) : (
                  filteredVulns.map((v) => (
                    <div
                      key={v.id}
                      className="flex items-start gap-2 px-2 py-1.5 text-sm hover:bg-muted/40"
                    >
                      <Checkbox
                        checked={checkedIds.has(v.id)}
                        onCheckedChange={(c) => toggleId(v.id, c === true)}
                        className="mt-0.5"
                      />
                      <button
                        type="button"
                        className="min-w-0 flex-1 text-left"
                        onClick={() => toggleId(v.id, !checkedIds.has(v.id))}
                      >
                        <span className="flex flex-wrap items-center gap-1.5">
                          <span className="font-medium font-mono text-xs">{v.identifier}</span>
                          <SeverityBadge severity={v.severity} />
                          <StatusBadge status={v.status} />
                        </span>
                        <span className="text-muted-foreground text-xs">
                          {v.component || '?'}
                          {v.vuln_type ? ` · ${v.vuln_type}` : ''}
                        </span>
                        <span className="block text-xs text-muted-foreground truncate">
                          {v.title}
                        </span>
                      </button>
                    </div>
                  ))
                )}
              </div>
              <div className="flex gap-2">
                <Button disabled={busy || !selectionOk} onClick={onSaveSuite}>
                  {editingId ? '保存修改' : '创建预设'}
                </Button>
                {editingId ? (
                  <Button
                    variant="outline"
                    disabled={busy}
                    onClick={() => {
                      setEditingId(null)
                      setSuiteName('')
                      setCheckedIds(new Set())
                    }}
                  >
                    取消编辑
                  </Button>
                ) : null}
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-base">已保存预设</CardTitle>
            </CardHeader>
            <CardContent className="space-y-2">
              {suites.length === 0 ? (
                <p className="text-sm text-muted-foreground">暂无预设</p>
              ) : (
                suites.map((s) => (
                  <div
                    key={s.id}
                    className="flex flex-wrap items-center justify-between gap-2 border border-border rounded-md px-3 py-2"
                  >
                    <div className="min-w-0">
                      <div className="font-medium text-sm">{s.name}</div>
                      <div className="text-xs text-muted-foreground">
                        {s.vuln_ids.length} 条漏洞
                      </div>
                    </div>
                    <div className="flex gap-1">
                      <Button size="sm" variant="outline" onClick={() => loadSuiteToEditor(s)}>
                        编辑
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={running || busy}
                        onClick={() => onStartSuite(s.id, { ...DEFAULT_SWITCHES })}
                      >
                        单次跑
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        disabled={running || busy}
                        onClick={() => onDeleteSuite(s.id)}
                      >
                        删除
                      </Button>
                    </div>
                  </div>
                ))
              )}
            </CardContent>
          </Card>
        </div>
      ) : null}

      {tab === 'queue' ? (
        <div className="grid gap-4 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">添加队列项</CardTitle>
              <CardDescription>四开关仅作用于本轮跑分，不改全局设置</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <Select value={qSuiteId} disabled={running} onValueChange={setQSuiteId}>
                <SelectTrigger className="w-full">
                  <SelectValue placeholder="选择预设">
                    {suites.find((s) => s.id === qSuiteId)?.name || '选择预设'}
                  </SelectValue>
                </SelectTrigger>
                <SelectContent alignItemWithTrigger={false} align="start" className="w-(--anchor-width)">
                  {suites.map((s) => (
                    <SelectItem key={s.id} value={s.id}>
                      {s.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Input
                placeholder="可选标签（如 memory_off）"
                value={qLabel}
                disabled={running}
                onChange={(e) => setQLabel(e.target.value)}
              />
              <div className="grid grid-cols-2 gap-2">
                {(
                  [
                    ['docker_memory', 'Docker Memory'],
                    ['poc_memory', 'PoC Memory'],
                    ['reviewer', 'Reviewer'],
                    ['observer', 'Observer'],
                  ] as const
                ).map(([key, label]) => (
                  <label key={key} className="flex items-center gap-2 text-sm">
                    <Checkbox
                      checked={qSwitches[key]}
                      disabled={running}
                      onCheckedChange={(c) =>
                        setQSwitches((prev) => ({ ...prev, [key]: Boolean(c) }))
                      }
                    />
                    {label}
                  </label>
                ))}
              </div>
              <Button disabled={busy || running || !qSuiteId} onClick={onAddQueueItem}>
                加入队列
              </Button>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="flex-row flex-wrap items-center justify-between gap-2 space-y-0">
              <div>
                <CardTitle className="text-base">跑分队列</CardTitle>
                <CardDescription>串行执行：一项整套跑完再下一项</CardDescription>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <label className="flex items-center gap-2 text-xs text-muted-foreground">
                  <Checkbox
                    checked={startAutoAfter}
                    disabled={running || busy}
                    onCheckedChange={(v) => setStartAutoAfter(v === true)}
                  />
                  跑完开自动模式
                </label>
                <Button disabled={busy || running || queue.length === 0} onClick={onRunQueue}>
                  按队列跑分
                </Button>
              </div>
            </CardHeader>
            <CardContent className="space-y-2">
              {queue.length === 0 ? (
                <p className="text-sm text-muted-foreground">队列为空</p>
              ) : (
                queue.map((item, idx) => {
                  const name = suiteDisplayName(item, suites)
                  return (
                    <div
                      key={item.id || idx}
                      className="flex items-center justify-between gap-2 border border-border rounded-md px-3 py-2 text-sm"
                    >
                      <div>
                        <div className="font-medium">
                          #{idx + 1} {name}
                        </div>
                        <div className="text-xs text-muted-foreground">
                          开关：{switchesLabel(item.switches)}
                        </div>
                      </div>
                      <Button
                        size="sm"
                        variant="ghost"
                        disabled={running || busy}
                        onClick={() => onRemoveQueueItem(idx)}
                      >
                        移除
                      </Button>
                    </div>
                  )
                })
              )}
            </CardContent>
          </Card>
        </div>
      ) : null}

      {tab === 'runs' ? (
        <div className="grid gap-4 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">历史跑分</CardTitle>
              <CardDescription>
                同一次队列多开关组合会合并为一条，右侧用下拉切换对比
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-2 max-h-96 overflow-auto">
              {runGroups.length === 0 ? (
                <p className="text-sm text-muted-foreground">暂无记录</p>
              ) : (
                runGroups.map((g) => (
                  <button
                    key={g.key}
                    type="button"
                    className={cn(
                      'w-full text-left border border-border rounded-md px-3 py-2 text-sm hover:bg-muted/40',
                      selectedGroupKey === g.key && 'border-primary',
                    )}
                    onClick={() => openGroup(g)}
                  >
                    <div className="font-medium truncate">{groupTitle(g)}</div>
                    <div className="text-xs text-muted-foreground">{groupMetaLine(g, spend)}</div>
                    {g.runs.length > 1 ? (
                      <div className="text-xs text-muted-foreground/80 mt-0.5 truncate">
                        {g.runs.map((r) => switchesLabel(r.switches)).join(' / ')}
                      </div>
                    ) : null}
                  </button>
                ))
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-2 space-y-0">
              <div className="space-y-1.5 min-w-0 flex-1">
                <CardTitle className="text-base">明细</CardTitle>
                <CardDescription>
                  {selectedRun
                    ? `${selectedRun.run_id} · ${selectedRun.status || ''}`
                    : '选择左侧记录'}
                </CardDescription>
                {selectedGroup && selectedGroup.runs.length > 1 ? (
                  <Select
                    value={selectedRun?.run_id || ''}
                    onValueChange={(v) => {
                      if (v == null) return
                      void openRun(v, selectedGroup.key)
                    }}
                  >
                    <SelectTrigger className="w-full max-w-lg mt-1">
                      <SelectValue placeholder="选择开关组合">
                        {selectedRun
                          ? variantOptionLabel(
                              selectedRun,
                              selectedGroup.runs.findIndex(
                                (r) => r.run_id === selectedRun.run_id,
                              ),
                              selectedGroup.runs.length,
                              spend,
                            )
                          : '选择开关组合'}
                      </SelectValue>
                    </SelectTrigger>
                    <SelectContent
                      alignItemWithTrigger={false}
                      align="start"
                      className="w-(--anchor-width)"
                    >
                      {selectedGroup.runs.map((r, i) => (
                        <SelectItem key={r.run_id} value={r.run_id}>
                          {variantOptionLabel(r, i, selectedGroup.runs.length, spend)}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                ) : null}
              </div>
              <Button
                size="sm"
                variant="outline"
                disabled={!selectedRun?.totals && !(selectedRun?.results || []).length}
                onClick={() => {
                  setChartsFocusCloneId(null)
                  setChartsOpen(true)
                }}
              >
                <BarChart3 className="size-3.5" />
                图表
              </Button>
            </CardHeader>
            <CardContent className="space-y-3">
              {selectedRun?.totals ? (
                <div className="text-xs text-muted-foreground space-y-1.5">
                  <div>
                    成功率 {(selectedRun.totals.success_rate || 0) * 100}% · 总耗时{' '}
                    {selectedRun.totals.duration_total_s}s ·{' '}
                    {spend.amount(selectedRun.totals.tokens_detail, selectedRun.totals.tokens_total)}
                    {!spend.enabled && selectedRun.totals.tokens_detail?.total
                      ? `（${formatTokenIO(selectedRun.totals.tokens_detail.total)}）`
                      : ''}
                  </div>
                  {formatRolesLine(selectedRun.totals.tokens_detail, spend) ? (
                    <div>
                      {spend.enabled ? '角色花费' : '角色 Token'}：
                      {formatRolesLine(selectedRun.totals.tokens_detail, spend)}
                    </div>
                  ) : null}
                  {formatPhasesLine(selectedRun.totals.tokens_detail, spend) ? (
                    <div>
                      {spend.enabled ? '阶段花费' : '阶段 Token'}：
                      {formatPhasesLine(selectedRun.totals.tokens_detail, spend)}
                    </div>
                  ) : null}
                  {selectedRun.totals.failure_counts &&
                  Object.keys(selectedRun.totals.failure_counts).length ? (
                    <div>
                      失败原因合计：
                      {Object.entries(selectedRun.totals.failure_counts)
                        .map(([k, n]) => `${k}×${n}`)
                        .join('、')}
                    </div>
                  ) : (
                    <div>失败原因合计：无</div>
                  )}
                  {selectedRun.switches ? (
                    <div>开关：{switchesLabel(selectedRun.switches)}</div>
                  ) : null}
                </div>
              ) : null}
              <Separator />
              <div className="max-h-96 overflow-auto text-xs space-y-2">
                {(selectedRun?.results || []).map((row) => {
                  const detail = rowTokensDetail(row)
                  const reasons = (row.failure_reasons as string[] | undefined) || []
                  return (
                    <button
                      key={String(row.clone_id)}
                      type="button"
                      className="w-full text-left border border-border rounded-md px-2 py-1.5 space-y-1 hover:bg-muted/40"
                      onClick={() => {
                        setChartsFocusCloneId(Number(row.clone_id) || null)
                        setChartsOpen(true)
                      }}
                    >
                      <div className="font-medium">
                        {String(row.identifier)} · {String(row.component || '')}
                      </div>
                      <div className="text-muted-foreground">
                        {row.success ? '成功' : '失败'} · {String(row.status)} ·{' '}
                        {Number(row.duration_total_s || 0)}s ·{' '}
                        {spend.amount(detail, Number(row.tokens_total || 0))}
                        {!spend.enabled && detail?.total ? `（${formatTokenIO(detail.total)}）` : ''}
                      </div>
                      {formatRolesLine(detail, spend) ? (
                        <div className="text-muted-foreground">角色：{formatRolesLine(detail, spend)}</div>
                      ) : null}
                      {formatPhasesLine(detail, spend) ? (
                        <div className="text-muted-foreground">阶段：{formatPhasesLine(detail, spend)}</div>
                      ) : null}
                      <div className="text-muted-foreground">
                        失败原因：{reasons.length ? reasons.join('、') : '无'}
                        <span className="ml-2 text-sky-400/80">点击查看图表</span>
                      </div>
                    </button>
                  )
                })}
              </div>
            </CardContent>
          </Card>
        </div>
      ) : null}

      <BenchmarkRunChartsDialog
        open={chartsOpen}
        onOpenChange={setChartsOpen}
        run={selectedRun}
        focusCloneId={chartsFocusCloneId}
      />

      <Card>
        <CardHeader className="py-3 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle className="text-base">实时日志</CardTitle>
              <CardDescription className="mt-1">
                多漏洞并发时 Codex 流各自隔离；先看摘要，再点选单条查看 docker/poc 详日志
              </CardDescription>
            </div>
            <div className="flex gap-1">
              <Button
                size="sm"
                variant={logMode === 'summary' ? 'default' : 'outline'}
                onClick={() => setLogMode('summary')}
              >
                跑分摘要
              </Button>
              <Button
                size="sm"
                variant={logMode === 'vuln' ? 'default' : 'outline'}
                disabled={logVulnOptions.length === 0}
                onClick={() => {
                  setLogMode('vuln')
                  if (logVulnId == null && logVulnOptions[0]) {
                    setLogVulnId(logVulnOptions[0].clone_id)
                  }
                }}
              >
                漏洞 Codex
              </Button>
            </div>
          </div>
          {logMode === 'vuln' ? (
            <Select
              value={logVulnId != null ? String(logVulnId) : ''}
              onValueChange={(v) => {
                if (v == null) return
                setLogVulnId(Number(v))
              }}
            >
              <SelectTrigger className="w-full max-w-md">
                <SelectValue placeholder="选择漏洞">
                  {(() => {
                    const cur = logVulnOptions.find((v) => v.clone_id === logVulnId)
                    if (!cur) return '选择漏洞'
                    return `${cur.identifier}${cur.component ? ` · ${cur.component}` : ''}`
                  })()}
                </SelectValue>
              </SelectTrigger>
              <SelectContent alignItemWithTrigger={false} align="start" className="w-(--anchor-width)">
                {logVulnOptions.map((v) => (
                  <SelectItem key={v.clone_id} value={String(v.clone_id)}>
                    {v.identifier}
                    {v.component ? ` · ${v.component}` : ''}
                    {v.status ? ` · ${v.status}` : ''}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          ) : null}
        </CardHeader>
        <CardContent>
          {logMode === 'summary' ? (
            <LiveLogPanel
              events={events}
              placeholder={logRunId ? '等待跑分摘要…' : '启动跑分或选择历史记录后显示摘要'}
            />
          ) : (
            <LiveLogPanel
              events={vulnEvents}
              placeholder={
                logVulnId == null
                  ? '请选择漏洞'
                  : `等待 ${logVulnOptions.find((v) => v.clone_id === logVulnId)?.identifier || logVulnId} 的 Codex 日志…`
              }
            />
          )}
        </CardContent>
      </Card>
    </div>
  )
}
