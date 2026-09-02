import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  api,
  type AutoCompletedItem,
  type AutoStatus,
  type CustomArtifact,
  type LogEvent,
  type VulnerabilityListItem,
} from '../api'
import LiveLogPanel from '@/components/LiveLogPanel'
import { Button } from '@/components/ui/button'
import { buttonVariants } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Checkbox } from '@/components/ui/checkbox'
import { Separator } from '@/components/ui/separator'
import { SEVERITY_LABELS } from '@/lib/vuln'
import { cn, formatDateTime } from '@/lib/utils'

const COMPLETED_PAGE_SIZE = 10

const SEVERITY_OPTIONS = (['critical', 'high', 'medium', 'low'] as const).map((value) => ({
  value,
  label: SEVERITY_LABELS[value],
}))

const DEFAULT_SEVERITIES = new Set(['critical', 'high', 'medium'])

export default function AutoPage() {
  const [auto, setAuto] = useState<AutoStatus | null>(null)
  const [vulns, setVulns] = useState<VulnerabilityListItem[]>([])
  const [events, setEvents] = useState<LogEvent[]>([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [completedItems, setCompletedItems] = useState<AutoCompletedItem[]>([])
  const [completedTotal, setCompletedTotal] = useState(0)
  const [dockerDone, setDockerDone] = useState(0)
  const [pocDone, setPocDone] = useState(0)
  const [loadingMore, setLoadingMore] = useState(false)
  const [selectedSeverities, setSelectedSeverities] = useState<Set<string>>(
    () => new Set(DEFAULT_SEVERITIES),
  )
  const [produceEnten, setProduceEnten] = useState(false)
  const [customArtifacts, setCustomArtifacts] = useState<CustomArtifact[]>([])
  const [selectedCustoms, setSelectedCustoms] = useState<Set<string>>(() => new Set())
  const completedLimitRef = useRef(COMPLETED_PAGE_SIZE)

  const refreshCompleted = useCallback(async (limit?: number) => {
    const lim = Math.max(COMPLETED_PAGE_SIZE, limit ?? completedLimitRef.current)
    const page = await api.listAutoCompleted(0, lim)
    completedLimitRef.current = Math.max(COMPLETED_PAGE_SIZE, page.items.length)
    setCompletedItems(page.items)
    setCompletedTotal(page.total)
    setDockerDone(page.docker_done)
    setPocDone(page.poc_done)
  }, [])

  const refresh = useCallback(async () => {
    const [a, v, customs] = await Promise.all([
      api.getAutoStatus(),
      api.listVulns(),
      api.listCustomArtifacts().catch(() => [] as CustomArtifact[]),
    ])
    setAuto(a)
    setCustomArtifacts(customs)
    setVulns((prev) => {
      if (
        prev.length === v.length &&
        prev.every(
          (p, i) =>
            p.id === v[i].id &&
            p.status === v[i].status &&
            p.updated_at === v[i].updated_at,
        )
      ) {
        return prev
      }
      return v
    })
    await refreshCompleted()
  }, [refreshCompleted])

  useEffect(() => {
    refresh().catch((e) => setError(String(e)))
    const t = setInterval(() => refresh().catch(() => undefined), 2000)
    return () => clearInterval(t)
  }, [refresh])

  const running = Boolean(auto?.running)
  const stopping = Boolean(auto?.stopping || auto?.summary?.stopping)

  const summarySeverityKey = (auto?.summary?.severities || [])
    .map((s) => s.toLowerCase())
    .sort()
    .join(',')

  // 运行中同步展示本轮实际勾选的严重度
  useEffect(() => {
    if (!running || !summarySeverityKey) return
    setSelectedSeverities(new Set(summarySeverityKey.split(',')))
  }, [running, summarySeverityKey])

  useEffect(() => {
    let cancelled = false
    let offset = 0
    setEvents([])
    const tick = async () => {
      try {
        const chunk = await api.getAutoEvents(offset)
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
  }, [running, auto?.summary?.current])

  const pendingCount = useMemo(
    () =>
      vulns.filter(
        (v) =>
          v.status !== 'completed' &&
          v.job_mode !== 'closed_source' &&
          selectedSeverities.has((v.severity || '').toLowerCase()),
      ).length,
    [vulns, selectedSeverities],
  )
  const hasMore = completedItems.length < completedTotal
  const severitySelected = selectedSeverities.size > 0

  const statusLabel = stopping
    ? '停止中…'
    : running
      ? '运行中'
      : auto?.summary?.stopped
        ? '已停止'
        : auto?.summary
          ? '空闲'
          : '未启动'

  const toggleSeverity = (value: string, checked: boolean) => {
    if (running) return
    setSelectedSeverities((prev) => {
      const next = new Set(prev)
      if (checked) next.add(value)
      else next.delete(value)
      return next
    })
  }

  const toggleCustom = (name: string, checked: boolean) => {
    if (running) return
    setSelectedCustoms((prev) => {
      const next = new Set(prev)
      if (checked) next.add(name)
      else next.delete(name)
      return next
    })
  }

  const onStart = async () => {
    if (!severitySelected) {
      setError('请至少勾选一个严重度')
      return
    }
    setBusy(true)
    setError(null)
    try {
      setEvents([])
      completedLimitRef.current = COMPLETED_PAGE_SIZE
      setAuto(
        await api.startAuto([...selectedSeverities], {
          produce_enten: produceEnten,
          custom_names: [...selectedCustoms],
        }),
      )
      await refresh()
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  const onStop = async () => {
    setBusy(true)
    setError(null)
    try {
      // 乐观更新：立即显示停止中，避免“无响应”感
      setAuto((prev) =>
        prev
          ? {
              ...prev,
              stopping: true,
              summary: prev.summary
                ? { ...prev.summary, stopping: true }
                : { stopping: true, completed: {} },
            }
          : { running: true, stopping: true, summary: { stopping: true, completed: {} } },
      )
      setAuto(await api.stopAuto())
      await refresh()
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  const onLoadMore = async () => {
    if (loadingMore || !hasMore) return
    setLoadingMore(true)
    setError(null)
    try {
      await refreshCompleted(completedItems.length + COMPLETED_PAGE_SIZE)
    } catch (e) {
      setError(String(e))
    } finally {
      setLoadingMore(false)
    }
  }

  const findVuln = (identifier: string) => vulns.find((v) => v.identifier === identifier)

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle>自动模式</CardTitle>
          <CardDescription>
            对勾选严重度的全局漏洞按优先度与 CVE 新鲜度构建 Docker 并编写 PoC（默认 report / poc / nuclei）；可另勾选补跑 Enten 或设置中的自定义单文件产出。Tools Builder 与 Reviewer 一样由「设置」统一开关，开启后自动模式会在 completed 后按需演进。启动时会扫描 Dockerfile：若 FROM 本机 `autopoc-*` 镜像，将该条标为 docker 失败并重新搭建。并发度与设置中的「并发阶段数」一致。
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex flex-wrap items-center gap-3">
            <span className="text-sm">
              状态：<span className="font-medium">{statusLabel}</span>
            </span>
            {running && auto?.summary?.current && (
              <span className="text-sm text-muted-foreground font-mono truncate max-w-md">
                当前：{auto.summary.current}
              </span>
            )}
            <span className="text-sm text-muted-foreground">
              docker {dockerDone} · poc {pocDone} · 待处理 {pendingCount}
            </span>
          </div>

          <div className="space-y-2">
            <div className="text-sm text-muted-foreground">处理严重度</div>
            <div className="flex flex-wrap gap-4">
              {SEVERITY_OPTIONS.map((opt) => {
                const checked = selectedSeverities.has(opt.value)
                const id = `auto-sev-${opt.value}`
                return (
                  <label
                    key={opt.value}
                    htmlFor={id}
                    className={cn(
                      'flex items-center gap-2 text-sm',
                      running ? 'cursor-not-allowed opacity-70' : 'cursor-pointer',
                    )}
                  >
                    <Checkbox
                      id={id}
                      checked={checked}
                      disabled={running || stopping}
                      onCheckedChange={(next) => toggleSeverity(opt.value, next === true)}
                    />
                    {opt.label}
                  </label>
                )
              })}
            </div>
          </div>

          <div className="space-y-2">
            <div className="text-sm text-muted-foreground">可选补产出</div>
            <div className="flex flex-wrap gap-4">
              <label
                htmlFor="auto-produce-enten"
                className={cn(
                  'flex items-center gap-2 text-sm',
                  running ? 'cursor-not-allowed opacity-70' : 'cursor-pointer',
                )}
              >
                <Checkbox
                  id="auto-produce-enten"
                  checked={produceEnten}
                  disabled={running || stopping}
                  onCheckedChange={(next) => {
                    if (!running) setProduceEnten(next === true)
                  }}
                />
                Enten exp（exp/ 配对 .go+.yml）
              </label>
              {customArtifacts.map((tpl) => {
                const id = `auto-custom-${tpl.name}`
                return (
                  <label
                    key={tpl.name}
                    htmlFor={id}
                    className={cn(
                      'flex items-center gap-2 text-sm',
                      running ? 'cursor-not-allowed opacity-70' : 'cursor-pointer',
                    )}
                  >
                    <Checkbox
                      id={id}
                      checked={selectedCustoms.has(tpl.name)}
                      disabled={running || stopping}
                      onCheckedChange={(next) => toggleCustom(tpl.name, next === true)}
                    />
                    {tpl.name}/{tpl.name}.{tpl.ext}
                  </label>
                )
              })}
            </div>
            {customArtifacts.length === 0 && (
              <p className="text-xs text-muted-foreground">
                尚未安装自定义产出模版，可在「设置」中粘贴 JSON 添加。
              </p>
            )}
          </div>

          <div className="flex flex-wrap gap-2">
            {running ? (
              <Button
                variant="destructive"
                disabled={busy || stopping}
                onClick={onStop}
              >
                {stopping ? '停止中…' : busy ? '请求中…' : '停止'}
              </Button>
            ) : (
              <Button
                disabled={busy || pendingCount === 0 || !severitySelected}
                onClick={onStart}
              >
                {busy ? '启动中…' : '启动自动模式'}
              </Button>
            )}
            <Link to="/" className={cn(buttonVariants({ variant: 'outline' }))}>
              查看漏洞列表
            </Link>
          </div>

          {!severitySelected && !running && (
            <p className="text-sm text-muted-foreground">请至少勾选一个严重度。</p>
          )}
          {severitySelected && pendingCount === 0 && !running && (
            <p className="text-sm text-muted-foreground">
              没有符合勾选严重度的待处理漏洞。请先在{' '}
              <Link to="/jobs" className="text-primary hover:underline">
                任务列表
              </Link>{' '}
              收集漏洞，或调整严重度勾选。
            </p>
          )}
          {error && <p className="text-sm text-destructive">{error}</p>}
        </CardContent>
      </Card>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-base">实时日志</CardTitle>
          </CardHeader>
          <CardContent>
            <LiveLogPanel
              events={events}
              placeholder="等待自动模式输出…"
              autoScroll={running}
              minHeight={420}
            />
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-base">完成记录</CardTitle>
            <CardDescription>
              默认最近 {COMPLETED_PAGE_SIZE} 条；共 {completedTotal} 条
            </CardDescription>
          </CardHeader>
          <CardContent>
            {completedItems.length === 0 ? (
              <p className="text-sm text-muted-foreground">暂无完成项</p>
            ) : (
              <ul className="space-y-2 text-sm">
                {completedItems.map((e) => {
                  const row = findVuln(e.identifier)
                  return (
                    <li
                      key={e.identifier}
                      className="flex flex-wrap items-center gap-x-2 gap-y-1"
                    >
                      {row ? (
                        <Link
                          to={`/vulns/${row.id}`}
                          className="text-primary hover:underline font-mono"
                        >
                          {e.identifier}
                        </Link>
                      ) : (
                        <code className="font-mono">{e.identifier}</code>
                      )}
                      <span className={e.docker ? 'text-green-400' : 'text-muted-foreground'}>
                        docker {e.docker ? '✓' : '–'}
                      </span>
                      <span className={e.poc ? 'text-green-400' : 'text-muted-foreground'}>
                        poc {e.poc ? '✓' : '–'}
                      </span>
                      <span
                        className="text-xs text-muted-foreground tabular-nums"
                        title={e.at ?? undefined}
                      >
                        {formatDateTime(e.at)}
                      </span>
                    </li>
                  )
                })}
              </ul>
            )}
            {hasMore && (
              <Button
                variant="outline"
                size="sm"
                className="mt-3 w-full"
                disabled={loadingMore}
                onClick={onLoadMore}
              >
                {loadingMore
                  ? '加载中…'
                  : `加载更多（还有 ${completedTotal - completedItems.length} 条）`}
              </Button>
            )}
            <Separator className="my-4" />
            <p className="text-xs text-muted-foreground">
              持久化文件：<code className="font-mono">data/auto/summary.json</code>
            </p>
          </CardContent>
        </Card>
      </div>
    </div>
  )
}
