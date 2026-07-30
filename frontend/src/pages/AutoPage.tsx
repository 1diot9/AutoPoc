import { useCallback, useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  api,
  type AutoCompletedItem,
  type AutoStatus,
  type LogEvent,
  type VulnerabilityListItem,
} from '../api'
import LiveLogPanel from '@/components/LiveLogPanel'
import { Button } from '@/components/ui/button'
import { buttonVariants } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Separator } from '@/components/ui/separator'
import { cn, formatDateTime } from '@/lib/utils'

const COMPLETED_PAGE_SIZE = 10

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
    const [a, v] = await Promise.all([api.getAutoStatus(), api.listVulns()])
    setAuto(a)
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

  const pendingCount = vulns.filter((v) => v.status !== 'completed').length
  const hasMore = completedItems.length < completedTotal

  const statusLabel = stopping
    ? '停止中…'
    : running
      ? '运行中'
      : auto?.summary?.stopped
        ? '已停止'
        : auto?.summary
          ? '空闲'
          : '未启动'

  const onStart = async () => {
    setBusy(true)
    setError(null)
    try {
      setEvents([])
      completedLimitRef.current = COMPLETED_PAGE_SIZE
      setAuto(await api.startAuto())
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
            对全局漏洞列表按严重度优先、其次 CVE 新鲜度构建 Docker 并编写 PoC；并发度与设置中的「并发阶段数」一致；运行中新增的漏洞会自动纳入；docker 失败最多接续 3 次、poc 失败最多新开重试 3 次，每个漏洞完成后关闭容器。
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
              <Button disabled={busy || pendingCount === 0} onClick={onStart}>
                {busy ? '启动中…' : '启动自动模式'}
              </Button>
            )}
            <Link to="/" className={cn(buttonVariants({ variant: 'outline' }))}>
              查看漏洞列表
            </Link>
          </div>

          {pendingCount === 0 && !running && (
            <p className="text-sm text-muted-foreground">
              没有待处理漏洞。请先在{' '}
              <Link to="/jobs" className="text-primary hover:underline">
                任务列表
              </Link>{' '}
              收集漏洞。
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
