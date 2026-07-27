import { useEffect, useMemo, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import {
  api,
  type AutoStatus,
  type HostStats,
  type LogEvent,
  type Vulnerability,
} from '../api'
import VulnDetailPanel from '../components/VulnDetailPanel'
import LiveLogPanel from '../components/LiveLogPanel'
import { StatusBadge } from '@/components/StatusBadge'
import { SeverityBadge, VulnTypeBadge } from '@/components/VulnBadges'
import { Separator } from '@/components/ui/separator'
import { Button } from '@/components/ui/button'

export default function VulnsPage() {
  const { id } = useParams()
  const navigate = useNavigate()
  const [vulnRows, setVulnRows] = useState<Vulnerability[]>([])
  const [stats, setStats] = useState<HostStats | null>(null)
  const [auto, setAuto] = useState<AutoStatus | null>(null)
  const [autoEvents, setAutoEvents] = useState<LogEvent[]>([])
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [selectedId, setSelectedId] = useState<number | null>(id ? Number(id) : null)
  const [showAutoPanel, setShowAutoPanel] = useState(false)

  const refresh = async () => {
    const [v, s, a] = await Promise.all([
      api.listVulns(),
      api.stats(),
      api.getAutoStatus(),
    ])
    setVulnRows(v)
    setStats(s)
    setAuto(a)
    if (a.running) setShowAutoPanel(true)
  }

  useEffect(() => {
    refresh().catch((e) => setError(String(e)))
    const t = setInterval(() => refresh().catch(() => undefined), 4000)
    return () => clearInterval(t)
  }, [])

  const running = Boolean(auto?.running)

  useEffect(() => {
    let cancelled = false
    let offset = 0
    setAutoEvents([])
    const tick = async () => {
      try {
        const chunk = await api.getAutoEvents(offset)
        if (cancelled) return
        offset = chunk.offset
        if (chunk.events.length) {
          setAutoEvents((prev) => [...prev, ...chunk.events])
        }
      } catch {
        // ignore
      }
    }
    tick()
    const t = setInterval(tick, 1500)
    return () => {
      cancelled = true
      clearInterval(t)
    }
  }, [running])

  useEffect(() => {
    const routeId = id ? Number(id) : null
    if (routeId) {
      setSelectedId(routeId)
      return
    }
    if (!selectedId && vulnRows.length > 0) setSelectedId(vulnRows[0].id)
  }, [id, vulnRows, selectedId])

  const sorted = useMemo(() => [...vulnRows].sort((a, b) => b.id - a.id), [vulnRows])
  const selected = vulnRows.find((v) => v.id === selectedId) || null
  const pendingCount = vulnRows.filter((v) => v.status !== 'completed').length
  const summary = auto?.summary
  const completedEntries = useMemo(() => {
    const map = summary?.completed || {}
    return Object.entries(map).map(([identifier, flags]) => ({
      identifier,
      docker: Boolean(flags?.docker),
      poc: Boolean(flags?.poc),
    }))
  }, [summary?.completed])
  const dockerDone = completedEntries.filter((e) => e.docker).length
  const pocDone = completedEntries.filter((e) => e.poc).length

  const findVulnByIdentifier = (identifier: string) =>
    vulnRows.find((v) => v.identifier === identifier)

  const onStartAuto = async () => {
    setBusy(true)
    setError(null)
    try {
      setAutoEvents([])
      const next = await api.startAuto()
      setAuto(next)
      setShowAutoPanel(true)
      await refresh()
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  const onStopAuto = async () => {
    setBusy(true)
    setError(null)
    try {
      setAuto(await api.stopAuto())
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="flex h-[calc(100vh-3.25rem)] overflow-hidden">
      <aside className="w-80 shrink-0 flex flex-col border-r border-border bg-background">
        <div className="px-3 pt-3 pb-2 shrink-0 space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-sm font-semibold">漏洞目录</span>
            <span className="text-xs text-muted-foreground">{sorted.length} 条</span>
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

          <div className="rounded-md border bg-muted/30 p-2 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <div>
                <div className="text-xs font-semibold">全局自动模式</div>
                <div className="text-[11px] text-muted-foreground leading-snug">
                  按严重度 → CVE 新鲜度处理全部未完成漏洞
                </div>
              </div>
              <div className="text-[11px] text-muted-foreground shrink-0">
                {running ? '运行中' : summary?.stopped ? '已停止' : summary ? '空闲' : '未启动'}
              </div>
            </div>
            <div className="flex gap-2">
              {running ? (
                <Button size="sm" variant="outline" disabled={busy} onClick={onStopAuto} className="flex-1">
                  停止
                </Button>
              ) : (
                <Button
                  size="sm"
                  disabled={busy || pendingCount === 0}
                  onClick={onStartAuto}
                  className="flex-1"
                >
                  启动自动
                </Button>
              )}
              <Button
                size="sm"
                variant="ghost"
                onClick={() => setShowAutoPanel((v) => !v)}
                disabled={!summary && !running}
              >
                {showAutoPanel ? '收起' : '记录'}
              </Button>
            </div>
            {running && summary?.current && (
              <p className="text-[11px] font-mono text-muted-foreground truncate">
                当前：{summary.current}
              </p>
            )}
            <p className="text-[11px] text-muted-foreground">
              docker {dockerDone} · poc {pocDone} · 待处理 {pendingCount}
            </p>
          </div>

          <p className="text-xs text-muted-foreground">
            新建任务请前往{' '}
            <Link to="/jobs" className="text-primary hover:underline">
              任务列表
            </Link>
          </p>
          {error && <p className="text-xs text-destructive">{error}</p>}
        </div>

        <Separator />

        {showAutoPanel && (completedEntries.length > 0 || autoEvents.length > 0) && (
          <div className="shrink-0 max-h-[40%] overflow-y-auto border-b border-border px-3 py-2 space-y-2 text-xs">
            <div className="font-semibold text-sm">完成记录</div>
            {completedEntries.length === 0 ? (
              <p className="text-muted-foreground">暂无完成项</p>
            ) : (
              <ul className="space-y-1">
                {completedEntries.map((e) => {
                  const row = findVulnByIdentifier(e.identifier)
                  return (
                    <li key={e.identifier} className="flex flex-wrap items-center gap-1.5">
                      {row ? (
                        <button
                          type="button"
                          className="text-primary hover:underline font-mono"
                          onClick={() => {
                            setSelectedId(row.id)
                            navigate(`/vulns/${row.id}`)
                          }}
                        >
                          {e.identifier}
                        </button>
                      ) : (
                        <code className="font-mono">{e.identifier}</code>
                      )}
                      <span className={e.docker ? 'text-green-400' : 'text-muted-foreground'}>
                        docker{e.docker ? '✓' : '–'}
                      </span>
                      <span className={e.poc ? 'text-green-400' : 'text-muted-foreground'}>
                        poc{e.poc ? '✓' : '–'}
                      </span>
                    </li>
                  )
                })}
              </ul>
            )}
            <LiveLogPanel
              events={autoEvents}
              placeholder="自动模式日志…"
              autoScroll={running}
              minHeight={120}
            />
          </div>
        )}

        <div className="flex-1 min-h-0 overflow-y-auto overscroll-contain px-2 py-2 space-y-1">
          {sorted.length === 0 && !error && (
            <p className="text-xs text-muted-foreground px-2 py-1">暂无漏洞。</p>
          )}
          {sorted.map((v) => (
            <button
              key={v.id}
              type="button"
              onClick={() => {
                setSelectedId(v.id)
                navigate(`/vulns/${v.id}`)
              }}
              className={`w-full text-left rounded-md px-2.5 py-2 transition-colors text-sm ${
                selectedId === v.id ? 'bg-muted ring-1 ring-primary/40' : 'hover:bg-muted/60'
              }`}
            >
              <div className="flex items-center justify-between gap-1.5 mb-0.5">
                <code className="text-xs font-mono truncate">{v.identifier}</code>
                <StatusBadge status={v.status} />
              </div>
              <div className="flex flex-wrap items-center gap-1 mb-0.5">
                <VulnTypeBadge vulnType={v.vuln_type} />
                <SeverityBadge severity={v.severity} />
              </div>
              <div className="text-xs text-muted-foreground line-clamp-1">{v.title}</div>
              {v.docker_env?.target_url && (
                <div className="text-xs text-muted-foreground/70 truncate mt-0.5">
                  {v.docker_env.target_url}
                </div>
              )}
            </button>
          ))}
        </div>
      </aside>

      <main className="flex-1 min-w-0 overflow-y-auto bg-background/50">
        {selected ? (
          <div className="p-4">
            <VulnDetailPanel vulnId={selected.id} />
          </div>
        ) : (
          <div className="flex items-center justify-center h-full text-muted-foreground text-sm">
            请选择一个漏洞查看详情
          </div>
        )}
      </main>
    </div>
  )
}
