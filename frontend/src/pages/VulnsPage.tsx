import { useEffect, useMemo, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { api, type HostStats, type Vulnerability } from '../api'
import VulnDetailPanel from '../components/VulnDetailPanel'
import { StatusBadge } from '@/components/StatusBadge'
import { Separator } from '@/components/ui/separator'

export default function VulnsPage() {
  const { id } = useParams()
  const navigate = useNavigate()
  const [vulnRows, setVulnRows] = useState<Vulnerability[]>([])
  const [stats, setStats] = useState<HostStats | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [selectedId, setSelectedId] = useState<number | null>(id ? Number(id) : null)

  const refresh = async () => {
    const [v, s] = await Promise.all([api.listVulns(), api.stats()])
    setVulnRows(v)
    setStats(s)
  }

  useEffect(() => {
    refresh().catch((e) => setError(String(e)))
    const t = setInterval(() => refresh().catch(() => undefined), 5000)
    return () => clearInterval(t)
  }, [])

  useEffect(() => {
    const routeId = id ? Number(id) : null
    if (routeId) { setSelectedId(routeId); return }
    if (!selectedId && vulnRows.length > 0) setSelectedId(vulnRows[0].id)
  }, [id, vulnRows, selectedId])

  const sorted = useMemo(() => [...vulnRows].sort((a, b) => b.id - a.id), [vulnRows])
  const selected = vulnRows.find((v) => v.id === selectedId) || null

  return (
    // 占满父容器剩余高度，整体不滚动
    <div className="flex h-[calc(100vh-3.25rem)] overflow-hidden">

      {/* 漏洞目录侧边栏 */}
      <aside className="w-72 shrink-0 flex flex-col border-r border-border bg-background">
        {/* 头部信息 */}
        <div className="px-3 pt-3 pb-2 shrink-0">
          <div className="flex items-center justify-between">
            <span className="text-sm font-semibold">漏洞目录</span>
            <span className="text-xs text-muted-foreground">{sorted.length} 条</span>
          </div>
          {stats && (
            <div className="flex gap-3 mt-1.5 font-mono text-xs text-muted-foreground">
              <span>CPU <b className="text-foreground">{stats.cpu_percent.toFixed(0)}%</b></span>
              <span>MEM <b className="text-foreground">{stats.memory_used_gb}G</b></span>
              <span>Docker <b className="text-foreground">{stats.docker_containers_running}/{stats.docker_containers_total}</b></span>
            </div>
          )}
          <p className="text-xs text-muted-foreground mt-1.5">
            新建任务请前往{' '}
            <Link to="/jobs" className="text-primary hover:underline">任务列表</Link>
          </p>
        </div>

        <Separator />

        {/* 可滚动列表 */}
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
                selectedId === v.id
                  ? 'bg-muted ring-1 ring-primary/40'
                  : 'hover:bg-muted/60'
              }`}
            >
              <div className="flex items-center justify-between gap-1.5 mb-0.5">
                <code className="text-xs font-mono truncate">{v.identifier}</code>
                <StatusBadge status={v.status} />
              </div>
              <div className="text-xs text-muted-foreground line-clamp-1">{v.title}</div>
              {v.docker_env?.target_url && (
                <div className="text-xs text-muted-foreground/70 truncate mt-0.5">
                  {v.docker_env.target_url}
                </div>
              )}
            </button>
          ))}
          {error && <p className="text-xs text-destructive px-2">{error}</p>}
        </div>
      </aside>

      {/* 详情主区域：独立滚动 */}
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
