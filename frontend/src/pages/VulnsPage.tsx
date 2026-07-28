import { useEffect, useMemo, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { Download, Package } from 'lucide-react'
import { api, type HostStats, type Vulnerability } from '../api'
import VulnDetailPanel from '../components/VulnDetailPanel'
import { StatusBadge } from '@/components/StatusBadge'
import { SeverityBadge, VulnTypeBadge } from '@/components/VulnBadges'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Separator } from '@/components/ui/separator'

export default function VulnsPage() {
  const { id } = useParams()
  const navigate = useNavigate()
  const [vulnRows, setVulnRows] = useState<Vulnerability[]>([])
  const [stats, setStats] = useState<HostStats | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [selectedId, setSelectedId] = useState<number | null>(id ? Number(id) : null)
  const [checkedIds, setCheckedIds] = useState<Set<number>>(new Set())
  const [downloading, setDownloading] = useState(false)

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
    if (routeId) {
      setSelectedId(routeId)
      return
    }
    if (!selectedId && vulnRows.length > 0) setSelectedId(vulnRows[0].id)
  }, [id, vulnRows, selectedId])

  const sorted = useMemo(() => [...vulnRows].sort((a, b) => b.id - a.id), [vulnRows])
  const selected = vulnRows.find((v) => v.id === selectedId) || null
  const completedCount = useMemo(
    () => vulnRows.filter((v) => v.status === 'completed').length,
    [vulnRows],
  )
  const checkedCount = checkedIds.size
  const allVisibleChecked = sorted.length > 0 && sorted.every((v) => checkedIds.has(v.id))

  const toggleChecked = (vulnId: number, next?: boolean) => {
    setCheckedIds((prev) => {
      const copy = new Set(prev)
      const shouldCheck = next ?? !copy.has(vulnId)
      if (shouldCheck) copy.add(vulnId)
      else copy.delete(vulnId)
      return copy
    })
  }

  const toggleCheckAll = (next: boolean) => {
    if (!next) {
      setCheckedIds(new Set())
      return
    }
    setCheckedIds(new Set(sorted.map((v) => v.id)))
  }

  const runDownload = async (action: () => Promise<void>) => {
    setDownloading(true)
    setError(null)
    try {
      await action()
    } catch (e) {
      setError(String(e))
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
          <div className="flex flex-wrap gap-1.5 pt-0.5">
            <Button
              size="sm"
              variant="outline"
              className="h-7 px-2 text-xs"
              disabled={downloading || checkedCount === 0}
              onClick={() =>
                runDownload(() => api.downloadVulnPacks([...checkedIds]))
              }
            >
              <Download className="size-3" />
              下载选中{checkedCount > 0 ? ` (${checkedCount})` : ''}
            </Button>
            <Button
              size="sm"
              variant="outline"
              className="h-7 px-2 text-xs"
              disabled={downloading || completedCount === 0}
              title={completedCount === 0 ? '暂无 completed 漏洞' : `打包 ${completedCount} 条已完成`}
              onClick={() => runDownload(() => api.downloadCompletedPacks())}
            >
              <Package className="size-3" />
              全部已完成{completedCount > 0 ? ` (${completedCount})` : ''}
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
            <p className="text-xs text-muted-foreground px-2 py-1">暂无漏洞。</p>
          )}
          {sorted.map((v) => (
            <div
              key={v.id}
              className={`flex items-start gap-2 rounded-md px-2 py-2 transition-colors text-sm ${
                selectedId === v.id ? 'bg-muted ring-1 ring-primary/40' : 'hover:bg-muted/60'
              }`}
            >
              <Checkbox
                className="mt-0.5"
                checked={checkedIds.has(v.id)}
                onCheckedChange={(checked) => toggleChecked(v.id, checked === true)}
                onClick={(e) => e.stopPropagation()}
              />
              <button
                type="button"
                className="min-w-0 flex-1 text-left"
                onClick={() => {
                  setSelectedId(v.id)
                  navigate(`/vulns/${v.id}`)
                }}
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
            </div>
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
