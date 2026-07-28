import { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { RefreshCw, Square } from 'lucide-react'
import { api, type DockerContainer } from '../api'
import { Button } from '@/components/ui/button'
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Checkbox } from '@/components/ui/checkbox'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { StatusBadge } from '@/components/StatusBadge'

export default function ContainersPage() {
  const [containers, setContainers] = useState<DockerContainer[]>([])
  const [runningOnly, setRunningOnly] = useState(true)
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const refresh = async () => {
    const list = await api.listContainers(runningOnly)
    setContainers(list)
    setSelected((prev) => {
      const ids = new Set(list.map((c) => c.id))
      return new Set([...prev].filter((id) => ids.has(id)))
    })
  }

  useEffect(() => {
    refresh().catch((e) => setError(String(e)))
    const t = setInterval(() => refresh().catch(() => undefined), 5000)
    return () => clearInterval(t)
  }, [runningOnly])

  const runningCount = useMemo(
    () => containers.filter((c) => c.status === 'running').length,
    [containers],
  )

  const allSelected =
    containers.length > 0 && containers.every((c) => selected.has(c.id))

  const toggleAll = (checked: boolean) => {
    if (checked) {
      setSelected(new Set(containers.map((c) => c.id)))
    } else {
      setSelected(new Set())
    }
  }

  const toggleOne = (id: string, checked: boolean) => {
    setSelected((prev) => {
      const next = new Set(prev)
      if (checked) next.add(id)
      else next.delete(id)
      return next
    })
  }

  const stopOne = async (id: string) => {
    setBusy(true)
    setError(null)
    try {
      await api.stopContainer(id)
      await refresh()
      setSelected((prev) => {
        const next = new Set(prev)
        next.delete(id)
        return next
      })
    } catch (err) {
      setError(String(err))
    } finally {
      setBusy(false)
    }
  }

  const stopSelected = async () => {
    const ids = [...selected]
    if (ids.length === 0) return
    setBusy(true)
    setError(null)
    try {
      const { results } = await api.stopContainers(ids)
      const failed = results.filter((r) => r.error)
      if (failed.length > 0) {
        setError(
          `部分停止失败：${failed.map((r) => `${r.id.slice(0, 12)} (${r.error})`).join('；')}`,
        )
      }
      setSelected(new Set())
      await refresh()
    } catch (err) {
      setError(String(err))
    } finally {
      setBusy(false)
    }
  }

  const stopAllRunning = async () => {
    const ids = containers.filter((c) => c.status === 'running').map((c) => c.id)
    if (ids.length === 0) return
    setBusy(true)
    setError(null)
    try {
      await api.stopContainers(ids)
      setSelected(new Set())
      await refresh()
    } catch (err) {
      setError(String(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex items-start justify-between gap-4 flex-wrap">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">容器监控</h1>
          <p className="text-sm text-muted-foreground mt-1">
            本项目靶场容器（label <code className="text-xs">autopoc=1</code>）
            {runningOnly ? ` · 运行中 ${runningCount}` : ` · 共 ${containers.length}，运行中 ${runningCount}`}
          </p>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          <Button
            variant={runningOnly ? 'default' : 'outline'}
            size="sm"
            onClick={() => setRunningOnly(true)}
          >
            仅运行中
          </Button>
          <Button
            variant={!runningOnly ? 'default' : 'outline'}
            size="sm"
            onClick={() => setRunningOnly(false)}
          >
            全部
          </Button>
          <Button
            variant="outline"
            size="sm"
            disabled={busy}
            onClick={() => refresh().catch((e) => setError(String(e)))}
          >
            <RefreshCw className="size-3.5" />
            刷新
          </Button>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">容器列表</CardTitle>
          <CardDescription>可单停或勾选后批量停止</CardDescription>
          <CardAction>
            <div className="flex items-center gap-2 flex-wrap">
              <Button
                size="sm"
                variant="destructive"
                disabled={busy || selected.size === 0}
                onClick={stopSelected}
              >
                <Square className="size-3.5" />
                停止所选 ({selected.size})
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={busy || runningCount === 0}
                onClick={stopAllRunning}
              >
                停止全部运行中
              </Button>
            </div>
          </CardAction>
        </CardHeader>
        <CardContent className="p-0">
          {error && (
            <p className="text-sm text-destructive px-4 py-2 border-b border-border">{error}</p>
          )}
          <Table className="table-fixed">
            <TableHeader>
              <TableRow>
                <TableHead className="w-10 pl-4">
                  <Checkbox
                    checked={allSelected}
                    onCheckedChange={(v) => toggleAll(Boolean(v))}
                    disabled={containers.length === 0}
                    aria-label="全选"
                  />
                </TableHead>
                <TableHead className="w-28">ID</TableHead>
                <TableHead>名称</TableHead>
                <TableHead className="w-28">状态</TableHead>
                <TableHead>漏洞</TableHead>
                <TableHead className="w-40">镜像</TableHead>
                <TableHead className="w-44">端口</TableHead>
                <TableHead className="w-20 text-right pr-4">操作</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {containers.length === 0 && (
                <TableRow>
                  <TableCell colSpan={8} className="text-center text-muted-foreground py-10">
                    {runningOnly ? '当前没有运行中的 AutoPoc 容器' : '未发现 AutoPoc 容器'}
                  </TableCell>
                </TableRow>
              )}
              {containers.map((c) => {
                const portsText = c.ports.join(', ')
                return (
                <TableRow key={c.id}>
                  <TableCell className="pl-4">
                    <Checkbox
                      checked={selected.has(c.id)}
                      onCheckedChange={(v) => toggleOne(c.id, Boolean(v))}
                      aria-label={`选择 ${c.name}`}
                    />
                  </TableCell>
                  <TableCell className="font-mono text-xs">{c.short_id}</TableCell>
                  <TableCell className="font-mono text-sm max-w-0 truncate" title={c.name}>
                    {c.name}
                  </TableCell>
                  <TableCell>
                    <StatusBadge status={c.status} />
                  </TableCell>
                  <TableCell className="max-w-0 truncate">
                    {c.vulnerability_id ? (
                      <Link
                        to={`/vulns/${c.vulnerability_id}`}
                        className="text-primary hover:underline text-sm"
                        title={c.vuln_identifier || `#${c.vulnerability_id}`}
                      >
                        {c.vuln_identifier || `#${c.vulnerability_id}`}
                      </Link>
                    ) : (
                      <span className="text-muted-foreground text-sm">
                        {c.vuln_identifier || '—'}
                      </span>
                    )}
                  </TableCell>
                  <TableCell className="text-xs text-muted-foreground max-w-0 truncate" title={c.image}>
                    {c.image}
                  </TableCell>
                  <TableCell className="text-xs font-mono max-w-0 truncate" title={portsText || undefined}>
                    {c.ports.length > 0 ? portsText : (
                      <span className="text-muted-foreground">—</span>
                    )}
                  </TableCell>
                  <TableCell className="text-right pr-4 whitespace-nowrap">
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={busy || c.status !== 'running'}
                      onClick={() => stopOne(c.id)}
                    >
                      停止
                    </Button>
                  </TableCell>
                </TableRow>
                )
              })}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  )
}
