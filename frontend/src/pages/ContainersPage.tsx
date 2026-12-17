import { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { RefreshCw, Square, Trash2 } from 'lucide-react'
import {
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import {
  api,
  type DockerContainer,
  type DockerImagePruneResult,
  type DockerImageUsage,
  type TokenDailyPoint,
} from '../api'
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
import { useModelPrices } from '@/components/ModelPriceProvider'
import { formatUsd, priceDailySeries } from '@/lib/modelPrices'
import { formatTokens } from '@/lib/utils'

const PHASE_SERIES = [
  { key: 'avg_docker', name: 'Docker', color: '#38bdf8' },
  { key: 'avg_poc', name: 'Worker', color: '#a78bfa' },
  { key: 'avg_review', name: 'Reviewer', color: '#34d399' },
  { key: 'avg_tools_builder', name: 'Tools Builder', color: '#fb7185' },
  { key: 'avg_observer', name: 'Observer', color: '#fbbf24' },
  { key: 'avg_total', name: '总体', color: '#f87171' },
] as const

const IO_SERIES = [
  { key: 'avg_input', name: '输入', color: '#38bdf8' },
  { key: 'avg_output', name: '输出', color: '#fb923c' },
  { key: 'avg_total', name: '合计', color: '#f87171' },
] as const

type TokenChartMode = 'io' | 'phase'

type ChartRow = {
  date: string
  label: string
  avg_docker: number | null
  avg_poc: number | null
  avg_review: number | null
  avg_tools_builder: number | null
  avg_observer: number | null
  avg_total: number | null
  avg_input: number | null
  avg_output: number | null
  avg_cached: number | null
  cache_hit_rate: number | null
}

function toChartRows(series: TokenDailyPoint[]): ChartRow[] {
  return series.map((p) => ({
    date: p.date,
    label: p.date.slice(5),
    avg_docker: p.avg_docker,
    avg_poc: p.avg_poc,
    avg_review: p.avg_review,
    avg_tools_builder: p.avg_tools_builder ?? null,
    avg_observer: p.avg_observer,
    avg_total: p.avg_total,
    avg_input: p.avg_input ?? null,
    avg_output: p.avg_output ?? null,
    avg_cached: p.avg_cached ?? null,
    cache_hit_rate: p.cache_hit_rate ?? null,
  }))
}

function formatCacheRate(v: number | null | undefined): string {
  if (v == null || Number.isNaN(Number(v))) return '—'
  return `${Number(v).toFixed(1)}%`
}

export default function ContainersPage() {
  const [containers, setContainers] = useState<DockerContainer[]>([])
  const [runningOnly, setRunningOnly] = useState(true)
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [imageUsage, setImageUsage] = useState<DockerImageUsage | null>(null)
  const [pruneResult, setPruneResult] = useState<DockerImagePruneResult | null>(null)
  const [tokenDays, setTokenDays] = useState<30 | 90>(30)
  const [tokenSeries, setTokenSeries] = useState<TokenDailyPoint[]>([])
  const [tokenError, setTokenError] = useState<string | null>(null)
  const [tokenMode, setTokenMode] = useState<TokenChartMode>('io')
  const prices = useModelPrices()

  const refresh = async () => {
    const list = await api.listContainers(runningOnly)
    setContainers(list)
    setSelected((prev) => {
      const ids = new Set(list.map((c) => c.id))
      return new Set([...prev].filter((id) => ids.has(id)))
    })
  }

  const refreshUsage = async () => {
    try {
      setImageUsage(await api.getDockerImageUsage())
    } catch {
      setImageUsage(null)
    }
  }

  const refreshTokens = async (days: 30 | 90 = tokenDays) => {
    try {
      const data = await api.getTokenDaily(days)
      setTokenSeries(data.series)
      setTokenError(null)
    } catch (e) {
      setTokenError(String(e))
    }
  }

  useEffect(() => {
    refresh().catch((e) => setError(String(e)))
    refreshUsage().catch(() => undefined)
    const t = setInterval(() => {
      refresh().catch(() => undefined)
    }, 5000)
    return () => clearInterval(t)
  }, [runningOnly])

  useEffect(() => {
    refreshTokens(tokenDays).catch(() => undefined)
  }, [tokenDays])

  const moneySeries = useMemo(
    () => (prices.enabled ? priceDailySeries(tokenSeries, prices.models, prices.roleModels) : null),
    [tokenSeries, prices],
  )
  const showMoney = moneySeries != null
  const chartData = useMemo(
    () => toChartRows(showMoney ? moneySeries : tokenSeries),
    [moneySeries, showMoney, tokenSeries],
  )
  const hasChartData = useMemo(
    () =>
      chartData.some(
        (r) =>
          r.avg_docker != null ||
          r.avg_poc != null ||
          r.avg_review != null ||
          r.avg_tools_builder != null ||
          r.avg_observer != null ||
          r.avg_total != null ||
          r.avg_input != null ||
          r.avg_output != null,
      ),
    [chartData],
  )
  const hasCacheRate = useMemo(
    () => chartData.some((r) => r.cache_hit_rate != null),
    [chartData],
  )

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

  const pruneImages = async () => {
    if (
      !window.confirm(
        '清理未使用镜像、构建缓存、Volume，并删除已停止的靶场容器？\n运行中的容器不受影响；更细粒度选项请到「设置 → 镜像清理」。',
      )
    ) {
      return
    }
    setBusy(true)
    setError(null)
    setPruneResult(null)
    try {
      const result = await api.pruneDockerImages({
        mode: 'unused',
        prune_build_cache: true,
        remove_stopped: true,
        prune_volumes: true,
      })
      setPruneResult(result)
      await refreshUsage()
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
            {imageUsage
              ? ` · 镜像 ${imageUsage.image_count} 个 / ${imageUsage.total_gb} GB（悬空 ${imageUsage.dangling_count}）`
              : ''}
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
            onClick={() => {
              refresh().catch((e) => setError(String(e)))
              refreshUsage().catch(() => undefined)
              refreshTokens().catch(() => undefined)
            }}
          >
            <RefreshCw className="size-3.5" />
            刷新
          </Button>
          <Button variant="outline" size="sm" disabled={busy} onClick={() => void pruneImages()}>
            <Trash2 className="size-3.5" />
            清理镜像
          </Button>
        </div>
      </div>

      {pruneResult && !pruneResult.skipped && (
        <p className="text-sm text-green-400">
          镜像清理完成：删除 {pruneResult.images_deleted} 个镜像 · 构建缓存{' '}
          {pruneResult.build_cache_deleted} · Volume {pruneResult.volumes_deleted ?? 0} · 释放{' '}
          {pruneResult.freed_mb} MB
          {pruneResult.errors.length > 0 ? `（部分错误：${pruneResult.errors.join('；')}）` : ''}
        </p>
      )}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">{showMoney ? '日均花费' : 'Token 日均用量'}</CardTitle>
          <CardDescription>
            {showMoney
              ? tokenMode === 'io'
                ? '按当前模型单价把日均输入 / 输出换算成美元；右轴仍是缓存命中率。只有合计、没有输入输出拆分的日期留空'
                : '按当前模型单价换算各阶段日均花费（美元）。无法拆分输入输出的日期留空'
              : tokenMode === 'io'
                ? '按阶段结束日（UTC）统计日均输入 / 输出 / 合计；右轴为缓存命中率（缓存 ⊆ 输入）'
                : '按阶段结束日（UTC）统计 docker / Worker / Reviewer / Tools Builder / Observer 与总体日均 token'}
          </CardDescription>
          <CardAction>
            <div className="flex items-center gap-2 flex-wrap">
              <Button
                size="sm"
                variant={tokenMode === 'io' ? 'default' : 'outline'}
                onClick={() => setTokenMode('io')}
              >
                输入/输出
              </Button>
              <Button
                size="sm"
                variant={tokenMode === 'phase' ? 'default' : 'outline'}
                onClick={() => setTokenMode('phase')}
              >
                按阶段
              </Button>
              <Button
                size="sm"
                variant={tokenDays === 30 ? 'default' : 'outline'}
                onClick={() => setTokenDays(30)}
              >
                近 30 天
              </Button>
              <Button
                size="sm"
                variant={tokenDays === 90 ? 'default' : 'outline'}
                onClick={() => setTokenDays(90)}
              >
                近 90 天
              </Button>
            </div>
          </CardAction>
        </CardHeader>
        <CardContent>
          {tokenError && (
            <p className="text-sm text-destructive mb-3">{tokenError}</p>
          )}
          {!hasChartData ? (
            <p className="text-sm text-muted-foreground py-10 text-center">
              暂无带 token 落库的阶段记录，新跑完后会出现趋势
            </p>
          ) : (
            <div className="h-72 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart
                  data={chartData}
                  margin={{
                    top: 8,
                    right: tokenMode === 'io' && hasCacheRate ? 44 : 12,
                    left: 0,
                    bottom: 0,
                  }}
                >
                  <CartesianGrid strokeDasharray="3 3" className="stroke-border" />
                  <XAxis
                    dataKey="label"
                    tick={{ fontSize: 11 }}
                    className="text-muted-foreground"
                  />
                  <YAxis
                    yAxisId="tokens"
                    tick={{ fontSize: 11 }}
                    tickFormatter={(v) => (showMoney ? formatUsd(Number(v)) : formatTokens(Number(v)))}
                    width={showMoney ? 64 : 48}
                    className="text-muted-foreground"
                  />
                  {tokenMode === 'io' && hasCacheRate && (
                    <YAxis
                      yAxisId="cache"
                      orientation="right"
                      domain={[0, 100]}
                      tick={{ fontSize: 11 }}
                      tickFormatter={(v) => `${v}%`}
                      width={40}
                      className="text-muted-foreground"
                    />
                  )}
                  <Tooltip
                    contentStyle={{
                      background: 'var(--popover)',
                      border: '1px solid var(--border)',
                      borderRadius: 8,
                      fontSize: 12,
                    }}
                    labelFormatter={(_, payload) =>
                      (payload?.[0]?.payload as ChartRow | undefined)?.date || ''
                    }
                    formatter={(value: number | string, name: string) => {
                      if (typeof value !== 'number') return ['—', name]
                      if (name === '缓存命中率') return [formatCacheRate(value), name]
                      return [showMoney ? formatUsd(value) : formatTokens(value), name]
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: 12 }} />
                  {/* Recharts 不会展开 Fragment 子节点，须用数组扁平渲染 Line */}
                  {tokenMode === 'phase'
                    ? PHASE_SERIES.map((s) => (
                        <Line
                          key={s.key}
                          yAxisId="tokens"
                          type="monotone"
                          dataKey={s.key}
                          name={s.name}
                          stroke={s.color}
                          strokeWidth={s.key === 'avg_total' ? 2.5 : 1.75}
                          dot={false}
                          connectNulls={!showMoney}
                        />
                      ))
                    : [
                        ...IO_SERIES.map((s) => (
                          <Line
                            key={s.key}
                            yAxisId="tokens"
                            type="monotone"
                            dataKey={s.key}
                            name={s.name}
                            stroke={s.color}
                            strokeWidth={s.key === 'avg_total' ? 2.5 : 1.75}
                            dot={false}
                            connectNulls={!showMoney}
                          />
                        )),
                        ...(hasCacheRate
                          ? [
                              <Line
                                key="cache_hit_rate"
                                yAxisId="cache"
                                type="monotone"
                                dataKey="cache_hit_rate"
                                name="缓存命中率"
                                stroke="#34d399"
                                strokeWidth={1.75}
                                strokeDasharray="4 3"
                                dot={false}
                                connectNulls
                              />,
                            ]
                          : []),
                      ]}
                </LineChart>
              </ResponsiveContainer>
            </div>
          )}
          {tokenMode === 'io' && hasChartData && !hasCacheRate && (
            <p className="text-xs text-muted-foreground mt-2">
              暂无缓存命中数据（需新跑阶段才会落库 cached）；历史回填只有输入/输出
            </p>
          )}
        </CardContent>
      </Card>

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
