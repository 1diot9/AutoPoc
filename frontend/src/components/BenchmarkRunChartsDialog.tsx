import { useMemo, type CSSProperties, type ReactNode } from 'react'
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import type {
  BenchmarkRunSummary,
  BenchmarkTokenIO,
  BenchmarkTokensDetail,
} from '@/api'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { cn, formatTokens } from '@/lib/utils'
import { useModelPrices } from '@/components/ModelPriceProvider'
import { formatUsd, hasTokens, PHASE_ROLE, type UsageRole } from '@/lib/modelPrices'

const ROLE_KEYS = ['worker', 'reviewer', 'observer', 'tools_builder'] as const
const PHASE_KEYS = ['docker', 'poc', 'review', 'tools_builder', 'observer'] as const

const ROLE_LABEL: Record<string, string> = {
  worker: 'Worker',
  reviewer: 'Reviewer',
  observer: 'Observer',
  tools_builder: 'Tools Builder',
  docker: 'docker',
  poc: 'poc',
  review: 'review',
}

const IO_COLORS = {
  input: '#38bdf8',
  output: '#34d399',
  cached: '#fbbf24',
}

const PIE_COLORS = ['#34d399', '#f87171', '#38bdf8', '#a78bfa', '#fbbf24', '#fb7185']

const FAIL_LABEL: Record<string, string> = {
  docker_failed: 'docker 失败',
  poc_failed: 'poc 失败',
  commentary_loop: 'commentary 死循环',
  max_retries: '达最大重试',
  review_reject: 'Reviewer 打回',
  review_forced_pass: '强制通过',
  review_exhausted: '审核打回超限',
  cancelled: '取消/停止',
}

type Props = {
  open: boolean
  onOpenChange: (open: boolean) => void
  run: BenchmarkRunSummary | null
  focusCloneId?: number | null
}

function ioOf(detail: BenchmarkTokensDetail | null | undefined, kind: 'roles' | 'phases', key: string): BenchmarkTokenIO {
  const bucket = kind === 'roles' ? detail?.roles : detail?.phases
  const row = bucket?.[key as keyof typeof bucket] as BenchmarkTokenIO | undefined
  return {
    input: Number(row?.input || 0),
    output: Number(row?.output || 0),
    cached: Number(row?.cached || 0),
    total: Number(row?.total || 0),
  }
}

function shortId(id: string, max = 18) {
  const s = id.trim()
  if (s.length <= max) return s
  return `${s.slice(0, max - 1)}…`
}

function tooltipStyle(): CSSProperties {
  return {
    background: 'var(--popover)',
    border: '1px solid var(--border)',
    borderRadius: 8,
    fontSize: 12,
  }
}

function ChartBlock({
  title,
  empty,
  children,
  className,
}: {
  title: string
  empty?: boolean
  children: ReactNode
  className?: string
}) {
  return (
    <div className={cn('rounded-lg border border-border p-3 space-y-2', className)}>
      <div className="text-sm font-medium">{title}</div>
      {empty ? (
        <p className="text-xs text-muted-foreground py-10 text-center">暂无数据</p>
      ) : (
        <div className="h-56 w-full">{children}</div>
      )}
    </div>
  )
}

export function BenchmarkRunChartsDialog({
  open,
  onOpenChange,
  run,
  focusCloneId = null,
}: Props) {
  const prices = useModelPrices()
  const totals = run?.totals
  const results = (run?.results || []) as Array<Record<string, unknown>>

  const outcomeData = useMemo(() => {
    const ok = Number(totals?.success_count || 0)
    const fail = Number(totals?.fail_count || Math.max(0, (totals?.vuln_count || 0) - ok))
    return [
      { name: '成功', value: ok },
      { name: '失败', value: fail },
    ].filter((d) => d.value > 0)
  }, [totals])

  const roleTokenData = useMemo(() => {
    const detail = totals?.tokens_detail
    const rows = ROLE_KEYS.map((k) => {
      const io = ioOf(detail, 'roles', k)
      return { key: k, name: ROLE_LABEL[k], io }
    }).filter((d) => hasTokens(d.io))
    const money =
      prices.enabled &&
      rows.every((d) => prices.costForRole(d.key, d.io) != null)
    return {
      money,
      rows: rows.map((d) => {
        if (!money) {
          return {
            name: d.name,
            input: d.io.input || 0,
            output: d.io.output || 0,
            cached: d.io.cached || 0,
          }
        }
        const cost = prices.costForRole(d.key, d.io)
        return {
          name: d.name,
          input: cost?.fresh || 0,
          output: cost?.output || 0,
          cached: cost?.cached || 0,
        }
      }),
    }
  }, [totals, prices])

  const phaseTokenData = useMemo(() => {
    const detail = totals?.tokens_detail
    const rows = PHASE_KEYS.map((k) => {
      const io = ioOf(detail, 'phases', k)
      const role: UsageRole = PHASE_ROLE[k] || 'worker'
      return { role, name: ROLE_LABEL[k], io }
    }).filter((d) => hasTokens(d.io))
    const money =
      prices.enabled &&
      rows.every((d) => prices.costForRole(d.role, d.io) != null)
    return {
      money,
      rows: rows.map((d) => {
        if (!money) {
          return {
            name: d.name,
            input: d.io.input || 0,
            output: d.io.output || 0,
            cached: d.io.cached || 0,
          }
        }
        const cost = prices.costForRole(d.role, d.io)
        return {
          name: d.name,
          input: cost?.fresh || 0,
          output: cost?.output || 0,
          cached: cost?.cached || 0,
        }
      }),
    }
  }, [totals, prices])

  const failureData = useMemo(() => {
    const counts = totals?.failure_counts || {}
    return Object.entries(counts)
      .map(([k, n]) => ({
        name: FAIL_LABEL[k] || k,
        key: k,
        value: Number(n || 0),
      }))
      .filter((d) => d.value > 0)
      .sort((a, b) => b.value - a.value)
  }, [totals])

  const perVulnToken = useMemo(() => {
    const rows = results.map((row) => {
      const detail = row.tokens_detail as BenchmarkTokensDetail | undefined
      const roles = detail?.roles
      const buckets = ROLE_KEYS.map((k) => ({
        role: k,
        io: roles?.[k],
      }))
      const id = String(row.identifier || row.clone_id || '')
      return { row, buckets, id, clone_id: Number(row.clone_id || 0), success: Boolean(row.success) }
    })
    const money =
      prices.enabled &&
      rows.every((row) =>
        row.buckets.every((b) => !hasTokens(b.io) || prices.costForRole(b.role, b.io) != null),
      )
    return {
      money,
      rows: rows.map((row) => {
        const value = (role: (typeof ROLE_KEYS)[number]) => {
          const bucket = row.buckets.find((b) => b.role === role)
          if (!money) return Number(bucket?.io?.total || 0)
          return prices.costForRole(role, bucket?.io)?.total || 0
        }
        return {
          clone_id: row.clone_id,
          full: row.id,
          name: shortId(row.id),
          worker: value('worker'),
          reviewer: value('reviewer'),
          observer: value('observer'),
          tools_builder: value('tools_builder'),
          success: row.success,
        }
      }),
    }
  }, [results, prices])

  const perVulnDuration = useMemo(() => {
    return results.map((row) => {
      const id = String(row.identifier || row.clone_id || '')
      return {
        clone_id: Number(row.clone_id || 0),
        full: id,
        name: shortId(id),
        docker: Number(row.duration_docker_s || 0),
        poc: Number(row.duration_poc_s || 0),
        review: Number(row.duration_review_s || 0),
        total: Number(row.duration_total_s || 0),
      }
    })
  }, [results])

  const focusRow = useMemo(() => {
    if (focusCloneId == null) return null
    return results.find((r) => Number(r.clone_id) === focusCloneId) || null
  }, [results, focusCloneId])

  const focusRoleData = useMemo(() => {
    if (!focusRow) return { money: false, rows: [] as { name: string; input: number; output: number; cached: number }[] }
    const detail = focusRow.tokens_detail as BenchmarkTokensDetail | undefined
    const rows = ROLE_KEYS.map((k) => ({ key: k, name: ROLE_LABEL[k], io: ioOf(detail, 'roles', k) })).filter((d) =>
      hasTokens(d.io),
    )
    const money = prices.enabled && rows.every((d) => prices.costForRole(d.key, d.io) != null)
    return {
      money,
      rows: rows.map((d) => {
        if (!money) return { name: d.name, input: d.io.input || 0, output: d.io.output || 0, cached: d.io.cached || 0 }
        const cost = prices.costForRole(d.key, d.io)
        return { name: d.name, input: cost?.fresh || 0, output: cost?.output || 0, cached: cost?.cached || 0 }
      }),
    }
  }, [focusRow, prices])

  const title = run?.label || run?.suite_name || run?.run_id || '跑分图表'
  const barMargin = { top: 8, right: 12, left: 0, bottom: 4 }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        className="sm:max-w-5xl max-h-[90vh] overflow-y-auto"
        showCloseButton
      >
        <DialogHeader>
          <DialogTitle>跑分指标图表</DialogTitle>
          <DialogDescription>
            {title}
            {run?.status ? ` · ${run.status}` : ''}
            {totals
              ? ` · ${totals.success_count ?? 0}/${totals.vuln_count ?? 0} 成功 · ${
                  prices.costOfDetail(totals.tokens_detail)
                    ? formatUsd(prices.costOfDetail(totals.tokens_detail)?.total)
                    : `Σ${formatTokens(Number(totals.tokens_total || 0))} tok`
                }`
              : ''}
          </DialogDescription>
        </DialogHeader>

        <div className="grid gap-3 md:grid-cols-2">
          <ChartBlock title="成败分布" empty={outcomeData.length === 0}>
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={outcomeData}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  outerRadius={72}
                  label={({ name, value }) => `${name} ${value}`}
                >
                  {outcomeData.map((d, i) => (
                    <Cell
                      key={d.name}
                      fill={d.name === '成功' ? '#34d399' : PIE_COLORS[i % PIE_COLORS.length]}
                    />
                  ))}
                </Pie>
                <Tooltip contentStyle={tooltipStyle()} />
                <Legend wrapperStyle={{ fontSize: 12 }} />
              </PieChart>
            </ResponsiveContainer>
          </ChartBlock>

          <ChartBlock title="失败原因合计" empty={failureData.length === 0}>
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={failureData} layout="vertical" margin={barMargin}>
                <CartesianGrid strokeDasharray="3 3" className="stroke-border" />
                <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11 }} />
                <YAxis
                  type="category"
                  dataKey="name"
                  width={108}
                  tick={{ fontSize: 11 }}
                />
                <Tooltip contentStyle={tooltipStyle()} />
                <Bar dataKey="value" name="次数" fill="#f87171" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </ChartBlock>

          <ChartBlock
            title={roleTokenData.money ? '角色花费（未缓存输入 / 输出 / 缓存）' : '角色 Token（input / output / cached）'}
            empty={roleTokenData.rows.length === 0}
          >
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={roleTokenData.rows} margin={barMargin}>
                <CartesianGrid strokeDasharray="3 3" className="stroke-border" />
                <XAxis dataKey="name" tick={{ fontSize: 11 }} />
                <YAxis
                  tick={{ fontSize: 11 }}
                  tickFormatter={(v) => (roleTokenData.money ? formatUsd(Number(v)) : formatTokens(Number(v)))}
                  width={roleTokenData.money ? 56 : 44}
                />
                <Tooltip
                  contentStyle={tooltipStyle()}
                  formatter={(value: number | string, name: string) => [
                    typeof value === 'number'
                      ? roleTokenData.money
                        ? formatUsd(value)
                        : formatTokens(value)
                      : value,
                    name,
                  ]}
                />
                <Legend wrapperStyle={{ fontSize: 12 }} />
                <Bar dataKey="input" name={roleTokenData.money ? '未缓存输入' : 'input'} fill={IO_COLORS.input} />
                <Bar dataKey="output" name={roleTokenData.money ? '输出' : 'output'} fill={IO_COLORS.output} />
                <Bar dataKey="cached" name={roleTokenData.money ? '缓存' : 'cached'} fill={IO_COLORS.cached} />
              </BarChart>
            </ResponsiveContainer>
          </ChartBlock>

          <ChartBlock
            title={phaseTokenData.money ? '阶段花费（未缓存输入 / 输出 / 缓存）' : '阶段 Token（input / output / cached）'}
            empty={phaseTokenData.rows.length === 0}
          >
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={phaseTokenData.rows} margin={barMargin}>
                <CartesianGrid strokeDasharray="3 3" className="stroke-border" />
                <XAxis dataKey="name" tick={{ fontSize: 11 }} />
                <YAxis
                  tick={{ fontSize: 11 }}
                  tickFormatter={(v) => (phaseTokenData.money ? formatUsd(Number(v)) : formatTokens(Number(v)))}
                  width={phaseTokenData.money ? 56 : 44}
                />
                <Tooltip
                  contentStyle={tooltipStyle()}
                  formatter={(value: number | string, name: string) => [
                    typeof value === 'number'
                      ? phaseTokenData.money
                        ? formatUsd(value)
                        : formatTokens(value)
                      : value,
                    name,
                  ]}
                />
                <Legend wrapperStyle={{ fontSize: 12 }} />
                <Bar dataKey="input" name={phaseTokenData.money ? '未缓存输入' : 'input'} fill={IO_COLORS.input} />
                <Bar dataKey="output" name={phaseTokenData.money ? '输出' : 'output'} fill={IO_COLORS.output} />
                <Bar dataKey="cached" name={phaseTokenData.money ? '缓存' : 'cached'} fill={IO_COLORS.cached} />
              </BarChart>
            </ResponsiveContainer>
          </ChartBlock>

          <ChartBlock
            title={perVulnToken.money ? '各漏洞花费（按角色）' : '各漏洞 Token（按角色）'}
            empty={perVulnToken.rows.length === 0}
            className="md:col-span-2"
          >
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={perVulnToken.rows} margin={barMargin}>
                <CartesianGrid strokeDasharray="3 3" className="stroke-border" />
                <XAxis dataKey="name" tick={{ fontSize: 10 }} interval={0} angle={-25} textAnchor="end" height={48} />
                <YAxis
                  tick={{ fontSize: 11 }}
                  tickFormatter={(v) => (perVulnToken.money ? formatUsd(Number(v)) : formatTokens(Number(v)))}
                  width={perVulnToken.money ? 56 : 44}
                />
                <Tooltip
                  contentStyle={tooltipStyle()}
                  labelFormatter={(_, payload) =>
                    String((payload?.[0]?.payload as { full?: string } | undefined)?.full || '')
                  }
                  formatter={(value: number | string, name: string) => [
                    typeof value === 'number'
                      ? perVulnToken.money
                        ? formatUsd(value)
                        : formatTokens(value)
                      : value,
                    name,
                  ]}
                />
                <Legend wrapperStyle={{ fontSize: 12 }} />
                <Bar dataKey="worker" name="Worker" stackId="role" fill="#38bdf8" />
                <Bar dataKey="reviewer" name="Reviewer" stackId="role" fill="#34d399" />
                <Bar dataKey="observer" name="Observer" stackId="role" fill="#fbbf24" />
                <Bar dataKey="tools_builder" name="Tools Builder" stackId="role" fill="#fb7185" />
              </BarChart>
            </ResponsiveContainer>
          </ChartBlock>

          <ChartBlock
            title="各漏洞耗时（秒）"
            empty={perVulnDuration.length === 0}
            className="md:col-span-2"
          >
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={perVulnDuration} margin={barMargin}>
                <CartesianGrid strokeDasharray="3 3" className="stroke-border" />
                <XAxis dataKey="name" tick={{ fontSize: 10 }} interval={0} angle={-25} textAnchor="end" height={48} />
                <YAxis tick={{ fontSize: 11 }} width={40} />
                <Tooltip
                  contentStyle={tooltipStyle()}
                  labelFormatter={(_, payload) =>
                    String((payload?.[0]?.payload as { full?: string } | undefined)?.full || '')
                  }
                />
                <Legend wrapperStyle={{ fontSize: 12 }} />
                <Bar dataKey="docker" name="docker" stackId="dur" fill="#38bdf8" />
                <Bar dataKey="poc" name="poc" stackId="dur" fill="#a78bfa" />
                <Bar dataKey="review" name="review" stackId="dur" fill="#34d399" />
              </BarChart>
            </ResponsiveContainer>
          </ChartBlock>

          {focusRow ? (
            <ChartBlock
              title={`${focusRoleData.money ? '选中漏洞角色花费' : '选中漏洞角色 Token'} · ${String(focusRow.identifier || focusCloneId)}`}
              empty={focusRoleData.rows.length === 0}
              className="md:col-span-2"
            >
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={focusRoleData.rows} margin={barMargin}>
                  <CartesianGrid strokeDasharray="3 3" className="stroke-border" />
                  <XAxis dataKey="name" tick={{ fontSize: 11 }} />
                  <YAxis
                    tick={{ fontSize: 11 }}
                    tickFormatter={(v) => (focusRoleData.money ? formatUsd(Number(v)) : formatTokens(Number(v)))}
                    width={focusRoleData.money ? 56 : 44}
                  />
                  <Tooltip
                    contentStyle={tooltipStyle()}
                    formatter={(value: number | string, name: string) => [
                      typeof value === 'number'
                        ? focusRoleData.money
                          ? formatUsd(value)
                          : formatTokens(value)
                        : value,
                      name,
                    ]}
                  />
                  <Legend wrapperStyle={{ fontSize: 12 }} />
                  <Bar dataKey="input" name={focusRoleData.money ? '未缓存输入' : 'input'} fill={IO_COLORS.input} />
                  <Bar dataKey="output" name={focusRoleData.money ? '输出' : 'output'} fill={IO_COLORS.output} />
                  <Bar dataKey="cached" name={focusRoleData.money ? '缓存' : 'cached'} fill={IO_COLORS.cached} />
                </BarChart>
              </ResponsiveContainer>
              {(focusRow.failure_reasons as string[] | undefined)?.length ? (
                <p className="text-xs text-muted-foreground">
                  失败原因：
                  {(focusRow.failure_reasons as string[])
                    .map((r) => FAIL_LABEL[r] || r)
                    .join('、')}
                </p>
              ) : (
                <p className="text-xs text-muted-foreground">失败原因：无</p>
              )}
            </ChartBlock>
          ) : null}
        </div>
      </DialogContent>
    </Dialog>
  )
}
