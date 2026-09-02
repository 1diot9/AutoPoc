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

const ROLE_KEYS = ['worker', 'reviewer', 'observer'] as const
const PHASE_KEYS = ['docker', 'poc', 'review', 'observer'] as const

const ROLE_LABEL: Record<string, string> = {
  worker: 'Worker',
  reviewer: 'Reviewer',
  observer: 'Observer',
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
    return ROLE_KEYS.map((k) => {
      const io = ioOf(detail, 'roles', k)
      return {
        name: ROLE_LABEL[k],
        input: io.input || 0,
        output: io.output || 0,
        cached: io.cached || 0,
        total: io.total || 0,
      }
    }).filter((d) => d.input || d.output || d.cached || d.total)
  }, [totals])

  const phaseTokenData = useMemo(() => {
    const detail = totals?.tokens_detail
    return PHASE_KEYS.map((k) => {
      const io = ioOf(detail, 'phases', k)
      return {
        name: ROLE_LABEL[k],
        input: io.input || 0,
        output: io.output || 0,
        cached: io.cached || 0,
        total: io.total || 0,
      }
    }).filter((d) => d.input || d.output || d.cached || d.total)
  }, [totals])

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
    return results.map((row) => {
      const detail = row.tokens_detail as BenchmarkTokensDetail | undefined
      const roles = detail?.roles
      const worker = Number(roles?.worker?.total || 0)
      const reviewer = Number(roles?.reviewer?.total || 0)
      const observer = Number(roles?.observer?.total || 0)
      const total = Number(row.tokens_total || worker + reviewer + observer || 0)
      const id = String(row.identifier || row.clone_id || '')
      return {
        clone_id: Number(row.clone_id || 0),
        full: id,
        name: shortId(id),
        worker,
        reviewer,
        observer,
        total,
        success: Boolean(row.success),
      }
    })
  }, [results])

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
    if (!focusRow) return []
    const detail = focusRow.tokens_detail as BenchmarkTokensDetail | undefined
    return ROLE_KEYS.map((k) => {
      const io = ioOf(detail, 'roles', k)
      return {
        name: ROLE_LABEL[k],
        input: io.input || 0,
        output: io.output || 0,
        cached: io.cached || 0,
      }
    }).filter((d) => d.input || d.output || d.cached)
  }, [focusRow])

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
              ? ` · ${totals.success_count ?? 0}/${totals.vuln_count ?? 0} 成功 · Σ${formatTokens(Number(totals.tokens_total || 0))} tok`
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

          <ChartBlock title="角色 Token（input / output / cached）" empty={roleTokenData.length === 0}>
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={roleTokenData} margin={barMargin}>
                <CartesianGrid strokeDasharray="3 3" className="stroke-border" />
                <XAxis dataKey="name" tick={{ fontSize: 11 }} />
                <YAxis
                  tick={{ fontSize: 11 }}
                  tickFormatter={(v) => formatTokens(Number(v))}
                  width={44}
                />
                <Tooltip
                  contentStyle={tooltipStyle()}
                  formatter={(value: number | string, name: string) => [
                    typeof value === 'number' ? formatTokens(value) : value,
                    name,
                  ]}
                />
                <Legend wrapperStyle={{ fontSize: 12 }} />
                <Bar dataKey="input" name="input" fill={IO_COLORS.input} />
                <Bar dataKey="output" name="output" fill={IO_COLORS.output} />
                <Bar dataKey="cached" name="cached" fill={IO_COLORS.cached} />
              </BarChart>
            </ResponsiveContainer>
          </ChartBlock>

          <ChartBlock title="阶段 Token（input / output / cached）" empty={phaseTokenData.length === 0}>
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={phaseTokenData} margin={barMargin}>
                <CartesianGrid strokeDasharray="3 3" className="stroke-border" />
                <XAxis dataKey="name" tick={{ fontSize: 11 }} />
                <YAxis
                  tick={{ fontSize: 11 }}
                  tickFormatter={(v) => formatTokens(Number(v))}
                  width={44}
                />
                <Tooltip
                  contentStyle={tooltipStyle()}
                  formatter={(value: number | string, name: string) => [
                    typeof value === 'number' ? formatTokens(value) : value,
                    name,
                  ]}
                />
                <Legend wrapperStyle={{ fontSize: 12 }} />
                <Bar dataKey="input" name="input" fill={IO_COLORS.input} />
                <Bar dataKey="output" name="output" fill={IO_COLORS.output} />
                <Bar dataKey="cached" name="cached" fill={IO_COLORS.cached} />
              </BarChart>
            </ResponsiveContainer>
          </ChartBlock>

          <ChartBlock
            title="各漏洞 Token（按角色）"
            empty={perVulnToken.length === 0}
            className="md:col-span-2"
          >
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={perVulnToken} margin={barMargin}>
                <CartesianGrid strokeDasharray="3 3" className="stroke-border" />
                <XAxis dataKey="name" tick={{ fontSize: 10 }} interval={0} angle={-25} textAnchor="end" height={48} />
                <YAxis
                  tick={{ fontSize: 11 }}
                  tickFormatter={(v) => formatTokens(Number(v))}
                  width={44}
                />
                <Tooltip
                  contentStyle={tooltipStyle()}
                  labelFormatter={(_, payload) =>
                    String((payload?.[0]?.payload as { full?: string } | undefined)?.full || '')
                  }
                  formatter={(value: number | string, name: string) => [
                    typeof value === 'number' ? formatTokens(value) : value,
                    name,
                  ]}
                />
                <Legend wrapperStyle={{ fontSize: 12 }} />
                <Bar dataKey="worker" name="Worker" stackId="role" fill="#38bdf8" />
                <Bar dataKey="reviewer" name="Reviewer" stackId="role" fill="#34d399" />
                <Bar dataKey="observer" name="Observer" stackId="role" fill="#fbbf24" />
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
              title={`选中漏洞角色 Token · ${String(focusRow.identifier || focusCloneId)}`}
              empty={focusRoleData.length === 0}
              className="md:col-span-2"
            >
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={focusRoleData} margin={barMargin}>
                  <CartesianGrid strokeDasharray="3 3" className="stroke-border" />
                  <XAxis dataKey="name" tick={{ fontSize: 11 }} />
                  <YAxis
                    tick={{ fontSize: 11 }}
                    tickFormatter={(v) => formatTokens(Number(v))}
                    width={44}
                  />
                  <Tooltip
                    contentStyle={tooltipStyle()}
                    formatter={(value: number | string, name: string) => [
                      typeof value === 'number' ? formatTokens(value) : value,
                      name,
                    ]}
                  />
                  <Legend wrapperStyle={{ fontSize: 12 }} />
                  <Bar dataKey="input" name="input" fill={IO_COLORS.input} />
                  <Bar dataKey="output" name="output" fill={IO_COLORS.output} />
                  <Bar dataKey="cached" name="cached" fill={IO_COLORS.cached} />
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
