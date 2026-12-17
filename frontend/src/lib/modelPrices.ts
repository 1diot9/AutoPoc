/** 模型单价：美元 / 百万 token。缓存视为输入子集。 */

export type UsageRole = 'worker' | 'reviewer' | 'observer' | 'tools_builder'

export type ModelPrice = {
  model: string
  /** 美元 / 百万 token */
  input: number
  output: number
  cached: number
}

export type UsageParts = {
  input?: number | null
  output?: number | null
  cached?: number | null
  total?: number | null
}

export type CostParts = {
  fresh: number
  cached: number
  output: number
  total: number
}

export type RoleModels = Record<UsageRole, string>

const ROLES: UsageRole[] = ['worker', 'reviewer', 'observer', 'tools_builder']

export const PHASE_ROLE: Record<string, UsageRole> = {
  docker: 'worker',
  poc: 'worker',
  discover: 'worker',
  discover_ghsa: 'worker',
  enten: 'worker',
  review: 'reviewer',
  tools_builder: 'tools_builder',
  observer: 'observer',
}

export function formatUsd(n: number | null | undefined): string {
  if (n == null || !Number.isFinite(n)) return '—'
  const sign = n < 0 ? '-' : ''
  const v = Math.abs(n)
  if (v === 0) return '$0'
  if (v >= 100) return `${sign}$${v.toFixed(0)}`
  if (v >= 1) return `${sign}$${v.toFixed(2)}`
  if (v >= 0.01) return `${sign}$${trimZeros(v.toFixed(4))}`
  return `${sign}$${trimZeros(v.toFixed(6))}`
}

function trimZeros(s: string): string {
  return s.replace(/(\.\d*?)0+$/, '$1').replace(/\.$/, '')
}

export function hasSplit(usage: UsageParts | null | undefined): boolean {
  if (!usage) return false
  return (Number(usage.input) || 0) + (Number(usage.output) || 0) + (Number(usage.cached) || 0) > 0
}

export function hasTokens(usage: UsageParts | null | undefined): boolean {
  if (!usage) return false
  return hasSplit(usage) || (Number(usage.total) || 0) > 0
}

/** 与 backend model_prices.usage_cost_usd 同一公式。 */
export function usageCost(usage: UsageParts, price: ModelPrice): CostParts | null {
  if (!hasSplit(usage)) {
    if ((Number(usage.total) || 0) > 0) return null
    return { fresh: 0, cached: 0, output: 0, total: 0 }
  }
  const input = Math.max(0, Number(usage.input) || 0)
  const output = Math.max(0, Number(usage.output) || 0)
  const cached = Math.max(0, Number(usage.cached) || 0)
  const cachedUsed = input > 0 ? Math.min(cached, input) : cached
  const fresh = Math.max(0, input - cachedUsed)
  const freshCost = (fresh * price.input) / 1_000_000
  const cachedCost = (cachedUsed * price.cached) / 1_000_000
  const outputCost = (output * price.output) / 1_000_000
  return {
    fresh: freshCost,
    cached: cachedCost,
    output: outputCost,
    total: freshCost + cachedCost + outputCost,
  }
}

export function matchPrice(models: ModelPrice[], modelName: string): ModelPrice | null {
  const key = modelName.trim().toLowerCase()
  if (!key) return null
  const exact = models.filter((m) => m.model.trim().toLowerCase() === key)
  if (exact.length === 1) return exact[0]
  const segment = models.filter((m) => {
    const id = m.model.trim().toLowerCase()
    return id.endsWith(`/${key}`) || key.endsWith(`/${id}`)
  })
  if (segment.length === 1) return segment[0]
  return null
}

export function priceForRole(
  models: ModelPrice[],
  roleModels: RoleModels,
  role: UsageRole,
): ModelPrice | null {
  const named = matchPrice(models, roleModels[role] || '')
  if (named) return named
  if (models.length === 1) return models[0]
  return null
}

export function costForRole(
  models: ModelPrice[],
  roleModels: RoleModels,
  role: UsageRole,
  usage: UsageParts | null | undefined,
): CostParts | null {
  if (!usage || !hasTokens(usage)) return { fresh: 0, cached: 0, output: 0, total: 0 }
  const price = priceForRole(models, roleModels, role)
  if (!price) return null
  return usageCost(usage, price)
}

export function sumRoleCosts(
  models: ModelPrice[],
  roleModels: RoleModels,
  buckets: { role: UsageRole; usage: UsageParts | null | undefined }[],
): CostParts | null {
  const acc: CostParts = { fresh: 0, cached: 0, output: 0, total: 0 }
  let any = false
  for (const bucket of buckets) {
    if (!hasTokens(bucket.usage)) continue
    any = true
    const cost = costForRole(models, roleModels, bucket.role, bucket.usage)
    if (!cost) return null
    acc.fresh += cost.fresh
    acc.cached += cost.cached
    acc.output += cost.output
    acc.total += cost.total
  }
  if (!any) return { fresh: 0, cached: 0, output: 0, total: 0 }
  return acc
}

type DetailLike = {
  roles?: Partial<Record<UsageRole, UsageParts>>
  phases?: Partial<Record<string, UsageParts>>
}

export function costOfDetail(
  models: ModelPrice[],
  roleModels: RoleModels,
  detail: DetailLike | null | undefined,
): CostParts | null {
  if (!detail) return null
  const roles = detail.roles
  if (roles && ROLES.some((role) => hasTokens(roles[role]))) {
    return sumRoleCosts(
      models,
      roleModels,
      ROLES.map((role) => ({ role, usage: roles[role] })),
    )
  }
  const phases = detail.phases
  if (!phases) return null
  const mapped = Object.entries(phases).map(([phase, usage]) => ({
    role: PHASE_ROLE[phase] || 'worker',
    usage,
  }))
  if (!mapped.some((row) => hasTokens(row.usage))) return null
  return sumRoleCosts(models, roleModels, mapped)
}

export type DailyLike = {
  avg_docker?: number | null
  avg_poc?: number | null
  avg_review?: number | null
  avg_tools_builder?: number | null
  avg_observer?: number | null
  avg_total?: number | null
  avg_input?: number | null
  avg_output?: number | null
  avg_cached?: number | null
  avg_docker_input?: number | null
  avg_docker_output?: number | null
  avg_docker_cached?: number | null
  avg_poc_input?: number | null
  avg_poc_output?: number | null
  avg_poc_cached?: number | null
  avg_review_input?: number | null
  avg_review_output?: number | null
  avg_review_cached?: number | null
  avg_tools_builder_input?: number | null
  avg_tools_builder_output?: number | null
  avg_tools_builder_cached?: number | null
  avg_observer_input?: number | null
  avg_observer_output?: number | null
  avg_observer_cached?: number | null
  n_docker?: number
  n_poc?: number
  n_review?: number
  n_tools_builder?: number
  n_observer?: number
  n_total?: number
}

const DAILY_PHASES: {
  total: keyof DailyLike
  input: keyof DailyLike
  output: keyof DailyLike
  cached: keyof DailyLike
  n: keyof DailyLike
  role: UsageRole
  inTotal: boolean
}[] = [
  { total: 'avg_docker', input: 'avg_docker_input', output: 'avg_docker_output', cached: 'avg_docker_cached', n: 'n_docker', role: 'worker', inTotal: true },
  { total: 'avg_poc', input: 'avg_poc_input', output: 'avg_poc_output', cached: 'avg_poc_cached', n: 'n_poc', role: 'worker', inTotal: true },
  { total: 'avg_review', input: 'avg_review_input', output: 'avg_review_output', cached: 'avg_review_cached', n: 'n_review', role: 'reviewer', inTotal: true },
  { total: 'avg_tools_builder', input: 'avg_tools_builder_input', output: 'avg_tools_builder_output', cached: 'avg_tools_builder_cached', n: 'n_tools_builder', role: 'tools_builder', inTotal: true },
  { total: 'avg_observer', input: 'avg_observer_input', output: 'avg_observer_output', cached: 'avg_observer_cached', n: 'n_observer', role: 'observer', inTotal: false },
]

function num(value: unknown): number {
  const n = Number(value)
  return Number.isFinite(n) ? n : 0
}

/** 把日均 token 换成日均美元。无法拆分的日期对应字段为 null。没有任何可计价日时返回 null。 */
export function priceDailySeries<T extends DailyLike>(
  series: T[],
  models: ModelPrice[],
  roleModels: RoleModels,
): T[] | null {
  if (models.length === 0) return null
  let pricedDays = 0
  const rows = series.map((point) => {
    const patch: Record<string, number | null> = {}
    let weightedN = 0
    let weightedTotal = 0
    let weightedInput = 0
    let weightedOutput = 0
    let dayOk = false
    for (const phase of DAILY_PHASES) {
      const n = num(point[phase.n])
      const totalAvg = point[phase.total]
      if (n <= 0 || totalAvg == null) {
        patch[phase.total] = null
        continue
      }
      const usage = {
        input: num(point[phase.input]),
        output: num(point[phase.output]),
        cached: num(point[phase.cached]),
        total: num(totalAvg),
      }
      const cost = costForRole(models, roleModels, phase.role, usage)
      if (!cost) {
        patch[phase.total] = null
        continue
      }
      dayOk = true
      patch[phase.total] = cost.total
      if (phase.inTotal) {
        weightedN += n
        weightedTotal += cost.total * n
        weightedInput += (cost.fresh + cost.cached) * n
        weightedOutput += cost.output * n
      }
    }
    if (weightedN > 0) {
      patch.avg_total = weightedTotal / weightedN
      patch.avg_input = weightedInput / weightedN
      patch.avg_output = weightedOutput / weightedN
    } else {
      patch.avg_total = null
      patch.avg_input = null
      patch.avg_output = null
    }
    if (dayOk) pricedDays += 1
    return { ...point, ...patch }
  })
  return pricedDays > 0 ? rows : null
}
