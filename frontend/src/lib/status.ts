export type StatusVariant = 'ok' | 'warn' | 'err' | 'default'

/** 筛选用：流水线进行中状态统一归入「运行中」 */
export const VULN_RUNNING_STATUSES = new Set([
  'queued',
  'docker_building',
  'docker_ready',
  'target_ready',
  'poc_running',
])

/** 筛选下拉的简化分类（列表徽章仍显示原始 status） */
export const VULN_STATUS_FILTER_OPTIONS = [
  { value: 'running', label: '运行中' },
  { value: 'discovered', label: '已发现' },
  { value: 'completed', label: '已完成' },
  { value: 'failed', label: '失败' },
  { value: 'skipped', label: '已跳过' },
] as const

export type VulnStatusFilter = (typeof VULN_STATUS_FILTER_OPTIONS)[number]['value']

export function statusVariant(status: string): StatusVariant {
  if (/(fail|error|skipped)/i.test(status)) return 'err'
  if (/(completed|ready|success|running)/i.test(status)) return 'ok'
  if (/pending|queued|processing|discovering|docker|poc_running/i.test(status)) return 'warn'
  return 'default'
}

/** 将原始漏洞状态映射到筛选分组 */
export function vulnStatusGroup(status: string | null | undefined): string {
  const s = (status || '').toLowerCase()
  if (!s) return ''
  if (VULN_RUNNING_STATUSES.has(s) || /running/i.test(s)) return 'running'
  if (s === 'discovered') return 'discovered'
  if (s === 'completed') return 'completed'
  if (s === 'failed') return 'failed'
  if (s === 'skipped') return 'skipped'
  return s
}
