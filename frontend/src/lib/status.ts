export type StatusVariant = 'ok' | 'warn' | 'err' | 'default'

export function statusVariant(status: string): StatusVariant {
  if (/(fail|error|skipped)/i.test(status)) return 'err'
  if (/(completed|ready|success|running)/i.test(status)) return 'ok'
  if (/pending|queued|processing|discovering|docker|poc_running/i.test(status)) return 'warn'
  return 'default'
}
