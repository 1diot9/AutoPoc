import { useEffect, useRef, useState } from 'react'
import { useModelPrices } from '@/components/ModelPriceProvider'
import { formatUsd, PHASE_ROLE, type UsageRole } from '@/lib/modelPrices'

export type LogEvent = {
  type?: string
  ts?: string
  kind: string
  text?: string
  source?: string
  command?: string
  /** cmd 输出文本，或 tokens 事件里的输出 token 数 */
  output?: string | number
  exit_code?: number | null
  thread_id?: string
  input?: number
  output_tokens?: number
  cached?: number
  total?: number
  seq?: string
  phase?: string
  phase_label?: string
}

type Props = {
  events: LogEvent[]
  placeholder?: string
  autoScroll?: boolean
  minHeight?: number
}

function LogLine({ ev }: { ev: LogEvent }) {
  const [expanded, setExpanded] = useState(false)
  const prices = useModelPrices()
  const k = ev.kind
  let tag = k
  let body = ''
  let collapsible = false

  if (k === 'agent') {
    collapsible = true
    body = ev.text || ''
    if (!body.trim()) return null
  } else if (k === 'reasoning') {
    collapsible = true
    body = ev.text || ''
  } else if (k === 'cmd') {
    collapsible = true
    tag = 'cmd'
    body =
      '$ ' +
      (ev.command || '') +
      (ev.output ? '\n' + ev.output : '') +
      (ev.exit_code != null ? `\n[exit ${ev.exit_code}]` : '')
  } else if (k === 'tokens') {
    const cached = Number(ev.cached) || 0
    const input = Number(ev.input) || 0
    const output = Number(ev.output ?? ev.output_tokens) || 0
    const role: UsageRole =
      ev.source === 'observer'
        ? 'observer'
        : PHASE_ROLE[ev.phase || ''] || 'worker'
    const cost = prices.enabled ? prices.costForRole(role, { input, output, cached, total: ev.total }) : null
    const src = ev.source === 'observer' ? 'observer ' : ''
    body = cost
      ? `${src}费用 ${formatUsd(cost.total)}`
      : `${src}tokens: ${ev.total ?? 0} (in ${ev.input ?? 0} / out ${ev.output ?? 0}` +
        (cached > 0 ? ` / cache ${cached}` : '') +
        ')'
  } else if (k === 'meta') {
    body = `session: ${ev.thread_id || ''}`
  } else if (k === 'error') {
    body = ev.text || ''
  } else if (k === 'system') {
    tag = ev.source || 'system'
    body = ev.text || ''
  } else {
    body = ev.text || JSON.stringify(ev)
  }

  const shown = expanded ? body : k === 'cmd' ? `$ ${ev.command || ''}` : body
  const hidden =
    k === 'cmd'
      ? (ev.output ? String(ev.output).split('\n').length : 0) + (ev.exit_code != null ? 1 : 0)
      : Math.max(0, body.split('\n').length - 1)
  const cls =
    'ap-log-line' +
    (collapsible ? ' collapsible' + (expanded ? ' expanded' : '') : '') +
    (k === 'system' ? ' system' : '')

  return (
    <div className={cls}>
      {ev.ts && <span className="ap-log-ts">{ev.ts}</span>}
      <span
        className={
          'ap-tag ' + (k === 'system' && ev.source === 'user' ? 'user' : k)
        }
        onClick={collapsible ? () => setExpanded((e) => !e) : undefined}
      >
        {tag}
      </span>
      <span
        className={'ap-body' + (k === 'cmd' ? ' cmd-text' : '')}
        onClick={collapsible && !expanded ? () => setExpanded(true) : undefined}
      >
        {shown}
      </span>
      {collapsible && (
        <>
          {!expanded && hidden > 0 ? <span className="ap-line-hint">+{hidden}行</span> : null}
          <span className="ap-caret" onClick={() => setExpanded((e) => !e)}>
            {expanded ? '▾' : '▸'}
          </span>
        </>
      )}
    </div>
  )
}

export default function LiveLogPanel({
  events,
  placeholder = '等待输出…',
  autoScroll = false,
  minHeight = 320,
}: Props) {
  const [showJump, setShowJump] = useState(false)
  const atBottomRef = useRef(true)
  const logRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const el = logRef.current
    if (!el || !autoScroll || !atBottomRef.current) return
    el.scrollTop = el.scrollHeight
  }, [events, autoScroll])

  const onScroll = () => {
    const el = logRef.current
    if (!el) return
    const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 40
    atBottomRef.current = atBottom
    setShowJump(!atBottom)
  }

  const jumpToBottom = () => {
    const el = logRef.current
    if (!el) return
    el.scrollTop = el.scrollHeight
    atBottomRef.current = true
    setShowJump(false)
  }

  return (
    <div className="ap-task-log">
      <div className="ap-log-bar">
        <span className="ap-log-bar-label">日志</span>
        <span className="ap-log-count">{events.length} 条</span>
      </div>
      <div className="ap-log-wrap">
        <div
          className="ap-log"
          ref={logRef}
          onScroll={onScroll}
          style={{ minHeight, maxHeight: Math.max(minHeight, 560) }}
        >
          {events.length === 0 ? (
            <div className="ap-log-empty">{placeholder}</div>
          ) : (
            events.map((ev, i) => <LogLine ev={ev} key={`${ev.seq || i}-${ev.kind}-${i}`} />)
          )}
        </div>
        {showJump && (
          <button type="button" className="ap-jump-btn" onClick={jumpToBottom}>
            ↓ 跳到最新
          </button>
        )}
      </div>
    </div>
  )
}
