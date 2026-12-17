import { memo, useEffect, useRef, useState } from 'react'
import { Download, RotateCcw } from 'lucide-react'
import { Terminal } from 'xterm'
import { FitAddon } from 'xterm-addon-fit'
import 'xterm/css/xterm.css'
import { api, isClosedSourceJob, type LogEvent, type PhaseRun, type Vulnerability } from '../api'
import { KbExportDialog } from '@/components/KbExportDialog'
import { Button, buttonVariants } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Tabs, TabsList, TabsTrigger, TabsContent } from '@/components/ui/tabs'
import { Textarea } from '@/components/ui/textarea'
import { StatusBadge } from '@/components/StatusBadge'
import { SeverityBadge, VulnTypeBadge, ComponentBadge } from '@/components/VulnBadges'
import { Separator } from '@/components/ui/separator'
import { cn, formatDateTime, formatTokens } from '@/lib/utils'
import { useModelPrices } from '@/components/ModelPriceProvider'
import { formatUsd, type CostParts } from '@/lib/modelPrices'
import ExpandableCode from './ExpandableCode'
import LiveLogPanel from './LiveLogPanel'
import MarkdownView from './MarkdownView'
import PocRunPanel from './PocRunPanel'

type Tab = 'report' | 'poc' | 'nuclei' | 'logs' | 'shell' | 'failure'

type Props = {
  vulnId: number
  /** 用户手动删除成功后回调（父组件刷新列表 / 清空选中） */
  onDeleted?: (vulnId: number) => void
}

function vulnPollKey(v: Vulnerability): string {
  const env = v.docker_env
  const runs = v.phase_runs.map((r) => `${r.id}:${r.status}`).join(',')
  return [
    v.updated_at,
    v.status,
    v.error ?? '',
    env?.status ?? '',
    env?.target_url ?? '',
    v.docker_session ?? '',
    v.poc_session ?? '',
    (v.aliases || []).join(','),
    v.artifact?.reproduction_result ?? '',
    v.artifact?.nuclei_result ?? '',
    runs,
  ].join('|')
}

function PortField({
  label, display, port, editing, portInput, busy,
  onEdit, onSave, onCancel, onPortInputChange, showEdit,
}: {
  label: string
  display: string | null
  port: number | null
  editing: boolean
  portInput: string
  busy: boolean
  onEdit: () => void
  onSave: () => void
  onCancel: () => void
  onPortInputChange: (v: string) => void
  showEdit: boolean
}) {
  void port
  return (
    <span className="flex items-center gap-1">
      <span className="text-muted-foreground">{label}：</span>
      {editing ? (
        <>
          <span className="text-muted-foreground text-xs">127.0.0.1:</span>
          <input
            type="number"
            className="w-20 rounded border border-input bg-background px-1 py-0 text-sm"
            value={portInput}
            min={1}
            max={65535}
            onChange={(e) => onPortInputChange(e.target.value)}
            onKeyDown={(e) => { if (e.key === 'Enter') onSave(); if (e.key === 'Escape') onCancel() }}
            autoFocus
          />
          <button className="text-xs text-primary hover:underline" onClick={onSave} disabled={busy}>保存</button>
          <button className="text-xs text-muted-foreground hover:underline" onClick={onCancel}>取消</button>
        </>
      ) : (
        <>
          <b>{display || '—'}</b>
          {showEdit && (
            <button
              className="text-xs text-muted-foreground hover:text-primary hover:underline ml-1"
              onClick={onEdit}
              title={`修改 ${label} 端口`}
            >
              [改]
            </button>
          )}
        </>
      )}
    </span>
  )
}

function VulnDetailPanel({ vulnId, onDeleted }: Props) {
  const [vuln, setVuln] = useState<Vulnerability | null>(null)
  const [tab, setTab] = useState<Tab>('report')
  const [content, setContent] = useState('')
  const [events, setEvents] = useState<LogEvent[]>([])
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [exportOpen, setExportOpen] = useState(false)
  const [resumeInstruction, setResumeInstruction] = useState('')
  const [logNote, setLogNote] = useState('')
  const [logNoteBusy, setLogNoteBusy] = useState(false)
  const [streamKey, setStreamKey] = useState(0)
  const [editingField, setEditingField] = useState<'host' | 'jdwp' | 'inspect' | 'debugpy' | 'xdebug' | null>(null)
  const [portInput, setPortInput] = useState('')
  const [aliasDraft, setAliasDraft] = useState('')
  const [aliasBusy, setAliasBusy] = useState(false)
  const prices = useModelPrices()
  const termRef = useRef<HTMLDivElement | null>(null)
  const termObj = useRef<Terminal | null>(null)
  const tabRef = useRef<Tab>(tab)
  const pollKeyRef = useRef('')
  tabRef.current = tab

  const refresh = async () => {
    const v = await api.getVuln(vulnId)
    const key = vulnPollKey(v)
    if (key === pollKeyRef.current) return
    pollKeyRef.current = key
    setVuln(v)
    setAliasDraft((v.aliases || []).join(', '))
  }

  const applyArtifact = (data: Awaited<ReturnType<typeof api.getArtifact>>) => {
    let next = '(空)'
    if (data.content) next = data.content
    else if (data.files?.length) {
      next = data.files.map((f) => `# ${f.path}\n\n${f.content}`).join('\n\n---\n\n')
    }
    setContent((prev) => (prev === next ? prev : next))
  }

  const applyFailureReasons = (data: Awaited<ReturnType<typeof api.getFailureReasons>>) => {
    if (!data.items.length) {
      setContent((prev) => (prev === '(无)' ? prev : '(无)'))
      return
    }
    const next = data.items
      .map((item) => `# ${item.phase}/failure_reason.md\n\n${item.content.trim()}`)
      .join('\n\n---\n\n')
    setContent((prev) => (prev === next ? prev : next))
  }

  /** 静默刷新当前制品（不清空，避免闪烁） */
  const silentReloadArtifact = async (kind: Tab) => {
    if (kind === 'shell' || kind === 'logs') return
    try {
      if (kind === 'failure') {
        applyFailureReasons(await api.getFailureReasons(vulnId))
        return
      }
      applyArtifact(await api.getArtifact(vulnId, kind))
    } catch {
      // 静默失败，保留现有内容
    }
  }

  useEffect(() => {
    setTab('report')
    setContent('')
    setEvents([])
    setError(null)
    setResumeInstruction('')
    setLogNote('')
    setVuln(null)
    setStreamKey(0)
    pollKeyRef.current = ''
    refresh().catch((e) => setError(String(e)))
    const t = setInterval(() => refresh().catch(() => undefined), 4000)
    return () => clearInterval(t)
  }, [vulnId])

  // 仅切换 tab / vuln 时重新拉制品；轮询更新 vuln 不应打断阅读
  useEffect(() => {
    if (tab === 'shell' || tab === 'logs') return
    let cancelled = false
    setContent('加载中…')
    const load =
      tab === 'failure'
        ? api.getFailureReasons(vulnId).then((data) => {
            if (!cancelled) applyFailureReasons(data)
          })
        : api.getArtifact(vulnId, tab).then((data) => {
            if (!cancelled) applyArtifact(data)
          })
    load.catch((e) => {
      if (!cancelled) setContent(String(e))
    })
    return () => {
      cancelled = true
    }
  }, [tab, vulnId])

  useEffect(() => {
    let mounted = true
    let source: EventSource | null = null
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null
    let backoffMs = 800
    let replaySkip = 0

    const connect = () => {
      source?.close()
      source = new EventSource(`/api/vulns/${vulnId}/stream`)
      source.onmessage = (event) => {
        if (!mounted) return
        backoffMs = 800
        const data = JSON.parse(event.data)
        if (data.type === 'event') {
          if (replaySkip > 0) {
            replaySkip -= 1
            return
          }
          const { type: _t, ...ev } = data
          setEvents((prev) => [...prev, ev as LogEvent])
        }
        if (data.type === 'status') {
          refresh().catch(() => undefined)
          silentReloadArtifact(tabRef.current).catch(() => undefined)
        }
        if (data.type === 'end') {
          // 兼容旧后端；新后端不再主动 end
          source?.close()
          scheduleReconnect()
        }
      }
      source.onerror = () => {
        source?.close()
        if (!mounted) return
        api
          .getVulnEvents(vulnId, 0)
          .then((d) => {
            if (!mounted) return
            setEvents(d.events)
            replaySkip = d.events.length
          })
          .catch(() => undefined)
          .finally(() => {
            if (mounted) scheduleReconnect()
          })
      }
    }

    const scheduleReconnect = () => {
      if (!mounted || reconnectTimer) return
      const wait = backoffMs
      backoffMs = Math.min(Math.round(backoffMs * 1.8), 8000)
      reconnectTimer = setTimeout(() => {
        reconnectTimer = null
        if (mounted) connect()
      }, wait)
    }

    setEvents([])
    replaySkip = 0
    connect()

    return () => {
      mounted = false
      if (reconnectTimer) clearTimeout(reconnectTimer)
      source?.close()
    }
  }, [vulnId, streamKey])

  // phase_runs 指纹：仅在阶段记录真正变化时才重载历史日志（null = vuln 尚未加载）
  const phaseLogKey = vuln
    ? vuln.phase_runs
        .filter((run) => run.phase === 'docker' || run.phase === 'poc')
        .map((run) => `${run.id}:${run.status}`)
        .join(',')
    : null

  useEffect(() => {
    if (tab !== 'logs' || events.length > 0 || phaseLogKey === null || !vuln) return
    let cancelled = false
    const runs = [...vuln.phase_runs]
      .filter((run) => run.phase === 'docker' || run.phase === 'poc')
      .sort((a, b) => b.id - a.id)
    const loadPhaseLogs = async () => {
      if (!runs.length) {
        if (!cancelled) setContent('暂无 docker / poc 阶段日志')
        return
      }
      const text = await formatPhaseLogs(vulnId, runs)
      if (!cancelled) setContent((prev) => (prev === text ? prev : text))
    }
    loadPhaseLogs().catch((e) => {
      if (!cancelled) setContent(String(e))
    })
    return () => {
      cancelled = true
    }
  }, [tab, events.length, phaseLogKey, vulnId])

  useEffect(() => {
    if (tab !== 'shell' || !termRef.current) return
    if (termObj.current) return

    const term = new Terminal({
      cursorBlink: true,
      fontFamily: 'IBM Plex Mono, SF Mono, monospace',
      fontSize: 13,
      theme: { background: '#0d1110', foreground: '#e8efe9' },
    })
    const fit = new FitAddon()
    term.loadAddon(fit)
    term.open(termRef.current)
    fit.fit()
    termObj.current = term

    const proto = location.protocol === 'https:' ? 'wss' : 'ws'
    const ws = new WebSocket(`${proto}://${location.host}/ws/shell/${vulnId}`)
    ws.binaryType = 'arraybuffer'
    ws.onmessage = (ev) => {
      if (typeof ev.data === 'string') term.write(ev.data)
      else term.write(new Uint8Array(ev.data as ArrayBuffer))
    }
    ws.onerror = () => term.writeln('\r\n[websocket error]')
    ws.onclose = () => term.writeln('\r\n[disconnected]')
    term.onData((data) => {
      if (ws.readyState === WebSocket.OPEN) ws.send(data)
    })

    return () => {
      ws.close()
      term.dispose()
      termObj.current = null
    }
  }, [tab, vulnId])

  const toggleDocker = async (action: 'start' | 'stop') => {
    setBusy(true)
    setError(null)
    try {
      if (action === 'start') await api.startDocker(vulnId)
      else await api.stopDocker(vulnId)
      await refresh()
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  const savePort = async () => {
    const port = parseInt(portInput, 10)
    if (isNaN(port) || port < 1 || port > 65535) {
      setError('端口号无效，请输入 1-65535 之间的整数')
      return
    }
    setBusy(true)
    setError(null)
    try {
      const payload =
        editingField === 'jdwp' ? { jdwp_host_port: port }
        : editingField === 'inspect' ? { inspect_host_port: port }
        : editingField === 'debugpy' ? { debugpy_host_port: port }
        : editingField === 'xdebug' ? { xdebug_client_port: port }
        : { host_port: port }
      await api.patchDocker(vulnId, payload)
      setEditingField(null)
      await refresh()
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  const rerun = async (phase: string, resume?: boolean | null) => {
    setBusy(true)
    setError(null)
    try {
      // Docker：接续与全新均注入用户指令；PoC：仅接续时注入
      const instruction =
        phase === 'docker' || resume === true ? resumeInstruction : null
      await api.rerunVuln(vulnId, phase, resume, instruction)
      setEvents([])
      setStreamKey((k) => k + 1)
      setTab('logs')
      await refresh()
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  const appendLogNote = async () => {
    const text = logNote.trim()
    if (!text || logNoteBusy) return
    setLogNoteBusy(true)
    setError(null)
    try {
      await api.injectVulnMessage(vulnId, text)
      setLogNote('')
      // 不改漏洞状态；SSE 已连接，对话输出会直接进日志
    } catch (e) {
      setError(String(e))
    } finally {
      setLogNoteBusy(false)
    }
  }

  if (!vuln) {
    return (
      <Card>
        <CardContent className="pt-6">
          <p className="text-muted-foreground">加载中…</p>
        </CardContent>
      </Card>
    )
  }

  const env = vuln.docker_env
  const closed =
    isClosedSourceJob(vuln.job_mode) || env?.status === 'external'
  const phaseBusy = /^(queued|docker_building|poc_running|pending_review)$/.test(
    vuln.status,
  )
  const hasDockerLab = Boolean(
    env?.target_url?.trim() ||
      env?.container_id?.trim() ||
      env?.container_name?.trim() ||
      env?.host_port != null,
  )
  const canStartPoc = closed || hasDockerLab
  const canResumeDocker = !closed && Boolean(vuln.docker_session)
  const canResumePoc = Boolean(vuln.poc_session)
  const tokenUsage = sumVulnTokens(vuln.phase_runs)
  const moneyFor = (role: 'worker' | 'reviewer' | 'observer' | 'tools_builder', parts: TokenParts) => {
    if (!prices.enabled || (parts.total <= 0 && parts.input <= 0 && parts.output <= 0 && parts.cached <= 0)) return null
    return prices.costForRole(role, parts)
  }
  const dockerCost = moneyFor('worker', tokenUsage.docker)
  const pocCost = moneyFor('worker', tokenUsage.poc)
  const reviewCost = moneyFor('reviewer', tokenUsage.review)
  const toolsCost = moneyFor('tools_builder', tokenUsage.toolsBuilder)
  const observerCost = moneyFor('observer', tokenUsage.observer)
  const totalCost = prices.enabled
    ? prices.sumCosts([
        { role: 'worker', usage: tokenUsage.docker },
        { role: 'worker', usage: tokenUsage.poc },
        { role: 'reviewer', usage: tokenUsage.review },
        { role: 'tools_builder', usage: tokenUsage.toolsBuilder },
        { role: 'observer', usage: tokenUsage.observer },
      ])
    : null
  const artifactTabs = (
    closed
      ? (['report', 'poc', 'nuclei', 'logs', 'failure'] as Tab[])
      : (['report', 'poc', 'nuclei', 'logs', 'shell', 'failure'] as Tab[])
  )

  const saveAliases = async () => {
    setAliasBusy(true)
    setError(null)
    try {
      const aliases = aliasDraft
        .split(/[,;\n]/)
        .map((s) => s.trim())
        .filter(Boolean)
      const updated = await api.patchVulnAliases(vulnId, aliases)
      pollKeyRef.current = ''
      setVuln(updated)
      setAliasDraft((updated.aliases || []).join(', '))
    } catch (e) {
      setError(String(e))
    } finally {
      setAliasBusy(false)
    }
  }

  return (
    <div className="space-y-4">
      {/* 漏洞基本信息 */}
      <Card>
        <CardContent className="pt-4 space-y-3">
          <div className="flex items-start justify-between gap-4">
            <div>
              <h2 className="text-xl font-bold font-mono">{vuln.identifier}</h2>
              <p className="text-sm text-muted-foreground">{vuln.title}</p>
            </div>
            <div className="flex flex-wrap items-center justify-end gap-1.5">
              <ComponentBadge component={vuln.component} />
              <VulnTypeBadge vulnType={vuln.vuln_type} />
              <SeverityBadge severity={vuln.severity} />
              <StatusBadge status={vuln.status} />
              <Button
                size="sm"
                variant="outline"
                disabled={busy || !vuln.artifact}
                title={
                  vuln.artifact
                    ? '导出为可提交的 kb/{slug}/ 知识库包，可选择是否包含 docker / exp / docs'
                    : '暂无产物'
                }
                onClick={() => setExportOpen(true)}
              >
                <Download className="size-3.5" />
                导出知识库
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={busy || phaseBusy}
                title={
                  phaseBusy
                    ? '阶段进行中，请等待结束后再恢复初始'
                    : '清本漏洞产物与阶段记录，回到 discovered，便于完整重跑构建+复现；保留组件 Memory'
                }
                onClick={async () => {
                  const ok = window.confirm(
                    closed
                      ? `确认将 ${vuln.identifier} 恢复为初始状态？\n\n将清除 poc/nuclei/report 等本漏洞产物与阶段记录，状态回到「已发现」。\n保留外部靶场地址与组件 Memory（data/memory）。\n\n之后可重新编写 poc。`
                      : `确认将 ${vuln.identifier} 恢复为初始状态？\n\n将清除 docker/poc/nuclei/report 等本漏洞产物、尝试删除相关容器，并清空阶段记录，状态回到「已发现」。\n不删除组件 Memory（data/memory）。\n\n之后可重新构建 docker 并编写 poc。`,
                  )
                  if (!ok) return
                  setBusy(true)
                  setError(null)
                  try {
                    const updated = await api.resetVuln(vulnId)
                    setResumeInstruction('')
                    pollKeyRef.current = ''
                    setVuln(updated)
                    setAliasDraft((updated.aliases || []).join(', '))
                    setContent('(空)')
                    setEvents([])
                    setStreamKey((k) => k + 1)
                    await silentReloadArtifact(tabRef.current)
                  } catch (e) {
                    setError(String(e))
                  } finally {
                    setBusy(false)
                  }
                }}
              >
                <RotateCcw className="size-3.5" />
                恢复初始
              </Button>
              <Button
                size="sm"
                variant="outline"
                className="text-destructive hover:text-destructive"
                disabled={busy}
                title="仅手动删除；重跑 discover 不会移除已建档漏洞"
                onClick={async () => {
                  const ok = window.confirm(
                    `确认删除 ${vuln.identifier}？\n将移除建档、靶场记录、产物索引，并尝试清理容器与磁盘目录。此操作不可恢复。`,
                  )
                  if (!ok) return
                  setBusy(true)
                  setError(null)
                  try {
                    await api.deleteVuln(vulnId)
                    onDeleted?.(vulnId)
                  } catch (e) {
                    setError(String(e))
                  } finally {
                    setBusy(false)
                  }
                }}
              >
                删除
              </Button>
            </div>
          </div>
          <div className="flex flex-wrap gap-3 text-sm text-muted-foreground">
            {vuln.component && (
              <span>
                组件：<span className="text-foreground font-mono">{vuln.component}</span>
              </span>
            )}
            <span>任务：<span className="text-foreground">#{vuln.job_id}</span></span>
            {vuln.affected_versions && <span>影响版本：<span className="text-foreground">{vuln.affected_versions}</span></span>}
            <span>
              创建：
              <span className="text-foreground tabular-nums" title={vuln.created_at}>
                {formatDateTime(vuln.created_at)}
              </span>
            </span>
            <span>
              最后修改：
              <span className="text-foreground tabular-nums" title={vuln.updated_at}>
                {formatDateTime(vuln.updated_at)}
              </span>
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-sm text-muted-foreground shrink-0">别名：</span>
            <Input
              value={aliasDraft}
              onChange={(e) => setAliasDraft(e.target.value)}
              placeholder="逗号分隔，如 内部编号, TICKET-123"
              className="max-w-md h-8 text-sm"
              disabled={aliasBusy}
            />
            <Button size="sm" variant="outline" disabled={aliasBusy} onClick={() => void saveAliases()}>
              保存别名
            </Button>
          </div>
          {vuln.summary && <p className="text-sm text-muted-foreground">{vuln.summary}</p>}
          {vuln.source_url && (
            <a href={vuln.source_url} target="_blank" rel="noreferrer" className="text-sm text-primary hover:underline">
              公告 / 参考链接 ↗
            </a>
          )}
          {error && <p className="text-sm text-destructive">{error}</p>}
        </CardContent>
      </Card>

      {/* Token 用量 */}
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-base">{prices.enabled ? '花费' : 'Token 用量'}</CardTitle>
          <CardDescription>
            {prices.enabled
              ? '按已保存的模型单价换算（美元）。对不上单价、或只有合计没有输入/输出拆分时，仍显示 token'
              : 'Observer 仅计独立 LLM；打断后 resume 计入 Worker，不重复'}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {tokenUsage.hasAny ? (
            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 text-sm">
              <TokenStat label="Docker" {...tokenUsage.docker} cost={dockerCost} />
              <TokenStat label="Worker" {...tokenUsage.poc} cost={pocCost} />
              <TokenStat label="Reviewer" {...tokenUsage.review} cost={reviewCost} />
              <TokenStat label="Tools Builder" {...tokenUsage.toolsBuilder} cost={toolsCost} />
              <TokenStat
                label="Observer"
                {...tokenUsage.observer}
                cost={observerCost}
                hint="仅独立 LLM 审查"
              />
              <TokenStat label="合计" {...tokenUsage.total} cost={totalCost} emphasize />
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">
              暂无阶段 token 记录（新跑完的 docker / Worker / Reviewer / Tools Builder 会落库）
            </p>
          )}
        </CardContent>
      </Card>

      {/* Docker / 外部靶场控制 */}
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-base">{closed ? '外部靶场' : 'Docker 靶场'}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          {closed ? (
            <div className="flex flex-wrap gap-x-6 gap-y-1 text-sm">
              <span>状态：<b>{env?.status || 'external'}</b></span>
              <span>
                地址：<b className="font-mono">{env?.target_url || '—'}</b>
              </span>
              <span className="text-muted-foreground">无本地 Docker / Shell</span>
            </div>
          ) : (
            <div className="flex flex-wrap gap-x-6 gap-y-1 text-sm">
              <span>状态：<b>{env?.status || 'absent'}</b></span>
              <PortField
                label="地址"
                display={env?.target_url || null}
                port={env?.host_port ?? null}
                editing={editingField === 'host'}
                portInput={portInput}
                busy={busy}
                onEdit={() => { setPortInput(String(env?.host_port ?? '')); setEditingField('host') }}
                onSave={savePort}
                onCancel={() => setEditingField(null)}
                onPortInputChange={setPortInput}
                showEdit={!!env}
              />
              {env?.runtime && <span>运行时：<b>{env.runtime}</b></span>}
              <PortField
                label="JDWP"
                display={env?.jdwp_host_port ? `127.0.0.1:${env.jdwp_host_port}` : null}
                port={env?.jdwp_host_port ?? null}
                editing={editingField === 'jdwp'}
                portInput={portInput}
                busy={busy}
                onEdit={() => { setPortInput(String(env?.jdwp_host_port ?? '')); setEditingField('jdwp') }}
                onSave={savePort}
                onCancel={() => setEditingField(null)}
                onPortInputChange={setPortInput}
                showEdit={!!env}
              />
              <PortField
                label="Inspect"
                display={env?.inspect_host_port ? `127.0.0.1:${env.inspect_host_port}` : null}
                port={env?.inspect_host_port ?? null}
                editing={editingField === 'inspect'}
                portInput={portInput}
                busy={busy}
                onEdit={() => { setPortInput(String(env?.inspect_host_port ?? '')); setEditingField('inspect') }}
                onSave={savePort}
                onCancel={() => setEditingField(null)}
                onPortInputChange={setPortInput}
                showEdit={!!env}
              />
              <PortField
                label="debugpy"
                display={env?.debugpy_host_port ? `127.0.0.1:${env.debugpy_host_port}` : null}
                port={env?.debugpy_host_port ?? null}
                editing={editingField === 'debugpy'}
                portInput={portInput}
                busy={busy}
                onEdit={() => { setPortInput(String(env?.debugpy_host_port ?? '')); setEditingField('debugpy') }}
                onSave={savePort}
                onCancel={() => setEditingField(null)}
                onPortInputChange={setPortInput}
                showEdit={!!env}
              />
              <PortField
                label="Xdebug"
                display={env?.xdebug_client_port ? `127.0.0.1:${env.xdebug_client_port}` : null}
                port={env?.xdebug_client_port ?? null}
                editing={editingField === 'xdebug'}
                portInput={portInput}
                busy={busy}
                onEdit={() => { setPortInput(String(env?.xdebug_client_port ?? '')); setEditingField('xdebug') }}
                onSave={savePort}
                onCancel={() => setEditingField(null)}
                onPortInputChange={setPortInput}
                showEdit={!!env}
              />
              {env?.image && <span className="text-muted-foreground">{env.image}</span>}
            </div>
          )}
          <div className="flex flex-wrap gap-2">
            {!closed && (
              <>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={busy || !env}
                  title={
                    env
                      ? '按 docker/ 产物启动或重建靶场'
                      : '尚无靶场记录，请先构建 docker 或导入含 docker/ 的知识库条目'
                  }
                  onClick={() => toggleDocker('start')}
                >
                  启动
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  className="text-destructive hover:text-destructive"
                  disabled={busy || !env?.container_id}
                  onClick={() => toggleDocker('stop')}
                >
                  停止
                </Button>
                {canResumeDocker ? (
                  <>
                    <Button size="sm" disabled={busy} onClick={() => rerun('docker', true)}>
                      接续 docker
                    </Button>
                    <Button size="sm" variant="outline" disabled={busy} onClick={() => rerun('docker', false)}>
                      全新 docker
                    </Button>
                  </>
                ) : (
                  <Button size="sm" variant="outline" disabled={busy} onClick={() => rerun('docker', false)}>
                    构建 docker
                  </Button>
                )}
              </>
            )}
            {canResumePoc ? (
              <>
                <Button
                  size="sm"
                  disabled={busy || !canStartPoc}
                  title={
                    canStartPoc
                      ? undefined
                      : '开源漏洞须先构建 Docker 靶场，再编写 PoC'
                  }
                  onClick={() => rerun('poc', true)}
                >
                  接续 poc
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={busy || !canStartPoc}
                  title={
                    canStartPoc
                      ? undefined
                      : '开源漏洞须先构建 Docker 靶场，再编写 PoC'
                  }
                  onClick={() => rerun('poc', false)}
                >
                  全新 poc
                </Button>
              </>
            ) : (
              <Button
                size="sm"
                variant="outline"
                disabled={busy || !canStartPoc}
                title={
                  canStartPoc
                    ? undefined
                    : '开源漏洞须先构建 Docker 靶场，再编写 PoC'
                }
                onClick={() => rerun('poc', false)}
              >
                编写 poc
              </Button>
            )}
            <Button
              size="sm"
              variant="outline"
              disabled={busy || phaseBusy || vuln.status !== 'completed'}
              title={
                vuln.status !== 'completed'
                  ? '仅 completed 后可演进 Tools'
                  : '读取本漏洞 tmp/，决定是否新建/更新 data/tools/{tool_name}/'
              }
              onClick={async () => {
                setBusy(true)
                setError(null)
                try {
                  const updated = await api.runToolsBuilder(vulnId)
                  setVuln(updated)
                  setStreamKey((k) => k + 1)
                } catch (e) {
                  setError(String(e))
                } finally {
                  setBusy(false)
                }
              }}
            >
              演进 Tools
            </Button>
          </div>
          {!closed && !hasDockerLab && (
            <p className="text-xs text-muted-foreground">
              开源漏洞须先构建 Docker 靶场，再编写 PoC
            </p>
          )}
          {(!closed || canResumePoc) && (
            <div className="space-y-2">
              <Textarea
                value={resumeInstruction}
                onChange={(e) => setResumeInstruction(e.target.value)}
                disabled={busy}
                placeholder="用户指令（可选）：用自然语言指定方向。Docker 接续/全新均生效；PoC 仅接续时生效。"
                className="min-h-16 text-sm"
              />
              <div className="space-y-1 text-xs text-muted-foreground font-mono">
                {canResumeDocker && <p>可接续 docker session：{vuln.docker_session}</p>}
                {canResumePoc && <p>可接续 poc session：{vuln.poc_session}</p>}
              </div>
            </div>
          )}
          {env?.compose_or_run_notes && (
            <pre className="text-xs bg-muted rounded p-2 overflow-auto whitespace-pre-wrap border">
              {env.compose_or_run_notes}
            </pre>
          )}
        </CardContent>
      </Card>

      {/* 制品 Tabs */}
      <Card>
        <CardContent className="pt-4">
          <Tabs
            value={tab === 'shell' && closed ? 'report' : tab}
            onValueChange={(v) => setTab(v as Tab)}
          >
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <TabsList>
                {artifactTabs.map((t) => (
                  <TabsTrigger key={t} value={t}>{t}</TabsTrigger>
                ))}
              </TabsList>
              {(tab === 'report' || tab === 'poc' || tab === 'nuclei') && (
                <a
                  href={api.artifactDownloadUrl(vulnId, tab)}
                  download
                  className={cn(buttonVariants({ variant: 'outline', size: 'sm' }))}
                >
                  <Download className="size-3.5" />
                  下载
                </a>
              )}
            </div>
            {(['report', 'poc', 'nuclei', 'logs', 'failure'] as Tab[]).map((t) => (
              <TabsContent key={t} value={t}>
                {t === 'poc' && (
                  <PocRunPanel vulnId={vulnId} dockerStatus={env?.status} />
                )}
                {t === 'logs' ? (
                  <div className="space-y-3">
                    {events.length > 0 ? (
                      <LiveLogPanel
                        events={events}
                        placeholder="等待 docker / poc 输出…"
                        autoScroll
                        minHeight={360}
                      />
                    ) : (
                      <ExpandableCode
                        text={content}
                        placeholder="等待 docker / poc 输出…"
                        collapsedHeight={400}
                      />
                    )}
                    <div className="flex gap-2 items-end">
                      <Textarea
                        value={logNote}
                        onChange={(e) => setLogNote(e.target.value)}
                        disabled={logNoteBusy}
                        placeholder="向 Codex 发消息（仅发送你输入的原文）"
                        className="min-h-14 text-sm flex-1"
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) {
                            e.preventDefault()
                            void appendLogNote()
                          }
                        }}
                      />
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={logNoteBusy || !logNote.trim()}
                        onClick={() => void appendLogNote()}
                      >
                        {logNoteBusy ? '发送中…' : '发送'}
                      </Button>
                    </div>
                    <p className="text-xs text-muted-foreground">
                      ⌘/Ctrl + Enter 发送 · 仅注入原文，不改变漏洞状态
                    </p>
                  </div>
                ) : t === 'report' || t === 'failure' ? (
                  <MarkdownView
                    text={
                      content === '加载中…' || content === '(空)' || content === '(无)'
                        ? ''
                        : content
                    }
                    placeholder={
                      content === '加载中…'
                        ? '加载中…'
                        : t === 'failure'
                          ? '暂无失败原因文档'
                          : '(空)'
                    }
                    collapsedHeight={400}
                  />
                ) : (
                  <ExpandableCode
                    text={content}
                    placeholder="(空)"
                    collapsedHeight={400}
                  />
                )}
              </TabsContent>
            ))}
            {!closed && (
              <TabsContent value="shell">
                <div
                  ref={termRef}
                  className="h-[360px] rounded-lg overflow-hidden border border-[#111] bg-[#0d1110]"
                />
              </TabsContent>
            )}
          </Tabs>
          {vuln.artifact && tab !== 'shell' && tab !== 'logs' && tab !== 'failure' && (
            <>
              <Separator className="mt-3 mb-2" />
              <p className="text-xs text-muted-foreground">
                复现：{vuln.artifact.reproduction_result} · Nuclei：{vuln.artifact.nuclei_result || '—'}
              </p>
            </>
          )}
        </CardContent>
      </Card>
      <KbExportDialog
        open={exportOpen}
        onOpenChange={(open) => {
          if (!open && !busy) setExportOpen(false)
        }}
        title={`导出 ${vuln.identifier}`}
        busy={busy}
        onConfirm={async (parts) => {
          setBusy(true)
          setError(null)
          try {
            await api.downloadVulnPack(vulnId, parts)
            setExportOpen(false)
          } catch (e) {
            setError(String(e))
          } finally {
            setBusy(false)
          }
        }}
      />
    </div>
  )
}

function runTokensParts(r: PhaseRun): { input: number; output: number; cached: number; total: number } {
  const input = Number(r.tokens_input) || 0
  const output = Number(r.tokens_output) || 0
  const cached = Number(r.tokens_cached) || 0
  const total =
    r.tokens_total != null ? Number(r.tokens_total) || 0 : input + output
  return { input, output, cached, total }
}

function runObserverParts(r: PhaseRun): {
  input: number
  output: number
  cached: number
  total: number
} {
  const input = Number(r.tokens_observer_input) || 0
  const output = Number(r.tokens_observer_output) || 0
  const cached = Number(r.tokens_observer_cached) || 0
  const total =
    r.tokens_observer_total != null
      ? Number(r.tokens_observer_total) || 0
      : input + output
  return { input, output, cached, total }
}

type TokenParts = { input: number; output: number; cached: number; total: number }

function emptyParts(): TokenParts {
  return { input: 0, output: 0, cached: 0, total: 0 }
}

function addParts(a: TokenParts, b: TokenParts): TokenParts {
  return {
    input: a.input + b.input,
    output: a.output + b.output,
    cached: a.cached + b.cached,
    total: a.total + b.total,
  }
}

function sumVulnTokens(runs: PhaseRun[]) {
  let docker = emptyParts()
  let poc = emptyParts()
  let review = emptyParts()
  let toolsBuilder = emptyParts()
  let observer = emptyParts()
  for (const r of runs) {
    const parts = runTokensParts(r)
    if (r.phase === 'docker') docker = addParts(docker, parts)
    else if (r.phase === 'poc') poc = addParts(poc, parts)
    else if (r.phase === 'review') review = addParts(review, parts)
    else if (r.phase === 'tools_builder') toolsBuilder = addParts(toolsBuilder, parts)
    observer = addParts(observer, runObserverParts(r))
  }
  // Observer 仅为独立 LLM，与 Worker/Docker/Reviewer/Tools Builder 无重叠
  const total = addParts(
    addParts(addParts(addParts(docker, poc), review), toolsBuilder),
    observer,
  )
  return {
    docker,
    poc,
    review,
    toolsBuilder,
    observer,
    total,
    hasAny: total.total > 0,
  }
}

function TokenStat({
  label,
  input,
  output,
  cached,
  total,
  hint,
  emphasize,
  cost,
}: {
  label: string
  input: number
  output: number
  cached: number
  total: number
  hint?: string
  emphasize?: boolean
  cost?: CostParts | null
}) {
  const titleBits = [
    hint,
    cost
      ? undefined
      : total > 0
        ? `输入 ${input} · 输出 ${output}` +
          (cached > 0 ? ` · 缓存命中 ${cached}` : '') +
          ` · 合计 ${total}`
        : undefined,
  ].filter(Boolean)
  return (
    <div
      className={cn(
        'rounded-lg border border-border px-3 py-2',
        emphasize && 'bg-muted/40',
      )}
      title={titleBits.join(' · ') || undefined}
    >
      <div className="text-xs text-muted-foreground">{label}</div>
      {cost ? (
        <>
          <div className="mt-0.5 font-mono tabular-nums text-base font-semibold">
            {formatUsd(cost.total)}
          </div>
          <div className="mt-1 space-y-0.5 text-[11px] leading-tight text-muted-foreground font-mono tabular-nums">
            <div>入 {formatUsd(cost.fresh)}</div>
            <div>出 {formatUsd(cost.output)}</div>
            {cost.cached > 0 && <div>缓存 {formatUsd(cost.cached)}</div>}
          </div>
        </>
      ) : (
        <>
          <div className="mt-0.5 font-mono tabular-nums text-base font-semibold">
            {total > 0 ? formatTokens(total) : '—'}
          </div>
          {total > 0 && (
            <div className="mt-1 space-y-0.5 text-[11px] leading-tight text-muted-foreground font-mono tabular-nums">
              <div>入 {formatTokens(input)}</div>
              <div>出 {formatTokens(output)}</div>
              {cached > 0 && <div>缓存 {formatTokens(cached)}</div>}
            </div>
          )}
        </>
      )}
    </div>
  )
}

export default memo(VulnDetailPanel)

async function formatPhaseLogs(vulnId: number, runs: PhaseRun[]) {
  const texts: string[] = []
  for (const r of runs.slice(0, 3)) {
    try {
      const t = await api.getPhaseLog(vulnId, r.id)
      texts.push(`===== ${r.phase}#${r.id} (${r.status}) =====\n${t}`)
    } catch {
      texts.push(`===== ${r.phase}#${r.id} =====\n(log missing)`)
    }
  }
  return texts.join('\n\n')
}
