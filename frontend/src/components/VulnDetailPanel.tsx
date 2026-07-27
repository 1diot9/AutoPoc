import { useEffect, useRef, useState } from 'react'
import { Terminal } from 'xterm'
import { FitAddon } from 'xterm-addon-fit'
import 'xterm/css/xterm.css'
import { api, type Vulnerability } from '../api'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Tabs, TabsList, TabsTrigger, TabsContent } from '@/components/ui/tabs'
import { StatusBadge } from '@/components/StatusBadge'
import { Separator } from '@/components/ui/separator'

type Tab = 'report' | 'poc' | 'nuclei' | 'logs' | 'shell'

type Props = {
  vulnId: number
}

export default function VulnDetailPanel({ vulnId }: Props) {
  const [vuln, setVuln] = useState<Vulnerability | null>(null)
  const [tab, setTab] = useState<Tab>('report')
  const [content, setContent] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const termRef = useRef<HTMLDivElement | null>(null)
  const termObj = useRef<Terminal | null>(null)

  const refresh = async () => {
    const v = await api.getVuln(vulnId)
    setVuln(v)
  }

  useEffect(() => {
    setTab('report')
    setContent('')
    setError(null)
    refresh().catch((e) => setError(String(e)))
    const t = setInterval(() => refresh().catch(() => undefined), 4000)
    return () => clearInterval(t)
  }, [vulnId])

  useEffect(() => {
    if (!vuln) return
    if (tab === 'shell' || tab === 'logs') return
    setContent('加载中…')
    api
      .getArtifact(vulnId, tab)
      .then((data) => {
        if (data.content) setContent(data.content)
        else if (data.files?.length) {
          setContent(data.files.map((f) => `# ${f.path}\n\n${f.content}`).join('\n\n---\n\n'))
        } else {
          setContent('(空)')
        }
      })
      .catch((e) => setContent(String(e)))
  }, [tab, vulnId, vuln])

  useEffect(() => {
    if (tab !== 'logs' || !vuln) return
    const runs = [...vuln.phase_runs].sort((a, b) => b.id - a.id)
    if (!runs.length) {
      setContent('暂无阶段日志')
      return
    }
    const latest = runs[0]
    api
      .getPhaseLog(vulnId, latest.id)
      .then(setContent)
      .catch(async () => {
        const texts: string[] = []
        for (const r of runs.slice(0, 3)) {
          try {
            const t = await api.getPhaseLog(vulnId, r.id)
            texts.push(`===== ${r.phase}#${r.id} (${r.status}) =====\n${t}`)
          } catch {
            texts.push(`===== ${r.phase}#${r.id} =====\n(log missing)`)
          }
        }
        setContent(texts.join('\n\n'))
      })
  }, [tab, vuln, vulnId])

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

  const rerun = async (phase: string) => {
    setBusy(true)
    setError(null)
    try {
      await api.rerunVuln(vulnId, phase)
      await refresh()
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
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
            <StatusBadge status={vuln.status} />
          </div>
          <div className="flex flex-wrap gap-3 text-sm text-muted-foreground">
            <span>任务：<span className="text-foreground">#{vuln.job_id}</span></span>
            {vuln.severity && <span>严重度：<span className="text-foreground">{vuln.severity}</span></span>}
            {vuln.affected_versions && <span>影响版本：<span className="text-foreground">{vuln.affected_versions}</span></span>}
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

      {/* Docker 控制 */}
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-base">Docker 靶场</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex flex-wrap gap-x-6 gap-y-1 text-sm">
            <span>状态：<b>{env?.status || 'absent'}</b></span>
            <span>地址：<b>{env?.target_url || '—'}</b></span>
            <span>JDWP：<b>{env?.jdwp_host_port ? `127.0.0.1:${env.jdwp_host_port}` : '—'}</b></span>
            {env?.image && <span className="text-muted-foreground">{env.image}</span>}
          </div>
          <div className="flex flex-wrap gap-2">
            <Button
              size="sm"
              variant="outline"
              disabled={busy || !env?.container_id}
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
            <Button size="sm" variant="outline" disabled={busy} onClick={() => rerun('docker')}>
              重跑 docker
            </Button>
            <Button size="sm" variant="outline" disabled={busy} onClick={() => rerun('poc')}>
              重跑 poc
            </Button>
          </div>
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
          <Tabs value={tab} onValueChange={(v) => setTab(v as Tab)}>
            <TabsList className="mb-3">
              {(['report', 'poc', 'nuclei', 'logs', 'shell'] as Tab[]).map((t) => (
                <TabsTrigger key={t} value={t}>{t}</TabsTrigger>
              ))}
            </TabsList>
            {(['report', 'poc', 'nuclei', 'logs'] as Tab[]).map((t) => (
              <TabsContent key={t} value={t}>
                <pre className="font-mono text-xs bg-[#1c2420] text-[#e8efe9] rounded-lg p-3 overflow-auto max-h-[420px] whitespace-pre-wrap">
                  {content}
                </pre>
              </TabsContent>
            ))}
            <TabsContent value="shell">
              <div
                ref={termRef}
                className="h-[360px] rounded-lg overflow-hidden border border-[#111] bg-[#0d1110]"
              />
            </TabsContent>
          </Tabs>
          {vuln.artifact && tab !== 'shell' && tab !== 'logs' && (
            <>
              <Separator className="mt-3 mb-2" />
              <p className="text-xs text-muted-foreground">
                复现：{vuln.artifact.reproduction_result} · Nuclei：{vuln.artifact.nuclei_result || '—'}
              </p>
            </>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
