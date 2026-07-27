import { useEffect, useRef, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { Terminal } from 'xterm'
import { FitAddon } from 'xterm-addon-fit'
import 'xterm/css/xterm.css'
import { api, type Vulnerability } from '../api'

type Tab = 'report' | 'poc' | 'nuclei' | 'logs' | 'shell'

export default function VulnPage() {
  const { id } = useParams()
  const vulnId = Number(id)
  const [vuln, setVuln] = useState<Vulnerability | null>(null)
  const [tab, setTab] = useState<Tab>('report')
  const [content, setContent] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const termRef = useRef<HTMLDivElement | null>(null)
  const termObj = useRef<Terminal | null>(null)
  const wsRef = useRef<WebSocket | null>(null)

  const refresh = async () => {
    const v = await api.getVuln(vulnId)
    setVuln(v)
  }

  useEffect(() => {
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
        else if (data.files?.length)
          setContent(data.files.map((f) => `# ${f.path}\n\n${f.content}`).join('\n\n---\n\n'))
        else setContent('(空)')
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
  }, [tab, vuln])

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
    wsRef.current = ws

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
      wsRef.current = null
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
      <div className="app-shell">
        <p className="muted">加载中…</p>
      </div>
    )
  }

  const env = vuln.docker_env

  return (
    <div className="app-shell">
      <p>
        <Link to="/">← 返回列表</Link>
      </p>
      <header className="topbar">
        <div>
          <h1 className="brand">
            {vuln.identifier}
          </h1>
          <p className="subtitle">{vuln.title}</p>
        </div>
        <span className="badge">{vuln.status}</span>
      </header>

      {vuln.summary && <section className="panel muted">{vuln.summary}</section>}
      {error && (
        <section className="panel" style={{ color: 'var(--danger)' }}>
          {error}
        </section>
      )}

      <section className="panel">
        <h2>Docker</h2>
        <div className="row">
          <div>
            状态：<b>{env?.status || 'absent'}</b>
          </div>
          <div>
            地址：<b>{env?.target_url || '—'}</b>
          </div>
          <div>
            JDWP：<b>{env?.jdwp_host_port ? `127.0.0.1:${env.jdwp_host_port}` : '—'}</b>
          </div>
          <div className="muted">{env?.image}</div>
        </div>
        <div className="row" style={{ marginTop: '0.75rem' }}>
          <button type="button" disabled={busy || !env?.container_id} onClick={() => toggleDocker('start')}>
            启动
          </button>
          <button
            type="button"
            className="danger"
            disabled={busy || !env?.container_id}
            onClick={() => toggleDocker('stop')}
          >
            停止
          </button>
          <button type="button" disabled={busy} onClick={() => rerun('docker')}>
            重跑 docker
          </button>
          <button type="button" disabled={busy} onClick={() => rerun('poc')}>
            重跑 poc
          </button>
        </div>
        {env?.compose_or_run_notes && <pre style={{ marginTop: '0.8rem' }}>{env.compose_or_run_notes}</pre>}
      </section>

      <section className="panel">
        <div className="tabs">
          {(['report', 'poc', 'nuclei', 'logs', 'shell'] as Tab[]).map((t) => (
            <button key={t} type="button" className={tab === t ? 'active' : ''} onClick={() => setTab(t)}>
              {t}
            </button>
          ))}
        </div>
        {tab === 'shell' ? (
          <div className="shell-wrap" ref={termRef} />
        ) : (
          <pre>{content}</pre>
        )}
        {vuln.artifact && tab !== 'shell' && tab !== 'logs' && (
          <p className="muted" style={{ marginTop: '0.6rem' }}>
            复现：{vuln.artifact.reproduction_result} · Nuclei：{vuln.artifact.nuclei_result || '—'}
          </p>
        )}
      </section>
    </div>
  )
}
