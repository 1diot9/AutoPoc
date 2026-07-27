import { type FormEvent, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api, type HostStats, type JobListItem, type AppSettings } from '../api'

function statusClass(status: string) {
  if (/(fail|error)/i.test(status)) return 'err'
  if (/(completed|ready|success|running)/i.test(status)) return 'ok'
  return 'warn'
}

export default function HomePage() {
  const [jobs, setJobs] = useState<JobListItem[]>([])
  const [vulnRows, setVulnRows] = useState<
    { id: number; identifier: string; title: string; status: string; job_id: number; target?: string | null }[]
  >([])
  const [component, setComponent] = useState('activemq')
  const [stats, setStats] = useState<HostStats | null>(null)
  const [settings, setSettings] = useState<AppSettings | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const refresh = async () => {
    const [j, v, s, st] = await Promise.all([
      api.listJobs(),
      api.listVulns(),
      api.stats(),
      api.getSettings(),
    ])
    setJobs(j)
    setVulnRows(
      v.map((x: import('../api').Vulnerability) => ({
        id: x.id,
        identifier: x.identifier,
        title: x.title,
        status: x.status,
        job_id: x.job_id,
        target: x.docker_env?.target_url,
      })),
    )
    setStats(s)
    setSettings(st)
  }

  useEffect(() => {
    refresh().catch((e) => setError(String(e)))
    const t = setInterval(() => {
      refresh().catch(() => undefined)
    }, 4000)
    return () => clearInterval(t)
  }, [])

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await api.createJob('natural_language', component.trim())
      await refresh()
    } catch (err) {
      setError(String(err))
    } finally {
      setBusy(false)
    }
  }

  const saveSettings = async () => {
    if (!settings) return
    setBusy(true)
    try {
      const next = await api.updateSettings(settings)
      setSettings(next)
    } catch (err) {
      setError(String(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="app-shell">
      <header className="topbar">
        <div>
          <h1 className="brand">
            Auto<span>Poc</span>
          </h1>
          <p className="subtitle">Java 组件漏洞建档 · Docker 靶场 · POC / Nuclei</p>
        </div>
        {stats && (
          <div className="stats">
            <div>
              CPU <b>{stats.cpu_percent.toFixed(0)}%</b>
            </div>
            <div>
              MEM <b>
                {stats.memory_used_gb}/{stats.memory_total_gb}G
              </b>
            </div>
            <div>
              Docker <b>
                {stats.docker_containers_running}/{stats.docker_containers_total}
              </b>
            </div>
          </div>
        )}
      </header>

      <section className="panel">
        <h2>新建任务</h2>
        <form className="row" onSubmit={onSubmit}>
          <input
            value={component}
            onChange={(e) => setComponent(e.target.value)}
            placeholder="组件名，如 activemq / fastjson"
            required
          />
          <button className="primary" disabled={busy} type="submit">
            {busy ? '提交中…' : '开始收集漏洞'}
          </button>
        </form>
        {error && <p className="muted" style={{ color: 'var(--danger)' }}>{error}</p>}
      </section>

      <section className="panel">
        <h2>漏洞列表</h2>
        <table className="table">
          <thead>
            <tr>
              <th>ID</th>
              <th>标识</th>
              <th>标题</th>
              <th>状态</th>
              <th>靶场</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {vulnRows.length === 0 && (
              <tr>
                <td colSpan={6} className="muted">
                  暂无漏洞，先提交一个组件任务。
                </td>
              </tr>
            )}
            {vulnRows.map((v) => (
              <tr key={v.id}>
                <td>{v.id}</td>
                <td>
                  <code>{v.identifier}</code>
                </td>
                <td>{v.title}</td>
                <td>
                  <span className={`badge ${statusClass(v.status)}`}>{v.status}</span>
                </td>
                <td className="muted">{v.target || '—'}</td>
                <td>
                  <Link to={`/vulns/${v.id}`}>详情</Link>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <div className="grid-2">
        <section className="panel">
          <h2>任务</h2>
          <table className="table">
            <thead>
              <tr>
                <th>ID</th>
                <th>组件</th>
                <th>状态</th>
                <th>漏洞数</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {jobs.map((j) => (
                <tr key={j.id}>
                  <td>{j.id}</td>
                  <td>{j.component}</td>
                  <td>
                    <span className={`badge ${statusClass(j.status)}`}>{j.status}</span>
                  </td>
                  <td>{j.vuln_count}</td>
                  <td>
                    <button
                      type="button"
                      onClick={() =>
                        api.rerunJob(j.id, 'discover', false).then(refresh).catch((e: unknown) => setError(String(e)))
                      }
                    >
                      重跑 discover
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>

        <section className="panel">
          <h2>资源设置</h2>
          {settings && (
            <>
              <div className="settings-grid">
                <label>
                  并发阶段数
                  <input
                    type="number"
                    min={1}
                    value={settings.max_concurrent_vuln_phases}
                    onChange={(e) =>
                      setSettings({
                        ...settings,
                        max_concurrent_vuln_phases: Number(e.target.value),
                      })
                    }
                  />
                </label>
                <label>
                  容器内存
                  <input
                    value={settings.default_container_memory}
                    onChange={(e) =>
                      setSettings({ ...settings, default_container_memory: e.target.value })
                    }
                  />
                </label>
                <label>
                  容器 CPU
                  <input
                    type="number"
                    step={0.1}
                    min={0.1}
                    value={settings.default_container_cpus}
                    onChange={(e) =>
                      setSettings({
                        ...settings,
                        default_container_cpus: Number(e.target.value),
                      })
                    }
                  />
                </label>
                <label>
                  最大容器数
                  <input
                    type="number"
                    min={1}
                    value={settings.max_containers}
                    onChange={(e) =>
                      setSettings({ ...settings, max_containers: Number(e.target.value) })
                    }
                  />
                </label>
              </div>
              <div className="row" style={{ marginTop: '0.8rem' }}>
                <button className="primary" type="button" disabled={busy} onClick={saveSettings}>
                  保存设置
                </button>
              </div>
            </>
          )}
        </section>
      </div>
    </div>
  )
}
