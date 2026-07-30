import { useEffect, useMemo, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { api, isClosedSourceJob, isJobActive, modeLabel, vulnDisplayName, type Job, type LogEvent } from '../api'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
} from '@/components/ui/table'
import { Textarea } from '@/components/ui/textarea'
import { StatusBadge } from '@/components/StatusBadge'
import { SeverityBadge, VulnTypeBadge, ComponentBadge } from '@/components/VulnBadges'
import { Separator } from '@/components/ui/separator'
import LiveLogPanel from '@/components/LiveLogPanel'

export default function JobDetailPage() {
  const { id } = useParams()
  const jobId = Number(id)
  const [job, setJob] = useState<Job | null>(null)
  const [events, setEvents] = useState<LogEvent[]>([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [streamKey, setStreamKey] = useState(0)
  const [resumeInstruction, setResumeInstruction] = useState('')

  const refresh = async () => {
    setJob(await api.getJob(jobId))
  }

  useEffect(() => {
    if (!Number.isFinite(jobId)) return
    refresh().catch((e) => setError(String(e)))
  }, [jobId])

  useEffect(() => {
    if (!Number.isFinite(jobId)) return
    let mounted = true
    setEvents([])
    const source = new EventSource(`/api/jobs/${jobId}/stream`)
    source.onmessage = (event) => {
      if (!mounted) return
      const data = JSON.parse(event.data)
      if (data.type === 'event') {
        const { type: _t, ...ev } = data
        setEvents((prev) => [...prev, ev as LogEvent])
      }
      if (data.type === 'status') {
        refresh().catch(() => undefined)
      }
      if (data.type === 'end') {
        source.close()
      }
    }
    source.onerror = () => {
      source.close()
      api
        .getJobEvents(jobId, 0)
        .then((d) => mounted && setEvents(d.events))
        .catch(() => undefined)
    }
    return () => {
      mounted = false
      source.close()
    }
  }, [jobId, streamKey])

  const rerunDiscover = async (resume?: boolean | null) => {
    setBusy(true)
    setError(null)
    try {
      const instruction = resume === true ? resumeInstruction : null
      await api.rerunJob(jobId, 'discover', resume, instruction)
      setStreamKey((k) => k + 1)
      await refresh()
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  const sortedRuns = useMemo(
    () => [...(job?.phase_runs || [])].filter((r) => r.phase === 'discover').sort((a, b) => b.id - a.id),
    [job],
  )

  if (!job) {
    return (
      <Card>
        <CardContent className="pt-6">
          <p className="text-muted-foreground">加载中…</p>
        </CardContent>
      </Card>
    )
  }

  const canResumeDiscover =
    job.mode !== 'crawler' && Boolean(job.discover_session)
  const closed = isClosedSourceJob(job.mode)

  return (
    <div className="space-y-4">
      <Card>
        <CardContent className="pt-4 space-y-3">
          <Link to="/jobs" className="text-sm text-primary hover:underline">
            ← 返回任务列表
          </Link>
          <div className="flex items-start justify-between gap-4">
            <div>
              <h2 className="text-xl font-bold">任务 #{job.id}</h2>
              <p className="text-sm text-muted-foreground">{modeLabel(job.mode)} · {job.component}</p>
            </div>
            <StatusBadge status={job.status} />
          </div>
          {job.target_url && (
            <p className="text-sm">
              靶场：<span className="font-mono text-foreground">{job.target_url}</span>
            </p>
          )}
          {closed && (job.docs?.length ?? 0) > 0 && (
            <p className="text-sm text-muted-foreground">
              文档：{job.docs!.join('、')}
            </p>
          )}
          {job.input_text && (
            <pre className="text-sm bg-muted rounded-lg p-3 overflow-auto max-h-40 whitespace-pre-wrap border">
              {job.input_text}
            </pre>
          )}
          {closed && (
            <p className="text-sm text-muted-foreground">
              闭源任务：无 Docker 靶场；判别完成后自动对每条漏洞跑 poc。
            </p>
          )}
          <div className="flex items-center gap-3 flex-wrap">
            {canResumeDiscover ? (
              <>
                <Button size="sm" disabled={busy || isJobActive(job.status)} onClick={() => rerunDiscover(true)}>
                  接续 discover
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={busy || isJobActive(job.status)}
                  onClick={() => rerunDiscover(false)}
                >
                  全新 discover
                </Button>
              </>
            ) : (
              <Button
                size="sm"
                variant="outline"
                disabled={busy || isJobActive(job.status)}
                onClick={() => rerunDiscover(false)}
              >
                重跑 discover
              </Button>
            )}
            <span className="text-sm text-muted-foreground">
              漏洞数：{job.vulnerabilities.length}（重跑 discover 只追加新洞，已建档需在漏洞详情手动删除
              {closed ? '；本任务内自动复现' : (
                <>
                  ；批量处理请前往{' '}
                  <Link to="/auto" className="text-primary hover:underline">
                    自动模式
                  </Link>
                </>
              )}
              ）
            </span>
            {isJobActive(job.status) && (
              <span className="text-sm text-muted-foreground">任务运行中，日志实时更新</span>
            )}
          </div>
          {canResumeDiscover && (
            <div className="space-y-2">
              <Textarea
                value={resumeInstruction}
                onChange={(e) => setResumeInstruction(e.target.value)}
                disabled={busy || isJobActive(job.status)}
                placeholder="接续指令（可选）：用自然语言指定接续方向，例如「只保留 RCE 类 CVE」。留空则直接接续。"
                className="min-h-16 text-sm"
              />
              <p className="text-xs text-muted-foreground font-mono">
                可接续 session：{job.discover_session}
              </p>
            </div>
          )}
          {error && <p className="text-sm text-destructive">{error}</p>}
        </CardContent>
      </Card>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-base">实时输出</CardTitle>
          </CardHeader>
          <CardContent>
            <LiveLogPanel
              events={events}
              placeholder="等待输出…"
              autoScroll={isJobActive(job.status)}
              minHeight={420}
            />
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-base">任务详情</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <Table>
              <TableBody>
                <TableRow>
                  <TableHead className="w-24">模式</TableHead>
                  <TableCell>{modeLabel(job.mode)}</TableCell>
                </TableRow>
                <TableRow>
                  <TableHead>状态</TableHead>
                  <TableCell><StatusBadge status={job.status} /></TableCell>
                </TableRow>
                <TableRow>
                  <TableHead>创建时间</TableHead>
                  <TableCell>{new Date(job.created_at).toLocaleString()}</TableCell>
                </TableRow>
                <TableRow>
                  <TableHead>更新时间</TableHead>
                  <TableCell>{new Date(job.updated_at).toLocaleString()}</TableCell>
                </TableRow>
              </TableBody>
            </Table>
            <Separator />
            <div>
              <h3 className="text-sm font-semibold mb-2">阶段记录</h3>
              <ul className="space-y-1 text-sm">
                {sortedRuns.map((run) => (
                  <li key={run.id} className="flex items-center gap-2">
                    <code className="bg-muted px-1.5 py-0.5 rounded text-xs">{run.phase}</code>
                    <StatusBadge status={run.status} />
                    {run.exit_code !== null && (
                      <span className="text-muted-foreground">exit {run.exit_code}</span>
                    )}
                  </li>
                ))}
                {sortedRuns.length === 0 && <li className="text-muted-foreground">暂无阶段记录</li>}
              </ul>
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-base">关联漏洞</CardTitle>
        </CardHeader>
        <CardContent>
          <ul className="space-y-1 text-sm">
            {job.vulnerabilities.map((v) => (
              <li key={v.id} className="flex flex-wrap items-center gap-2">
                <Link to={`/vulns/${v.id}`} className="text-primary hover:underline font-mono" title={v.identifier}>
                  {vulnDisplayName(v)}
                </Link>
                <ComponentBadge component={v.component} />
                <VulnTypeBadge vulnType={v.vuln_type} />
                <SeverityBadge severity={v.severity} />
                <StatusBadge status={v.status} />
                <span className="text-muted-foreground flex-1 min-w-0 truncate">{v.title}</span>
                <Button
                  size="sm"
                  variant="ghost"
                  className="h-7 px-2 text-xs text-destructive hover:text-destructive"
                  disabled={busy || isJobActive(job.status)}
                  onClick={async () => {
                    const ok = window.confirm(
                      `确认删除 ${v.identifier}？将移除建档与产物，重跑 discover 不会自动删除。`,
                    )
                    if (!ok) return
                    setBusy(true)
                    setError(null)
                    try {
                      await api.deleteVuln(v.id)
                      await refresh()
                    } catch (e) {
                      setError(String(e))
                    } finally {
                      setBusy(false)
                    }
                  }}
                >
                  删除
                </Button>
              </li>
            ))}
            {job.vulnerabilities.length === 0 && (
              <li className="text-muted-foreground">暂无漏洞建档</li>
            )}
          </ul>
        </CardContent>
      </Card>
    </div>
  )
}
