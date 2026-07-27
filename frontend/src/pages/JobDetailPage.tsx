import { useEffect, useMemo, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { api, isJobActive, modeLabel, type Job } from '../api'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
} from '@/components/ui/table'
import { StatusBadge } from '@/components/StatusBadge'
import { Separator } from '@/components/ui/separator'

export default function JobDetailPage() {
  const { id } = useParams()
  const jobId = Number(id)
  const [job, setJob] = useState<Job | null>(null)
  const [liveLog, setLiveLog] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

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
    const source = new EventSource(`/api/jobs/${jobId}/stream`)
    source.onmessage = (event) => {
      if (!mounted) return
      const data = JSON.parse(event.data)
      if (data.type === 'log' && data.text) {
        setLiveLog((prev) => (prev + data.text).slice(-120000))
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
      api.getJobLog(jobId, 0).then((d) => mounted && setLiveLog(d.text)).catch(() => undefined)
    }
    return () => {
      mounted = false
      source.close()
    }
  }, [jobId])

  const rerunDiscover = async () => {
    setBusy(true)
    setError(null)
    try {
      await api.rerunJob(jobId, 'discover')
      setLiveLog('')
      await refresh()
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  const sortedRuns = useMemo(
    () => [...(job?.phase_runs || [])].sort((a, b) => b.id - a.id),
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

  return (
    <div className="space-y-4">
      {/* 头部信息 */}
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
          {job.input_text && (
            <pre className="text-sm bg-muted rounded-lg p-3 overflow-auto max-h-40 whitespace-pre-wrap border">
              {job.input_text}
            </pre>
          )}
          <div className="flex items-center gap-3 flex-wrap">
            <Button size="sm" disabled={busy} onClick={rerunDiscover}>
              重跑 discover
            </Button>
            <span className="text-sm text-muted-foreground">漏洞数：{job.vulnerabilities.length}</span>
            {isJobActive(job.status) && (
              <span className="text-sm text-muted-foreground">任务运行中，日志实时更新</span>
            )}
          </div>
          {error && <p className="text-sm text-destructive">{error}</p>}
        </CardContent>
      </Card>

      {/* 日志 + 详情 */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-base">实时输出</CardTitle>
          </CardHeader>
          <CardContent>
            <pre className="font-mono text-xs bg-[#1c2420] text-[#e8efe9] rounded-lg p-3 overflow-auto min-h-64 max-h-[560px] whitespace-pre-wrap">
              {liveLog || '等待输出…'}
            </pre>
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

      {/* 关联漏洞 */}
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-base">关联漏洞</CardTitle>
        </CardHeader>
        <CardContent>
          <ul className="space-y-1 text-sm">
            {job.vulnerabilities.map((v) => (
              <li key={v.id} className="flex items-center gap-2">
                <Link to={`/vulns/${v.id}`} className="text-primary hover:underline font-mono">
                  {v.identifier}
                </Link>
                <span className="text-muted-foreground">{v.title}</span>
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
