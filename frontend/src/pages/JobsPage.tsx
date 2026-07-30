import { type FormEvent, useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { api, isJobActive, modeLabel, type JobListItem } from '../api'
import { Button } from '@/components/ui/button'
import { Textarea } from '@/components/ui/textarea'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { StatusBadge } from '@/components/StatusBadge'

export default function JobsPage() {
  const [jobs, setJobs] = useState<JobListItem[]>([])
  const [mode, setMode] = useState<'crawler' | 'natural_language'>('natural_language')
  const [input, setInput] = useState('activemq 历史漏洞')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const navigate = useNavigate()

  const refresh = async () => {
    setJobs(await api.listJobs())
  }

  useEffect(() => {
    refresh().catch((e) => setError(String(e)))
    const t = setInterval(() => refresh().catch(() => undefined), 4000)
    return () => clearInterval(t)
  }, [])

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      const job = await api.createJob(mode, input.trim())
      await refresh()
      navigate(`/jobs/${job.id}`)
    } catch (err) {
      setError(String(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle>新建任务</CardTitle>
          <CardDescription>
            仅收集并建档漏洞。批量 Docker / PoC 请前往{' '}
            <Link to="/auto" className="text-primary hover:underline">
              自动模式
            </Link>
            ，或在漏洞详情中手动触发。
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={onSubmit} className="space-y-3">
            <div className="flex gap-2 flex-wrap">
              <Button
                type="button"
                variant={mode === 'natural_language' ? 'default' : 'outline'}
                size="sm"
                onClick={() => setMode('natural_language')}
              >
                自然语言
              </Button>
              <Button
                type="button"
                variant={mode === 'crawler' ? 'default' : 'outline'}
                size="sm"
                onClick={() => setMode('crawler')}
              >
                爬虫
              </Button>
            </div>
            <Textarea
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder={
                mode === 'crawler'
                  ? '输入组件关键词，如 org.apache.activemq:activemq-client、express 或 django'
                  : '输入自然语言描述，如 fastjson 高危历史漏洞，或 node-serialize / django pickle 相关 RCE'
              }
              rows={4}
              required
            />
            <Button type="submit" disabled={busy}>
              {busy ? '提交中…' : '开始收集漏洞'}
            </Button>
            {error && <p className="text-sm text-destructive">{error}</p>}
          </form>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>任务列表</CardTitle>
        </CardHeader>
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-16">ID</TableHead>
                <TableHead className="w-24">模式</TableHead>
                <TableHead>输入</TableHead>
                <TableHead className="w-32">状态</TableHead>
                <TableHead className="w-20">漏洞数</TableHead>
                <TableHead className="w-24" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {jobs.length === 0 && (
                <TableRow>
                  <TableCell colSpan={6} className="text-center text-muted-foreground">
                    暂无任务。
                  </TableCell>
                </TableRow>
              )}
              {jobs.map((job) => (
                <TableRow key={job.id}>
                  <TableCell className="font-mono">#{job.id}</TableCell>
                  <TableCell>{modeLabel(job.mode)}</TableCell>
                  <TableCell>
                    <div className="font-medium">{job.component}</div>
                    {job.input_text && (
                      <div className="text-sm text-muted-foreground line-clamp-2">{job.input_text}</div>
                    )}
                  </TableCell>
                  <TableCell>
                    <StatusBadge status={job.status} />
                  </TableCell>
                  <TableCell>{job.vuln_count}</TableCell>
                  <TableCell>
                    <Link
                      to={`/jobs/${job.id}`}
                      className="text-sm text-primary hover:underline"
                    >
                      {isJobActive(job.status) ? '查看进度' : '查看详情'}
                    </Link>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  )
}
