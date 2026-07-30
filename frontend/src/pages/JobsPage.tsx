import { type FormEvent, useEffect, useMemo, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { api, isClosedSourceJob, isJobActive, modeLabel, type JobListItem } from '../api'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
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
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'

type TabKey = 'open' | 'closed'

export default function JobsPage() {
  const [jobs, setJobs] = useState<JobListItem[]>([])
  const [tab, setTab] = useState<TabKey>('open')
  const [mode, setMode] = useState<'crawler' | 'natural_language'>('natural_language')
  const [input, setInput] = useState('activemq 历史漏洞')
  const [targetUrl, setTargetUrl] = useState('http://127.0.0.1:8080')
  const [closedHint, setClosedHint] = useState('')
  const [closedComponent, setClosedComponent] = useState('')
  const [files, setFiles] = useState<File[]>([])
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

  const filteredJobs = useMemo(() => {
    if (tab === 'closed') return jobs.filter((j) => isClosedSourceJob(j.mode))
    return jobs.filter((j) => !isClosedSourceJob(j.mode))
  }, [jobs, tab])

  const onSubmitOpen = async (e: FormEvent) => {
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

  const onSubmitClosed = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      const job = await api.createClosedSourceJob({
        targetUrl: targetUrl.trim(),
        input: closedHint,
        component: closedComponent,
        files,
      })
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
      <Tabs value={tab} onValueChange={(v) => setTab(v as TabKey)}>
        <TabsList>
          <TabsTrigger value="open">开源漏洞收集</TabsTrigger>
          <TabsTrigger value="closed">闭源漏洞添加</TabsTrigger>
        </TabsList>

        <TabsContent value="open" className="space-y-4 mt-4">
          <Card>
            <CardHeader>
              <CardTitle>新建开源收集任务</CardTitle>
              <CardDescription>
                仅收集并建档漏洞。批量 Docker / PoC 请前往{' '}
                <Link to="/auto" className="text-primary hover:underline">
                  自动模式
                </Link>
                ，或在漏洞详情中手动触发。
              </CardDescription>
            </CardHeader>
            <CardContent>
              <form onSubmit={onSubmitOpen} className="space-y-3">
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
                {error && tab === 'open' && <p className="text-sm text-destructive">{error}</p>}
              </form>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="closed" className="space-y-4 mt-4">
          <Card>
            <CardHeader>
              <CardTitle>新建闭源添加任务</CardTitle>
              <CardDescription>
                用户提供靶场地址与漏洞文档；Codex 判别漏洞后自动复现并产出 PoC / Nuclei / Enten（无 Docker / Shell）。
              </CardDescription>
            </CardHeader>
            <CardContent>
              <form onSubmit={onSubmitClosed} className="space-y-3">
                <div className="space-y-1.5">
                  <label className="text-sm text-muted-foreground">靶场地址</label>
                  <Input
                    value={targetUrl}
                    onChange={(e) => setTargetUrl(e.target.value)}
                    placeholder="http://127.0.0.1:8080"
                    required
                  />
                </div>
                <div className="space-y-1.5">
                  <label className="text-sm text-muted-foreground">组件 / 产品名（可选）</label>
                  <Input
                    value={closedComponent}
                    onChange={(e) => setClosedComponent(e.target.value)}
                    placeholder="如 oa、erp"
                  />
                </div>
                <div className="space-y-1.5">
                  <label className="text-sm text-muted-foreground">漏洞文档（可多选）</label>
                  <Input
                    type="file"
                    multiple
                    onChange={(e) => setFiles(Array.from(e.target.files || []))}
                  />
                  {files.length > 0 && (
                    <p className="text-xs text-muted-foreground">
                      已选 {files.length} 个文件：{files.map((f) => f.name).join('、')}
                    </p>
                  )}
                </div>
                <div className="space-y-1.5">
                  <label className="text-sm text-muted-foreground">提示词（可选）</label>
                  <Textarea
                    value={closedHint}
                    onChange={(e) => setClosedHint(e.target.value)}
                    placeholder="补充说明：登录口在哪、关注哪些接口、已知 payload 线索等"
                    rows={4}
                  />
                </div>
                <Button type="submit" disabled={busy}>
                  {busy ? '提交中…' : '开始闭源判别与复现'}
                </Button>
                {error && tab === 'closed' && <p className="text-sm text-destructive">{error}</p>}
              </form>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      <Card>
        <CardHeader>
          <CardTitle>{tab === 'closed' ? '闭源任务列表' : '开源任务列表'}</CardTitle>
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
              {filteredJobs.length === 0 && (
                <TableRow>
                  <TableCell colSpan={6} className="text-center text-muted-foreground">
                    暂无任务。
                  </TableCell>
                </TableRow>
              )}
              {filteredJobs.map((job) => (
                <TableRow key={job.id}>
                  <TableCell className="font-mono">#{job.id}</TableCell>
                  <TableCell>{modeLabel(job.mode)}</TableCell>
                  <TableCell>
                    <div className="font-medium">{job.component}</div>
                    {job.target_url && (
                      <div className="text-sm text-muted-foreground line-clamp-1">{job.target_url}</div>
                    )}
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
