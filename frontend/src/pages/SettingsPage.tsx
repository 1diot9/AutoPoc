import { useCallback, useEffect, useRef, useState } from 'react'
import { api, type AppSettings, type BackupFile, type BackupStatus, type CustomArtifact, type DockerImagePruneResult, type KbImportResult, type KbMcpStatus, type LlmProvider, type LlmRoleAssignment, type LogCleanResult, type PocProxy, type ToolsCatalog } from '../api'
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Separator } from '@/components/ui/separator'
import { Checkbox } from '@/components/ui/checkbox'
import { Textarea } from '@/components/ui/textarea'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { ModelPricesCard } from '@/components/ModelPricesCard'
import { useModelPrices } from '@/components/ModelPriceProvider'
import { StatusBadge } from '@/components/StatusBadge'
import { cn } from '@/lib/utils'

const NAV_ITEMS = [
  { id: 'container', label: '容器资源' },
  { id: 'models', label: '模型配置' },
  { id: 'prices', label: '模型价格' },
  { id: 'custom-artifacts', label: '自定义产出' },
  { id: 'reviewer', label: 'Reviewer' },
  { id: 'tools-builder', label: 'Tools Builder' },
  { id: 'observer', label: 'PoC Observer' },
  { id: 'proxy', label: 'PoC 代理池' },
  { id: 'mcp', label: '漏洞库 MCP' },
  { id: 'log', label: '日志清理' },
  { id: 'images', label: '镜像清理' },
  { id: 'kb', label: '知识库' },
  { id: 'migration', label: '跨机器迁移' },
] as const

const LLM_ROLE_LABELS: {
  id: 'worker' | 'reviewer' | 'observer' | 'tools_builder'
  label: string
  hint: string
}[] = [
  { id: 'worker', label: 'Worker', hint: 'Discover / Docker / PoC / Enten 等主 Agent' },
  { id: 'reviewer', label: 'Reviewer', hint: '产物审核阶段' },
  { id: 'observer', label: 'Observer', hint: 'PoC 目标漂移审查（HTTP）' },
  { id: 'tools_builder', label: 'Tools Builder', hint: '从 tmp/ 演进 data/tools' },
]

const EMPTY_ROLE: LlmRoleAssignment = { provider_id: '', model: '', reasoning_effort: '' }

function normalizeSettings(raw: AppSettings): AppSettings {
  const providers = Array.isArray(raw.llm_providers) ? raw.llm_providers : []
  const roles = raw.llm_roles ?? {}
  return {
    ...raw,
    llm_providers: providers.map((p) => ({
      id: p.id,
      name: p.name,
      base_url: p.base_url ?? '',
      wire_api: p.wire_api === 'chat' ? 'chat' : 'responses',
      env_key: p.env_key || 'OPENAI_API_KEY',
      api_key_set: Boolean(p.api_key_set),
    })),
    llm_roles: {
      worker: { ...EMPTY_ROLE, ...(roles.worker ?? {}) },
      reviewer: { ...EMPTY_ROLE, ...(roles.reviewer ?? {}) },
      observer: { ...EMPTY_ROLE, ...(roles.observer ?? {}) },
      tools_builder: { ...EMPTY_ROLE, ...(roles.tools_builder ?? {}) },
    },
  }
}

function newProviderId(): string {
  if (typeof crypto !== 'undefined' && 'randomUUID' in crypto) {
    return crypto.randomUUID()
  }
  return `p-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`
}

function providerLabel(p: LlmProvider | undefined | null, fallbackId = ''): string {
  if (!p) {
    const id = fallbackId
    return id ? `${id.slice(0, 8)}…` : '未知 Provider'
  }
  const name = (p.name || '').trim()
  if (name) return name
  const id = p.id || fallbackId
  return id.length > 12 ? `${id.slice(0, 8)}…` : id || '未命名'
}

function settingsPayloadForSave(settings: AppSettings): AppSettings {
  return {
    ...settings,
    llm_providers: settings.llm_providers.map((p) => ({
      id: p.id,
      name: p.name,
      base_url: p.base_url,
      wire_api: p.wire_api,
      env_key: p.env_key,
      api_key_set: p.api_key_set,
      // undefined → 后端 null 语义：保留原密钥
      api_key: p.api_key === undefined ? null : p.api_key,
    })) as LlmProvider[],
  }
}

function SettingsNav({ active }: { active: string }) {
  const scrollTo = (id: string) => {
    const el = document.getElementById(`section-${id}`)
    if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' })
  }

  return (
    <nav className="fixed left-0 top-[57px] bottom-0 w-40 border-r border-border bg-background/95 backdrop-blur flex flex-col pt-6 px-3 z-30">
      <p className="text-xs font-semibold text-muted-foreground uppercase tracking-wider px-2 mb-2">设置</p>
      <ul className="space-y-0.5">
        {NAV_ITEMS.map((item) => (
          <li key={item.id}>
            <button
              onClick={() => scrollTo(item.id)}
              className={cn(
                'w-full text-left text-sm px-3 py-1.5 rounded-md transition-colors',
                active === item.id
                  ? 'bg-muted text-foreground font-medium'
                  : 'text-muted-foreground hover:text-foreground hover:bg-muted/50',
              )}
            >
              {item.label}
            </button>
          </li>
        ))}
      </ul>
    </nav>
  )
}

function proxySummary(url: string): string {
  try {
    const u = new URL(url)
    const port = u.port ? `:${u.port}` : ''
    return `${u.protocol}//${u.hostname}${port}`
  } catch {
    return url
  }
}

const SAMPLE_CUSTOM_ARTIFACT = {
  name: 'mytool',
  version: 1,
  ext: 'md',
  prompt:
    '根据已有 report.md 与 poc/，为本漏洞写一份给 MyTool 使用的说明文件。\n只写到指定路径，不要改写 PoC / nuclei / result.json。',
  format_docs: [
    {
      title: '输出格式',
      body: '正文用中文；按你的工具需要的章节组织即可。',
    },
  ],
} as const

function downloadJsonFile(filename: string, data: unknown) {
  const blob = new Blob([`${JSON.stringify(data, null, 2)}\n`], {
    type: 'application/json;charset=utf-8',
  })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.click()
  URL.revokeObjectURL(url)
}

export default function SettingsPage() {
  const prices = useModelPrices()
  const [settings, setSettings] = useState<AppSettings | null>(null)
  const [mcp, setMcp] = useState<KbMcpStatus | null>(null)
  const [proxies, setProxies] = useState<PocProxy[]>([])
  const [busy, setBusy] = useState(false)
  const [mcpBusy, setMcpBusy] = useState(false)
  const [proxyBusy, setProxyBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [mcpError, setMcpError] = useState<string | null>(null)
  const [proxyError, setProxyError] = useState<string | null>(null)
  const [customArtifacts, setCustomArtifacts] = useState<CustomArtifact[]>([])
  const [customJson, setCustomJson] = useState('')
  const [customBusy, setCustomBusy] = useState(false)
  const [customError, setCustomError] = useState<string | null>(null)
  const [customMsg, setCustomMsg] = useState<string | null>(null)
  const [toolsCatalog, setToolsCatalog] = useState<ToolsCatalog | null>(null)
  const [toolsError, setToolsError] = useState<string | null>(null)
  const [proxyMsg, setProxyMsg] = useState<string | null>(null)
  const [saved, setSaved] = useState(false)
  const [batchText, setBatchText] = useState('')
  const [providerModels, setProviderModels] = useState<Record<string, string[]>>({})
  const [modelsBusyId, setModelsBusyId] = useState<string | null>(null)
  const [modelsError, setModelsError] = useState<string | null>(null)
  const [modelsMsg, setModelsMsg] = useState<string | null>(null)
  const [testBusyId, setTestBusyId] = useState<string | null>(null)
  const [providerTest, setProviderTest] = useState<
    Record<string, { ok: boolean; message: string; latency_ms: number }>
  >({})

  const refreshMcp = useCallback(async () => {
    try {
      const st = await api.getKbMcpStatus()
      setMcp(st)
      setMcpError(st.error)
    } catch (e) {
      setMcpError(String(e))
    }
  }, [])

  const refreshProxies = useCallback(async () => {
    try {
      const list = await api.listProxies()
      setProxies(list)
      setProxyError(null)
    } catch (e) {
      setProxyError(String(e))
    }
  }, [])

  const refreshCustoms = useCallback(async () => {
    try {
      setCustomArtifacts(await api.listCustomArtifacts())
      setCustomError(null)
    } catch (e) {
      setCustomError(String(e))
    }
  }, [])

  const refreshTools = useCallback(async () => {
    try {
      setToolsCatalog(await api.listTools())
      setToolsError(null)
    } catch (e) {
      setToolsError(String(e))
    }
  }, [])

  useEffect(() => {
    api.getSettings().then((s) => setSettings(normalizeSettings(s))).catch((e) => setError(String(e)))
    void refreshMcp()
    void refreshProxies()
    void refreshCustoms()
    void refreshTools()
  }, [refreshMcp, refreshProxies, refreshCustoms, refreshTools])

  const saveCustomArtifact = async () => {
    setCustomBusy(true)
    setCustomError(null)
    setCustomMsg(null)
    try {
      const validated = await api.validateCustomArtifact(customJson)
      if (!validated.ok || !validated.template) {
        throw new Error(validated.error || '模版校验失败')
      }
      const name = validated.template.name
      const exists = customArtifacts.some((t) => t.name === name)
      if (exists) {
        await api.updateCustomArtifact(name, customJson)
        setCustomMsg(`已更新模版 ${name}`)
      } else {
        await api.createCustomArtifact(customJson)
        setCustomMsg(`已添加模版 ${name}`)
      }
      setCustomJson('')
      await refreshCustoms()
    } catch (e) {
      setCustomError(String(e))
    } finally {
      setCustomBusy(false)
    }
  }

  const removeCustomArtifact = async (name: string) => {
    setCustomBusy(true)
    setCustomError(null)
    setCustomMsg(null)
    try {
      await api.deleteCustomArtifact(name)
      setCustomMsg(`已删除 ${name}`)
      await refreshCustoms()
    } catch (e) {
      setCustomError(String(e))
    } finally {
      setCustomBusy(false)
    }
  }

  useEffect(() => {
    const id = window.setInterval(() => {
      void refreshMcp()
    }, 4000)
    return () => window.clearInterval(id)
  }, [refreshMcp])

  const save = async () => {
    if (!settings) return
    setBusy(true)
    setError(null)
    setSaved(false)
    try {
      const next = await api.updateSettings(settingsPayloadForSave(settings))
      setSettings(normalizeSettings(next))
      await prices.reload()
      setSaved(true)
      setTimeout(() => setSaved(false), 2000)
    } catch (err) {
      setError(String(err))
    } finally {
      setBusy(false)
    }
  }

  const fetchProviderModels = async (providerId: string) => {
    if (!settings || !providerId) return
    const prov = settings.llm_providers.find((p) => p.id === providerId)
    if (!prov) {
      setModelsError('找不到对应 Provider')
      return
    }
    if (!(prov.base_url || '').trim()) {
      setModelsError('请先填写该 Provider 的 Base URL')
      return
    }
    setModelsBusyId(providerId)
    setModelsError(null)
    setModelsMsg(null)
    try {
      const res = await api.listLlmModels({
        provider_id: providerId,
        base_url: prov.base_url,
        env_key: prov.env_key,
        api_key: prov.api_key === undefined ? null : prov.api_key,
      })
      setProviderModels((prev) => ({ ...prev, [providerId]: res.models }))
      setModelsMsg(`已获取 ${res.count} 个模型`)
      setTimeout(() => setModelsMsg(null), 3000)
    } catch (err) {
      setModelsError(String(err))
    } finally {
      setModelsBusyId(null)
    }
  }

  const testProvider = async (providerId: string) => {
    if (!settings || !providerId) return
    const prov = settings.llm_providers.find((p) => p.id === providerId)
    if (!prov) {
      setProviderTest((prev) => ({
        ...prev,
        [providerId]: { ok: false, message: '找不到对应 Provider', latency_ms: 0 },
      }))
      return
    }
    if (!(prov.base_url || '').trim()) {
      setProviderTest((prev) => ({
        ...prev,
        [providerId]: { ok: false, message: '请先填写 Base URL', latency_ms: 0 },
      }))
      return
    }
    setTestBusyId(providerId)
    try {
      // 所有绑到该 Provider 的角色模型（去重）都做推理探测
      const boundModels = [
        ...new Set(
          (['worker', 'reviewer', 'observer', 'tools_builder'] as const)
            .map((role) => settings.llm_roles[role])
            .filter((r) => r?.provider_id === providerId)
            .map((r) => (r.model || '').trim())
            .filter(Boolean),
        ),
      ]
      const res = await api.testLlmProvider({
        provider_id: providerId,
        base_url: prov.base_url,
        env_key: prov.env_key,
        api_key: prov.api_key === undefined ? null : prov.api_key,
        wire_api: prov.wire_api,
        models: boundModels,
      })
      setProviderTest((prev) => ({
        ...prev,
        [providerId]: {
          ok: res.ok,
          message: `${res.message}${res.latency_ms ? `（${res.latency_ms}ms）` : ''}`,
          latency_ms: res.latency_ms,
        },
      }))
    } catch (err) {
      setProviderTest((prev) => ({
        ...prev,
        [providerId]: { ok: false, message: String(err), latency_ms: 0 },
      }))
    } finally {
      setTestBusyId(null)
    }
  }

  const startMcp = async () => {
    if (!settings) return
    setMcpBusy(true)
    setMcpError(null)
    try {
      // 先保存端口等配置，再启动
      const next = await api.updateSettings({
        kb_mcp_host: settings.kb_mcp_host,
        kb_mcp_port: settings.kb_mcp_port,
        kb_mcp_token: settings.kb_mcp_token,
      })
      setSettings(normalizeSettings({ ...settings, ...next }))
      const st = await api.startKbMcp({
        host: next.kb_mcp_host,
        port: next.kb_mcp_port,
        token: next.kb_mcp_token,
      })
      setMcp(st)
    } catch (err) {
      setMcpError(String(err))
      void refreshMcp()
    } finally {
      setMcpBusy(false)
    }
  }

  const stopMcp = async () => {
    setMcpBusy(true)
    setMcpError(null)
    try {
      const st = await api.stopKbMcp()
      setMcp(st)
    } catch (err) {
      setMcpError(String(err))
      void refreshMcp()
    } finally {
      setMcpBusy(false)
    }
  }

  const addProxiesBatch = async () => {
    const text = batchText.trim()
    if (!text) {
      setProxyError('请粘贴代理列表（每行一条）')
      setProxyMsg(null)
      return
    }
    setProxyBusy(true)
    setProxyError(null)
    setProxyMsg(null)
    try {
      const result = await api.createProxiesBatch({ text, enabled: true })
      const n = result.created.length
      if (n > 0) {
        setBatchText('')
        setProxyMsg(`已添加 ${n} 条`)
      }
      if (result.errors.length > 0) {
        const preview = result.errors
          .slice(0, 5)
          .map((e) => `第${e.line}行: ${e.message}`)
          .join('；')
        const more =
          result.errors.length > 5 ? ` 等共 ${result.errors.length} 处错误` : ''
        setProxyError(preview + more)
      }
      await refreshProxies()
    } catch (err) {
      setProxyError(String(err))
    } finally {
      setProxyBusy(false)
    }
  }

  const toggleProxyEnabled = async (p: PocProxy, enabled: boolean) => {
    setProxyBusy(true)
    setProxyError(null)
    try {
      await api.updateProxy(p.id, { enabled })
      await refreshProxies()
    } catch (err) {
      setProxyError(String(err))
    } finally {
      setProxyBusy(false)
    }
  }

  const removeProxy = async (id: number) => {
    setProxyBusy(true)
    setProxyError(null)
    try {
      await api.deleteProxy(id)
      await refreshProxies()
    } catch (err) {
      setProxyError(String(err))
    } finally {
      setProxyBusy(false)
    }
  }

  const running = Boolean(mcp?.running)

  // 监听滚动，高亮当前可见的章节
  const [activeSection, setActiveSection] = useState('container')
  useEffect(() => {
    const ids = NAV_ITEMS.map((n) => n.id)
    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) {
            const id = entry.target.id.replace('section-', '')
            setActiveSection(id)
            break
          }
        }
      },
      { rootMargin: '-20% 0px -70% 0px' },
    )
    ids.forEach((id) => {
      const el = document.getElementById(`section-${id}`)
      if (el) observer.observe(el)
    })
    return () => observer.disconnect()
  }, [])

  return (
    <div className="pl-44">
      <SettingsNav active={activeSection} />

      <div className="w-full space-y-6 pr-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">设置</h1>
        <p className="text-sm text-muted-foreground mt-1">
          配置模型 Provider、角色分配、运行时资源、PoC Observer、代理池与 Agent 漏洞库 MCP
        </p>
      </div>

      <Separator />

      <Card id="section-container">
        <CardHeader>
          <CardTitle className="text-base">容器资源</CardTitle>
          <CardDescription>
            控制 Docker 靶场容器使用的 CPU、内存上限，以及最大并发数量（同时作用于手动阶段与自动模式）。
          </CardDescription>
        </CardHeader>
        <CardContent>
          {settings ? (
            <div className="space-y-5">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <Label htmlFor="max-phases">并发阶段数</Label>
                  <Input
                    id="max-phases"
                    type="number"
                    min={1}
                    value={settings.max_concurrent_vuln_phases}
                    onChange={(e) =>
                      setSettings({ ...settings, max_concurrent_vuln_phases: Number(e.target.value) })
                    }
                  />
                  <p className="text-xs text-muted-foreground">
                    同时处理的漏洞数上限（手动 docker/poc 与自动模式共用）
                  </p>
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="max-containers">最大容器数</Label>
                  <Input
                    id="max-containers"
                    type="number"
                    min={1}
                    value={settings.max_containers}
                    onChange={(e) =>
                      setSettings({ ...settings, max_containers: Number(e.target.value) })
                    }
                  />
                  <p className="text-xs text-muted-foreground">同时存活的 Docker 容器数上限</p>
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="container-memory">容器内存</Label>
                  <Input
                    id="container-memory"
                    value={settings.default_container_memory}
                    onChange={(e) =>
                      setSettings({ ...settings, default_container_memory: e.target.value })
                    }
                  />
                  <p className="text-xs text-muted-foreground">如 512m、1g</p>
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="container-cpu">容器 CPU</Label>
                  <Input
                    id="container-cpu"
                    type="number"
                    step={0.1}
                    min={0.1}
                    value={settings.default_container_cpus}
                    onChange={(e) =>
                      setSettings({ ...settings, default_container_cpus: Number(e.target.value) })
                    }
                  />
                  <p className="text-xs text-muted-foreground">CPU 核心数（可为小数）</p>
                </div>
              </div>
              <div className="flex items-center gap-3">
                <Button onClick={save} disabled={busy}>
                  {busy ? '保存中…' : '保存设置'}
                </Button>
                {saved && <span className="text-sm text-green-400">已保存 ✓</span>}
                {error && <span className="text-sm text-destructive">{error}</span>}
              </div>
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">{error ?? '加载中…'}</p>
          )}
        </CardContent>
      </Card>

      <Card id="section-models">
        <CardHeader>
          <CardTitle className="text-base">模型配置</CardTitle>
          <CardDescription>
            添加多个 OpenAI 兼容端点（BaseURL），并为 Worker / Reviewer / Observer 指定 Provider 与模型。
            Discover、Docker、PoC、Enten 等沿用 Worker。未配置时回退环境变量{' '}
            <code className="text-xs">AUTOPOC_CODEX_*</code> 与宿主 <code className="text-xs">~/.codex</code>。
            Wire API 选 <code className="text-xs">chat</code> 时，Codex 经本地透明代理转 Responses。
          </CardDescription>
        </CardHeader>
        <CardContent>
          {settings ? (
            <div className="space-y-6">
              <div className="space-y-3">
                <div className="flex items-center justify-between gap-3">
                  <Label className="text-sm font-medium">Providers</Label>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => {
                      const p: LlmProvider = {
                        id: newProviderId(),
                        name: `Provider ${settings.llm_providers.length + 1}`,
                        base_url: '',
                        wire_api: 'responses',
                        env_key: 'OPENAI_API_KEY',
                        api_key_set: false,
                      }
                      setSettings({
                        ...settings,
                        llm_providers: [...settings.llm_providers, p],
                      })
                    }}
                  >
                    添加 Provider
                  </Button>
                </div>
                {settings.llm_providers.length === 0 ? (
                  <p className="text-sm text-muted-foreground">
                    尚未添加。可直接使用环境变量 / ~/.codex，或点「添加 Provider」。
                  </p>
                ) : (
                  <ul className="space-y-4">
                    {settings.llm_providers.map((p, idx) => (
                      <li
                        key={p.id}
                        className="rounded-md border border-border p-3 space-y-3"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs text-muted-foreground truncate">
                            {providerLabel(p)}
                          </span>
                          <div className="flex items-center gap-1 shrink-0">
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              disabled={testBusyId === p.id}
                              onClick={() => void testProvider(p.id)}
                            >
                              {testBusyId === p.id ? '测试中…' : '测试连通'}
                            </Button>
                            <Button
                              type="button"
                              variant="ghost"
                              size="sm"
                              className="text-destructive"
                              onClick={() => {
                                const nextProviders = settings.llm_providers.filter(
                                  (x) => x.id !== p.id,
                                )
                                const clearRole = (r: LlmRoleAssignment): LlmRoleAssignment =>
                                  r.provider_id === p.id
                                    ? { ...r, provider_id: '' }
                                    : r
                                setProviderModels((prev) => {
                                  const next = { ...prev }
                                  delete next[p.id]
                                  return next
                                })
                                setProviderTest((prev) => {
                                  const next = { ...prev }
                                  delete next[p.id]
                                  return next
                                })
                                setSettings({
                                  ...settings,
                                  llm_providers: nextProviders,
                                  llm_roles: {
                                    worker: clearRole(settings.llm_roles.worker),
                                    reviewer: clearRole(settings.llm_roles.reviewer),
                                    observer: clearRole(settings.llm_roles.observer),
                                    tools_builder: clearRole(settings.llm_roles.tools_builder),
                                  },
                                })
                              }}
                            >
                              删除
                            </Button>
                          </div>
                        </div>
                        {providerTest[p.id] && (
                          <p
                            className={
                              providerTest[p.id].ok
                                ? 'text-xs text-green-400'
                                : 'text-xs text-destructive'
                            }
                          >
                            {providerTest[p.id].message}
                          </p>
                        )}
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                          <div className="space-y-1.5">
                            <Label>名称</Label>
                            <Input
                              value={p.name}
                              placeholder="如 OpenAI / 自建网关"
                              onChange={(e) => {
                                const next = [...settings.llm_providers]
                                next[idx] = { ...p, name: e.target.value }
                                setSettings({ ...settings, llm_providers: next })
                              }}
                            />
                          </div>
                          <div className="space-y-1.5">
                            <Label>Wire API</Label>
                            <Select
                              value={p.wire_api}
                              onValueChange={(v) => {
                                if (v == null) return
                                const next = [...settings.llm_providers]
                                next[idx] = {
                                  ...p,
                                  wire_api: v === 'chat' ? 'chat' : 'responses',
                                }
                                setSettings({ ...settings, llm_providers: next })
                              }}
                            >
                              <SelectTrigger className="w-full min-w-0">
                                <SelectValue>
                                  {p.wire_api === 'chat' ? 'chat' : 'responses'}
                                </SelectValue>
                              </SelectTrigger>
                              <SelectContent
                                alignItemWithTrigger={false}
                                align="start"
                                className="w-(--anchor-width)"
                              >
                                <SelectItem value="responses">responses</SelectItem>
                                <SelectItem value="chat">chat</SelectItem>
                              </SelectContent>
                            </Select>
                            <p className="text-xs text-muted-foreground">
                              {p.wire_api === 'chat'
                                ? '上游为 Chat Completions；Codex 经本地透明代理转 Responses'
                                : '上游原生 Responses（Codex 直连）'}
                            </p>
                          </div>
                          <div className="space-y-1.5 sm:col-span-2">
                            <Label>Base URL</Label>
                            <Input
                              value={p.base_url}
                              placeholder="https://api.openai.com/v1"
                              onChange={(e) => {
                                const next = [...settings.llm_providers]
                                next[idx] = { ...p, base_url: e.target.value }
                                setSettings({ ...settings, llm_providers: next })
                              }}
                            />
                          </div>
                          <div className="space-y-1.5">
                            <Label>环境变量名</Label>
                            <Input
                              value={p.env_key}
                              placeholder="OPENAI_API_KEY"
                              onChange={(e) => {
                                const next = [...settings.llm_providers]
                                next[idx] = { ...p, env_key: e.target.value }
                                setSettings({ ...settings, llm_providers: next })
                              }}
                            />
                            <p className="text-xs text-muted-foreground">
                              未填明文 Key 时从此环境变量读取
                            </p>
                          </div>
                          <div className="space-y-1.5">
                            <Label>API Key（可选）</Label>
                            <Input
                              type="password"
                              autoComplete="new-password"
                              value={p.api_key ?? ''}
                              placeholder={
                                p.api_key_set
                                  ? '已保存，留空保留；输入新值覆盖'
                                  : '可选，写入后落库'
                              }
                              onChange={(e) => {
                                const next = [...settings.llm_providers]
                                next[idx] = { ...p, api_key: e.target.value }
                                setSettings({ ...settings, llm_providers: next })
                              }}
                            />
                            {p.api_key_set && (
                              <button
                                type="button"
                                className="text-xs text-muted-foreground underline"
                                onClick={() => {
                                  const next = [...settings.llm_providers]
                                  next[idx] = { ...p, api_key: '' }
                                  setSettings({ ...settings, llm_providers: next })
                                }}
                              >
                                清除已保存的 Key
                              </button>
                            )}
                          </div>
                        </div>
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <Separator />

              <div className="space-y-3">
                <Label className="text-sm font-medium">角色分配</Label>
                <div className="space-y-4">
                  {LLM_ROLE_LABELS.map((role) => {
                    const assign = settings.llm_roles[role.id] ?? EMPTY_ROLE
                    return (
                      <div
                        key={role.id}
                        className="rounded-md border border-border p-3 space-y-3"
                      >
                        <div>
                          <p className="text-sm font-medium">{role.label}</p>
                          <p className="text-xs text-muted-foreground">{role.hint}</p>
                        </div>
                        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                          <div className="space-y-1.5 min-w-0">
                            <Label>Provider</Label>
                            <Select
                              value={assign.provider_id || '__none__'}
                              onValueChange={(v) => {
                                if (v == null) return
                                const provider_id = v === '__none__' ? '' : v
                                setSettings({
                                  ...settings,
                                  llm_roles: {
                                    ...settings.llm_roles,
                                    [role.id]: {
                                      ...assign,
                                      provider_id,
                                      model: provider_id ? assign.model : '',
                                    },
                                  },
                                })
                                setModelsError(null)
                              }}
                            >
                              <SelectTrigger className="w-full min-w-0">
                                <SelectValue>
                                  {assign.provider_id
                                    ? providerLabel(
                                        settings.llm_providers.find(
                                          (x) => x.id === assign.provider_id,
                                        ),
                                        assign.provider_id,
                                      )
                                    : '未绑定（环境默认）'}
                                </SelectValue>
                              </SelectTrigger>
                              <SelectContent
                                alignItemWithTrigger={false}
                                align="start"
                                className="w-(--anchor-width)"
                              >
                                <SelectItem value="__none__">未绑定（环境默认）</SelectItem>
                                {settings.llm_providers.map((prov) => (
                                  <SelectItem key={prov.id} value={prov.id}>
                                    {providerLabel(prov)}
                                  </SelectItem>
                                ))}
                              </SelectContent>
                            </Select>
                          </div>
                          <div className="space-y-1.5 min-w-0 sm:col-span-1">
                            <Label>模型名</Label>
                            <div className="flex gap-2 min-w-0">
                              {assign.provider_id &&
                              (providerModels[assign.provider_id]?.length ?? 0) > 0 ? (
                                <Select
                                  value={assign.model || undefined}
                                  onValueChange={(v) => {
                                    if (v == null) return
                                    setSettings({
                                      ...settings,
                                      llm_roles: {
                                        ...settings.llm_roles,
                                        [role.id]: { ...assign, model: v },
                                      },
                                    })
                                  }}
                                >
                                  <SelectTrigger className="w-full min-w-0 flex-1">
                                    <SelectValue>
                                      {assign.model || '选择模型'}
                                    </SelectValue>
                                  </SelectTrigger>
                                  <SelectContent
                                    alignItemWithTrigger={false}
                                    align="start"
                                    className="w-(--anchor-width) max-h-72"
                                  >
                                    {assign.model &&
                                      !providerModels[assign.provider_id]?.includes(
                                        assign.model,
                                      ) && (
                                        <SelectItem value={assign.model}>
                                          {assign.model}（当前）
                                        </SelectItem>
                                      )}
                                    {providerModels[assign.provider_id]?.map((m) => (
                                      <SelectItem key={m} value={m}>
                                        {m}
                                      </SelectItem>
                                    ))}
                                  </SelectContent>
                                </Select>
                              ) : (
                                <Input
                                  className="min-w-0 flex-1"
                                  value={assign.model}
                                  placeholder="如 gpt-4o"
                                  disabled={!assign.provider_id}
                                  list={
                                    assign.provider_id
                                      ? `llm-models-${role.id}`
                                      : undefined
                                  }
                                  onChange={(e) =>
                                    setSettings({
                                      ...settings,
                                      llm_roles: {
                                        ...settings.llm_roles,
                                        [role.id]: {
                                          ...assign,
                                          model: e.target.value,
                                        },
                                      },
                                    })
                                  }
                                />
                              )}
                              <Button
                                type="button"
                                variant="outline"
                                size="sm"
                                className="shrink-0"
                                disabled={
                                  !assign.provider_id || modelsBusyId === assign.provider_id
                                }
                                onClick={() => void fetchProviderModels(assign.provider_id)}
                              >
                                {modelsBusyId === assign.provider_id ? '拉取中…' : '获取模型'}
                              </Button>
                            </div>
                            {assign.provider_id && (
                              <datalist id={`llm-models-${role.id}`}>
                                {(providerModels[assign.provider_id] ?? []).map((m) => (
                                  <option key={m} value={m} />
                                ))}
                              </datalist>
                            )}
                            {assign.provider_id &&
                              (providerModels[assign.provider_id]?.length ?? 0) > 0 && (
                                <Input
                                  className="mt-1.5"
                                  value={assign.model}
                                  placeholder="或手动输入模型名"
                                  onChange={(e) =>
                                    setSettings({
                                      ...settings,
                                      llm_roles: {
                                        ...settings.llm_roles,
                                        [role.id]: {
                                          ...assign,
                                          model: e.target.value,
                                        },
                                      },
                                    })
                                  }
                                />
                              )}
                          </div>
                          <div className="space-y-1.5 min-w-0">
                            <Label>Reasoning</Label>
                            <Select
                              value={assign.reasoning_effort || '__default__'}
                              onValueChange={(v) => {
                                if (v == null) return
                                setSettings({
                                  ...settings,
                                  llm_roles: {
                                    ...settings.llm_roles,
                                    [role.id]: {
                                      ...assign,
                                      reasoning_effort: v === '__default__' ? '' : v,
                                    },
                                  },
                                })
                              }}
                            >
                              <SelectTrigger className="w-full min-w-0">
                                <SelectValue>
                                  {assign.reasoning_effort || '默认（不覆盖）'}
                                </SelectValue>
                              </SelectTrigger>
                              <SelectContent
                                alignItemWithTrigger={false}
                                align="start"
                                className="w-(--anchor-width)"
                              >
                                <SelectItem value="__default__">默认（不覆盖）</SelectItem>
                                <SelectItem value="minimal">minimal</SelectItem>
                                <SelectItem value="low">low</SelectItem>
                                <SelectItem value="medium">medium</SelectItem>
                                <SelectItem value="high">high</SelectItem>
                              </SelectContent>
                            </Select>
                          </div>
                        </div>
                      </div>
                    )
                  })}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-3">
                <Button onClick={save} disabled={busy}>
                  {busy ? '保存中…' : '保存设置'}
                </Button>
                {saved && <span className="text-sm text-green-400">已保存 ✓</span>}
                {modelsMsg && <span className="text-sm text-green-400">{modelsMsg}</span>}
                {modelsError && <span className="text-sm text-destructive">{modelsError}</span>}
                {error && <span className="text-sm text-destructive">{error}</span>}
              </div>
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">{error ?? '加载中…'}</p>
          )}
        </CardContent>
      </Card>

      <ModelPricesCard />

      <Card id="section-custom-artifacts">
        <CardHeader>
          <CardTitle className="text-base">自定义产出</CardTitle>
          <CardDescription>
            可先「下载示例模版」编辑后粘贴保存（字段：name / ext / prompt / 可选 format_docs）。产出路径固定为{' '}
            <code className="text-xs">{'{name}/{name}.{ext}'}</code>
            ；已安装模版可单独下载。自动模式勾选后对缺文件的已完成漏洞轻量补跑。Enten 请在自动模式单独勾选，不走此 JSON。
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {customArtifacts.length > 0 ? (
            <ul className="space-y-2">
              {customArtifacts.map((tpl) => (
                <li
                  key={tpl.name}
                  className="flex items-center justify-between gap-3 rounded-md border border-border px-3 py-2 text-sm"
                >
                  <span className="font-mono">
                    {tpl.name}/{tpl.name}.{tpl.ext}
                  </span>
                  <div className="flex items-center gap-2 shrink-0">
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => downloadJsonFile(`${tpl.name}.json`, tpl)}
                    >
                      下载
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={customBusy}
                      onClick={() => void removeCustomArtifact(tpl.name)}
                    >
                      删除
                    </Button>
                  </div>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-muted-foreground">尚未添加自定义模版。</p>
          )}
          <div className="space-y-1.5">
            <Label htmlFor="custom-json">模版 JSON</Label>
            <Textarea
              id="custom-json"
              rows={10}
              value={customJson}
              onChange={(e) => setCustomJson(e.target.value)}
              placeholder={`{\n  "name": "mytool",\n  "version": 1,\n  "ext": "md",\n  "prompt": "根据 report 与 poc 写……",\n  "format_docs": [{ "title": "格式", "body": "……" }]\n}`}
              className="font-mono text-xs"
            />
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <Button
              variant="outline"
              onClick={() => downloadJsonFile('custom-artifact-example.json', SAMPLE_CUSTOM_ARTIFACT)}
            >
              下载示例模版
            </Button>
            <Button onClick={() => void saveCustomArtifact()} disabled={customBusy || !customJson.trim()}>
              {customBusy ? '保存中…' : '校验并保存'}
            </Button>
            {customMsg && <span className="text-sm text-green-400">{customMsg}</span>}
            {customError && <span className="text-sm text-destructive">{customError}</span>}
          </div>
        </CardContent>
      </Card>

      <Card id="section-reviewer">
        <CardHeader>
          <CardTitle className="text-base">Reviewer / Memory</CardTitle>
          <CardDescription>
            Worker 产物齐备后由 Reviewer 审核 PoC 与 nuclei；不达标则打回，超过最大次数后标记失败。
            Docker Memory 按组件目录存 Markdown：开跑注入文档名供按需阅读；仅「曾失败后最终成功」时写入最快构建流程与注意点。
          </CardDescription>
        </CardHeader>
        <CardContent>
          {settings ? (
            <div className="space-y-5">
              <label className="flex items-start gap-2.5 cursor-pointer">
                <Checkbox
                  className="mt-0.5"
                  checked={Boolean(settings.reviewer_enabled ?? true)}
                  onCheckedChange={(next) =>
                    setSettings({ ...settings, reviewer_enabled: next === true })
                  }
                />
                <span>
                  <span className="text-sm font-medium">启用 Reviewer</span>
                  <p className="text-xs text-muted-foreground mt-0.5">
                    关闭后 poc 产物齐备即直接 completed（与旧行为一致）
                  </p>
                </span>
              </label>
              <label className="flex items-start gap-2.5 cursor-pointer">
                <Checkbox
                  className="mt-0.5"
                  checked={Boolean(settings.docker_memory_enabled ?? true)}
                  onCheckedChange={(next) =>
                    setSettings({ ...settings, docker_memory_enabled: next === true })
                  }
                />
                <span>
                  <span className="text-sm font-medium">启用 Docker Memory</span>
                  <p className="text-xs text-muted-foreground mt-0.5">
                    按组件目录存 Markdown；开跑只注入文档名；曾失败后成功时才写入
                    （data/memory/docker/&#123;component&#125;/）
                  </p>
                </span>
              </label>
              <label className="flex items-start gap-2.5 cursor-pointer">
                <Checkbox
                  className="mt-0.5"
                  checked={Boolean(settings.poc_memory_enabled ?? true)}
                  onCheckedChange={(next) =>
                    setSettings({ ...settings, poc_memory_enabled: next === true })
                  }
                />
                <span>
                  <span className="text-sm font-medium">启用 PoC Memory</span>
                  <p className="text-xs text-muted-foreground mt-0.5">
                    按组件目录存复现要点；开跑只注入文档名；曾失败/接续后成功，或累计 PoC 墙钟 ≥30 分钟（含中断与接续各段）时才写入
                    （data/memory/poc/&#123;component&#125;/）
                  </p>
                </span>
              </label>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <Label htmlFor="review-max">最大打回次数</Label>
                  <Input
                    id="review-max"
                    type="number"
                    min={0}
                    max={5}
                    value={settings.review_max_rejects ?? 2}
                    onChange={(e) =>
                      setSettings({
                        ...settings,
                        review_max_rejects: Number(e.target.value),
                      })
                    }
                  />
                  <p className="text-xs text-muted-foreground">默认 2；满次后标记失败</p>
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="metrics-cohort">实验 cohort</Label>
                  <Input
                    id="metrics-cohort"
                    value={settings.metrics_cohort ?? 'baseline'}
                    onChange={(e) =>
                      setSettings({
                        ...settings,
                        metrics_cohort: e.target.value,
                      })
                    }
                  />
                  <p className="text-xs text-muted-foreground">如 baseline / reviewer_on / memory_on</p>
                </div>
              </div>
              <div className="flex items-center gap-3">
                <Button onClick={save} disabled={busy}>
                  {busy ? '保存中…' : '保存设置'}
                </Button>
              </div>
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">{error ?? '加载中…'}</p>
          )}
        </CardContent>
      </Card>

      <Card id="section-tools-builder">
        <CardHeader>
          <CardTitle className="text-base">Tools Builder</CardTitle>
          <CardDescription>
            漏洞 completed 后读取本漏洞 tmp/ scratch，决定是否在 data/tools/&#123;tool_name&#125;/ 新建或演进
            AI 工具（与仓库 tools/ 人工区隔离）。与 Reviewer 同级：由本开关统一约束自动模式；包装入口 bin/run 会计入调用次数。
          </CardDescription>
        </CardHeader>
        <CardContent>
          {settings ? (
            <div className="space-y-5">
              <label className="flex items-start gap-2.5 cursor-pointer">
                <Checkbox
                  className="mt-0.5"
                  checked={Boolean(settings.tools_builder_enabled ?? false)}
                  onCheckedChange={(next) =>
                    setSettings({ ...settings, tools_builder_enabled: next === true })
                  }
                />
                <span>
                  <span className="text-sm font-medium">启用 Tools Builder</span>
                  <p className="text-xs text-muted-foreground mt-0.5">
                    开启后自动模式在漏洞 completed 且 tmp/ 有可复用 scratch 时会跑 Tools Builder；关闭则自动模式跳过。漏洞详情仍可手动触发试跑
                  </p>
                </span>
              </label>
              <div className="flex items-center gap-3">
                <Button onClick={save} disabled={busy}>
                  {busy ? '保存中…' : '保存设置'}
                </Button>
                <Button variant="outline" onClick={() => void refreshTools()}>
                  刷新工具目录
                </Button>
              </div>
              {toolsError && <p className="text-sm text-destructive">{toolsError}</p>}
              {toolsCatalog && (
                <div className="space-y-2">
                  <p className="text-xs text-muted-foreground font-mono break-all">
                    AI：{toolsCatalog.ai_tools_root}
                    <br />
                    人工：{toolsCatalog.manual_tools_root}
                  </p>
                  <div className="rounded-md border overflow-x-auto">
                    <table className="w-full text-sm">
                      <thead>
                        <tr className="border-b text-left text-muted-foreground">
                          <th className="px-3 py-2 font-medium">名称</th>
                          <th className="px-3 py-2 font-medium">来源</th>
                          <th className="px-3 py-2 font-medium">调用</th>
                          <th className="px-3 py-2 font-medium">说明</th>
                        </tr>
                      </thead>
                      <tbody>
                        {toolsCatalog.tools.length === 0 ? (
                          <tr>
                            <td className="px-3 py-3 text-muted-foreground" colSpan={4}>
                              暂无登记工具
                            </td>
                          </tr>
                        ) : (
                          toolsCatalog.tools.map((t) => (
                            <tr key={`${t.provenance}-${t.name}`} className="border-b last:border-0">
                              <td className="px-3 py-2 font-mono">{t.name}</td>
                              <td className="px-3 py-2">{t.provenance}</td>
                              <td className="px-3 py-2 tabular-nums">
                                {t.invoke_count == null ? '—' : t.invoke_count}
                              </td>
                              <td className="px-3 py-2 text-muted-foreground">{t.summary || '—'}</td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">{error ?? '加载中…'}</p>
          )}
        </CardContent>
      </Card>

      <Card id="section-observer">
        <CardHeader>
          <CardTitle className="text-base">PoC Observer</CardTitle>
          <CardDescription>
            在编写 PoC 的长任务中，基于冻结目标审查近几轮执行是否仍有效。仅在确认偏移时打断并注入纠偏消息续跑；误报不杀原进程。
          </CardDescription>
        </CardHeader>
        <CardContent>
          {settings ? (
            <div className="space-y-5">
              <label className="flex items-start gap-2.5 cursor-pointer">
                <Checkbox
                  className="mt-0.5"
                  checked={Boolean(settings.poc_observer_enabled ?? true)}
                  onCheckedChange={(next) =>
                    setSettings({ ...settings, poc_observer_enabled: next === true })
                  }
                />
                <span>
                  <span className="text-sm font-medium">启用 PoC Observer</span>
                  <p className="text-xs text-muted-foreground mt-0.5">
                    仅作用于 poc 阶段；规则筛可疑后异步 LLM 确认
                  </p>
                </span>
              </label>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <div className="space-y-1.5">
                  <Label htmlFor="observer-window">滑动窗口（turn）</Label>
                  <Input
                    id="observer-window"
                    type="number"
                    min={1}
                    max={30}
                    value={settings.poc_observer_window_turns ?? 6}
                    onChange={(e) =>
                      setSettings({
                        ...settings,
                        poc_observer_window_turns: Number(e.target.value),
                      })
                    }
                  />
                  <p className="text-xs text-muted-foreground">审查最近 N 轮 Agent turn，默认 6</p>
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="observer-max">最大打断次数</Label>
                  <Input
                    id="observer-max"
                    type="number"
                    min={0}
                    max={10}
                    value={settings.poc_observer_max_interrupts ?? 2}
                    onChange={(e) =>
                      setSettings({
                        ...settings,
                        poc_observer_max_interrupts: Number(e.target.value),
                      })
                    }
                  />
                  <p className="text-xs text-muted-foreground">单次 PoC 内最多 kill+resume 次数</p>
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="observer-cooldown">冷却（turn）</Label>
                  <Input
                    id="observer-cooldown"
                    type="number"
                    min={0}
                    max={20}
                    value={settings.poc_observer_cooldown_turns ?? 2}
                    onChange={(e) =>
                      setSettings({
                        ...settings,
                        poc_observer_cooldown_turns: Number(e.target.value),
                      })
                    }
                  />
                  <p className="text-xs text-muted-foreground">continue 后若干 turn 内不再审查</p>
                </div>
              </div>
              <div className="flex items-center gap-3">
                <Button onClick={save} disabled={busy}>
                  {busy ? '保存中…' : '保存设置'}
                </Button>
                {saved && <span className="text-sm text-green-400">已保存 ✓</span>}
                {error && <span className="text-sm text-destructive">{error}</span>}
              </div>
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">{error ?? '加载中…'}</p>
          )}
        </CardContent>
      </Card>

      <Card id="section-proxy">
        <CardHeader>
          <CardTitle className="text-base">PoC 代理池</CardTitle>
          <CardDescription>
            开启后，网页一键复现将通过代理出口。
            支持 HTTP/HTTPS 与 SOCKS5；本机地址（localhost / 127.0.0.1）默认不走代理。
          </CardDescription>
        </CardHeader>
        <CardContent>
          {settings ? (
            <div className="space-y-5">
              <label className="flex items-start gap-2.5 cursor-pointer">
                <Checkbox
                  className="mt-0.5"
                  checked={Boolean(settings.poc_proxy_enabled)}
                  onCheckedChange={(next) =>
                    setSettings({ ...settings, poc_proxy_enabled: next === true })
                  }
                />
                <span>
                  <span className="text-sm font-medium">启用 PoC 代理</span>
                  <p className="text-xs text-muted-foreground mt-0.5">
                    在启用条目间轮询；修改后需点下方「保存设置」生效
                  </p>
                </span>
              </label>

              <div className="flex items-center gap-3">
                <Button onClick={save} disabled={busy} size="sm">
                  {busy ? '保存中…' : '保存设置'}
                </Button>
                {saved && <span className="text-sm text-green-400">已保存 ✓</span>}
              </div>

              <Separator />

              <div className="space-y-3">
                <p className="text-sm font-medium">代理列表</p>
                {proxies.length === 0 ? (
                  <p className="text-xs text-muted-foreground">暂无代理，请添加</p>
                ) : (
                  <ul className="space-y-2">
                    {proxies.map((p) => (
                      <li
                        key={p.id}
                        className="flex items-center gap-3 rounded-md border border-border px-3 py-2"
                      >
                        <Checkbox
                          checked={p.enabled}
                          disabled={proxyBusy}
                          onCheckedChange={(next) => void toggleProxyEnabled(p, next === true)}
                        />
                        <div className="min-w-0 flex-1">
                          <div className="text-sm font-medium truncate">{p.name}</div>
                          <div className="text-xs font-mono text-muted-foreground truncate">
                            {proxySummary(p.url)}
                          </div>
                        </div>
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={proxyBusy}
                          onClick={() => void removeProxy(p.id)}
                        >
                          删除
                        </Button>
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="proxy-batch">批量添加（每行一条）</Label>
                <Textarea
                  id="proxy-batch"
                  rows={6}
                  className="font-mono text-xs"
                  placeholder={
                    'http://user:pass@host:8080\nhttps://user:pass@host:8443\nsocks5h://127.0.0.1:1080\n名称|http://user:pass@host:8080'
                  }
                  value={batchText}
                  onChange={(e) => setBatchText(e.target.value)}
                />
                <p className="text-xs text-muted-foreground">
                  每行一个代理 URL；也可用「名称|URL」。空行与 # 注释会忽略。
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <Button onClick={() => void addProxiesBatch()} disabled={proxyBusy}>
                  {proxyBusy ? '处理中…' : '批量添加'}
                </Button>
                {proxyMsg && <span className="text-sm text-green-400">{proxyMsg}</span>}
                {proxyError && <span className="text-sm text-destructive">{proxyError}</span>}
              </div>
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">加载中…</p>
          )}
        </CardContent>
      </Card>

      <Card id="section-mcp">
        <CardHeader>
          <div className="flex items-center justify-between gap-3">
            <CardTitle className="text-base">漏洞库 MCP</CardTitle>
            <StatusBadge status={running ? 'running' : 'stopped'} />
          </div>
          <CardDescription>
            以 HTTP（Streamable HTTP）对外提供 completed 漏洞查询与 Nuclei 批量扫描（
            <code className="text-xs">run_nuclei</code>，单次最多 10 条模板），供 Cursor / Codex 等 Agent
            查库、筛命中后拉取报告与 PoC 参考。全文经 MCP 拉取，不暴露本机路径；不做指纹、不执行 PoC。
          </CardDescription>
        </CardHeader>
        <CardContent>
          {settings ? (
            <div className="space-y-5">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <Label htmlFor="kb-mcp-host">绑定地址</Label>
                  <Input
                    id="kb-mcp-host"
                    value={settings.kb_mcp_host ?? '127.0.0.1'}
                    disabled={running}
                    onChange={(e) =>
                      setSettings({ ...settings, kb_mcp_host: e.target.value })
                    }
                  />
                  <p className="text-xs text-muted-foreground">本机用 127.0.0.1；团队共享可用 0.0.0.0</p>
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="kb-mcp-port">端口</Label>
                  <Input
                    id="kb-mcp-port"
                    type="number"
                    min={1}
                    max={65535}
                    value={settings.kb_mcp_port ?? 8765}
                    disabled={running}
                    onChange={(e) =>
                      setSettings({ ...settings, kb_mcp_port: Number(e.target.value) })
                    }
                  />
                  <p className="text-xs text-muted-foreground">默认 8765，运行中不可改</p>
                </div>
                <div className="space-y-1.5 sm:col-span-2">
                  <Label htmlFor="kb-mcp-token">访问令牌（可选）</Label>
                  <Input
                    id="kb-mcp-token"
                    type="password"
                    autoComplete="off"
                    placeholder="非本机绑定时必填"
                    value={settings.kb_mcp_token ?? ''}
                    disabled={running}
                    onChange={(e) =>
                      setSettings({ ...settings, kb_mcp_token: e.target.value })
                    }
                  />
                  <p className="text-xs text-muted-foreground">
                    客户端 Header：Authorization: Bearer &lt;token&gt;（也支持 ?token=）
                  </p>
                </div>
              </div>

              {mcp && (
                <div className="rounded-md border border-border bg-muted/30 px-3 py-2 text-sm space-y-1">
                  <div className="font-mono text-xs break-all">URL: {mcp.url}</div>
                  {mcp.pid != null && (
                    <div className="text-xs text-muted-foreground">PID: {mcp.pid}</div>
                  )}
                  <div className="text-xs text-muted-foreground">
                    鉴权: {mcp.auth_enabled ? '已启用' : '关闭（仅建议本机）'}
                  </div>
                </div>
              )}

              <div className="flex flex-wrap items-center gap-3">
                {running ? (
                  <Button variant="destructive" onClick={stopMcp} disabled={mcpBusy}>
                    {mcpBusy ? '停止中…' : '停止 MCP'}
                  </Button>
                ) : (
                  <Button onClick={startMcp} disabled={mcpBusy}>
                    {mcpBusy ? '启动中…' : '启动 MCP'}
                  </Button>
                )}
                <Button
                  variant="outline"
                  onClick={() => void refreshMcp()}
                  disabled={mcpBusy}
                >
                  刷新状态
                </Button>
                {(mcpError || error) && (
                  <span className="text-sm text-destructive">{mcpError || error}</span>
                )}
              </div>
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">加载中…</p>
          )}
        </CardContent>
      </Card>

      {/* ── 日志清理 ──────────────────────────────────────────────── */}
      <div id="section-log">
        {settings && (
          <LogCleanCard
            retentionDays={settings.log_retention_days ?? 0}
            onRetentionChange={(v) => setSettings({ ...settings, log_retention_days: v })}
            onSave={save}
            saveBusy={busy}
            saved={saved}
            saveError={error}
          />
        )}
      </div>

      {/* ── 镜像清理 ──────────────────────────────────────────────── */}
      <div id="section-images">
        {settings && (
          <ImageCleanCard
            mode={settings.docker_image_prune_mode ?? 'unused'}
            pruneBuildCache={settings.docker_image_prune_build_cache ?? true}
            intervalHours={settings.docker_image_prune_interval_hours ?? 24}
            removeStopped={settings.docker_image_prune_remove_stopped ?? false}
            maxGb={settings.docker_image_prune_max_gb ?? 0}
            pruneVolumes={settings.docker_image_prune_volumes ?? false}
            onModeChange={(v) => setSettings({ ...settings, docker_image_prune_mode: v })}
            onBuildCacheChange={(v) =>
              setSettings({ ...settings, docker_image_prune_build_cache: v })
            }
            onIntervalChange={(v) =>
              setSettings({ ...settings, docker_image_prune_interval_hours: v })
            }
            onRemoveStoppedChange={(v) =>
              setSettings({ ...settings, docker_image_prune_remove_stopped: v })
            }
            onMaxGbChange={(v) =>
              setSettings({ ...settings, docker_image_prune_max_gb: v })
            }
            onPruneVolumesChange={(v) =>
              setSettings({ ...settings, docker_image_prune_volumes: v })
            }
            onSave={save}
            saveBusy={busy}
            saved={saved}
            saveError={error}
          />
        )}
      </div>

      {/* ── 跨机器迁移 ────────────────────────────────────────────── */}
      <div id="section-kb">
        <KnowledgeBaseCard />
      </div>

      <div id="section-migration">
        <MigrationCard />
      </div>
      </div>
    </div>
  )
}

function LogCleanCard({
  retentionDays,
  onRetentionChange,
  onSave,
  saveBusy,
  saved,
  saveError,
}: {
  retentionDays: number
  onRetentionChange: (v: number) => void
  onSave: () => Promise<void>
  saveBusy: boolean
  saved: boolean
  saveError: string | null
}) {
  const [cleaning, setCleaning] = useState(false)
  const [cleanResult, setCleanResult] = useState<LogCleanResult | null>(null)
  const [cleanError, setCleanError] = useState<string | null>(null)

  const handleClean = async () => {
    setCleaning(true)
    setCleanResult(null)
    setCleanError(null)
    try {
      const result = await api.cleanLogs(retentionDays > 0 ? retentionDays : undefined)
      setCleanResult(result)
    } catch (e) {
      setCleanError(String(e))
    } finally {
      setCleaning(false)
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">日志清理</CardTitle>
        <CardDescription>
          定期删除已结束任务（completed / failed）的实时日志文件，释放磁盘空间。
          保留天数设为 0 表示不自动清理；也可随时点「立即清理」手动执行。
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-5">
        <div className="space-y-1.5">
          <Label htmlFor="log-retention">自动清理保留天数</Label>
          <Input
            id="log-retention"
            type="number"
            min={0}
            value={retentionDays}
            onChange={(e) => onRetentionChange(Number(e.target.value))}
          />
          <p className="text-xs text-muted-foreground">
            0 = 不自动清理；设置后每 6 小时检查一次，删除修改时间超出保留期的终态任务日志。
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <Button onClick={() => void onSave()} disabled={saveBusy} size="sm">
            {saveBusy ? '保存中…' : '保存设置'}
          </Button>
          {saved && <span className="text-sm text-green-400">已保存 ✓</span>}
          {saveError && <span className="text-sm text-destructive">{saveError}</span>}
        </div>

        <Separator />

        <div className="space-y-3">
          <p className="text-sm font-medium">手动清理</p>
          <p className="text-xs text-muted-foreground">
            立即清理所有已结束任务的日志文件（以上方保留天数为基准；保留天数为 0 时视为清理全部终态日志）。
          </p>
          <Button
            variant="outline"
            onClick={() => void handleClean()}
            disabled={cleaning}
          >
            {cleaning ? '清理中…' : '立即清理'}
          </Button>

          {cleanResult && !cleanResult.skipped && (
            <div className="rounded-md border border-border bg-muted/30 px-3 py-2 text-sm space-y-1">
              <p className="font-medium text-green-400">清理完成</p>
              <p className="text-xs text-muted-foreground">
                删除文件：{cleanResult.deleted_count} 个 &nbsp;·&nbsp;
                释放空间：{cleanResult.freed_mb} MB
              </p>
              {cleanResult.cutoff && (
                <p className="text-xs text-muted-foreground">
                  截止时间：{new Date(cleanResult.cutoff).toLocaleString('zh-CN')}
                </p>
              )}
            </div>
          )}

          {cleanResult?.skipped && (
            <p className="text-sm text-muted-foreground">
              已跳过：{cleanResult.reason}
            </p>
          )}

          {cleanError && <p className="text-sm text-destructive">{cleanError}</p>}
        </div>
      </CardContent>
    </Card>
  )
}


function ImageCleanCard({
  mode,
  pruneBuildCache,
  intervalHours,
  removeStopped: autoRemoveStopped,
  maxGb,
  pruneVolumes,
  onModeChange,
  onBuildCacheChange,
  onIntervalChange,
  onRemoveStoppedChange,
  onMaxGbChange,
  onPruneVolumesChange,
  onSave,
  saveBusy,
  saved,
  saveError,
}: {
  mode: 'off' | 'dangling' | 'unused'
  pruneBuildCache: boolean
  intervalHours: number
  removeStopped: boolean
  maxGb: number
  pruneVolumes: boolean
  onModeChange: (v: 'off' | 'dangling' | 'unused') => void
  onBuildCacheChange: (v: boolean) => void
  onIntervalChange: (v: number) => void
  onRemoveStoppedChange: (v: boolean) => void
  onMaxGbChange: (v: number) => void
  onPruneVolumesChange: (v: boolean) => void
  onSave: () => Promise<void>
  saveBusy: boolean
  saved: boolean
  saveError: string | null
}) {
  const [cleaning, setCleaning] = useState(false)
  const [cleanResult, setCleanResult] = useState<DockerImagePruneResult | null>(null)
  const [cleanError, setCleanError] = useState<string | null>(null)

  const handleClean = async () => {
    setCleaning(true)
    setCleanResult(null)
    setCleanError(null)
    try {
      // 与上方自动清理设置一致；mode=off 时手动仍按 unused 执行（同后端兜底）
      const result = await api.pruneDockerImages({
        mode: mode === 'off' ? 'unused' : mode,
        prune_build_cache: pruneBuildCache,
        remove_stopped: autoRemoveStopped,
        max_gb: maxGb,
        prune_volumes: pruneVolumes,
      })
      setCleanResult(result)
    } catch (e) {
      setCleanError(String(e))
    } finally {
      setCleaning(false)
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">镜像清理</CardTitle>
        <CardDescription>
          定期回收 Docker 未使用镜像、构建缓存与 Volume。靶场镜像体积大时建议用「全部未使用镜像」，
          并视情况勾选删除已停止容器；仅清悬空镜像通常不够。
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-5">
        <div className="grid gap-4 sm:grid-cols-2">
          <div className="space-y-1.5">
            <Label htmlFor="image-prune-mode">清理模式</Label>
            <Select
              value={mode}
              onValueChange={(value) => {
                if (value == null) return
                onModeChange(value as 'off' | 'dangling' | 'unused')
              }}
            >
              <SelectTrigger id="image-prune-mode" className="w-full">
                <SelectValue>
                  {mode === 'off'
                    ? '关闭'
                    : mode === 'dangling'
                      ? '仅悬空镜像'
                      : '全部未使用镜像（推荐）'}
                </SelectValue>
              </SelectTrigger>
              <SelectContent alignItemWithTrigger={false} align="start" className="w-(--anchor-width)">
                <SelectItem value="off">关闭</SelectItem>
                <SelectItem value="dangling">仅悬空镜像</SelectItem>
                <SelectItem value="unused">全部未使用镜像（推荐）</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="image-prune-interval">清理周期（小时）</Label>
            <Input
              id="image-prune-interval"
              type="number"
              min={1}
              max={720}
              value={intervalHours}
              onChange={(e) => onIntervalChange(Number(e.target.value))}
              disabled={mode === 'off'}
            />
            <p className="text-xs text-muted-foreground">
              1–720；保存后按新周期生效（默认 24）。设为关闭则不自动清理。
            </p>
          </div>
        </div>

        <p className="text-xs text-muted-foreground -mt-2">
          「未使用」不会删除仍被容器（含已停止）引用的镜像；需要释放靶场镜像时请勾选下方删除已停容器。
          自动模式结束后仍会额外轻量清理悬空镜像。
        </p>

        <div className="space-y-1.5">
          <Label htmlFor="image-prune-max-gb">仅清理小于（GB）</Label>
          <Input
            id="image-prune-max-gb"
            type="number"
            min={0}
            max={500}
            step={0.1}
            value={maxGb}
            onChange={(e) => onMaxGbChange(Number(e.target.value))}
            disabled={mode === 'off'}
          />
          <p className="text-xs text-muted-foreground">
            0 = 不限制体积。设为例如 2 时只删小于 2GB 的未使用镜像，保留大体积靶场镜像（重新拉取较慢）。
          </p>
        </div>

        <div className="space-y-2">
          <label className="flex items-center gap-2 text-sm cursor-pointer">
            <Checkbox
              checked={pruneBuildCache}
              onCheckedChange={(v) => onBuildCacheChange(v === true)}
              disabled={mode === 'off'}
            />
            一并清理构建缓存
          </label>
          <label className="flex items-center gap-2 text-sm cursor-pointer">
            <Checkbox
              checked={autoRemoveStopped}
              onCheckedChange={(v) => onRemoveStoppedChange(v === true)}
              disabled={mode === 'off'}
            />
            先删除已停止的靶场容器（便于回收镜像；运行中不受影响）
          </label>
          <label className="flex items-center gap-2 text-sm cursor-pointer">
            <Checkbox
              checked={pruneVolumes}
              onCheckedChange={(v) => onPruneVolumesChange(v === true)}
              disabled={mode === 'off'}
            />
            一并清理未使用的 Volume（仍被容器挂载的不会删；建议配合「删除已停容器」）
          </label>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <Button onClick={() => void onSave()} disabled={saveBusy} size="sm">
            {saveBusy ? '保存中…' : '保存设置'}
          </Button>
          {saved && <span className="text-sm text-green-400">已保存 ✓</span>}
          {saveError && <span className="text-sm text-destructive">{saveError}</span>}
        </div>

        <Separator />

        <div className="space-y-3">
          <p className="text-sm font-medium">手动清理</p>
          <p className="text-xs text-muted-foreground">
            立即按上方设置执行一次清理（模式 / 体积上限 / 构建缓存 / Volume / 已停容器）；模式为「关闭」时按「全部未使用镜像」执行。
            未保存的修改也会生效于本次手动清理。
          </p>
          <Button
            variant="outline"
            onClick={() => void handleClean()}
            disabled={cleaning}
          >
            {cleaning ? '清理中…' : '立即清理'}
          </Button>

          {cleanResult && !cleanResult.skipped && (
            <div className="rounded-md border border-border bg-muted/30 px-3 py-2 text-sm space-y-1">
              <p className="font-medium text-green-400">清理完成</p>
              <p className="text-xs text-muted-foreground">
                镜像：{cleanResult.images_deleted} 个 &nbsp;·&nbsp;
                构建缓存条目：{cleanResult.build_cache_deleted} &nbsp;·&nbsp;
                Volume：{cleanResult.volumes_deleted ?? 0} &nbsp;·&nbsp;
                已停容器：{cleanResult.containers_removed} &nbsp;·&nbsp;
                释放：{cleanResult.freed_mb} MB
                {cleanResult.max_gb > 0 ? ` · 体积上限 ${cleanResult.max_gb} GB` : ''}
              </p>
              {cleanResult.before && cleanResult.after && (
                <p className="text-xs text-muted-foreground">
                  镜像总量：{cleanResult.before.total_gb} GB → {cleanResult.after.total_gb} GB
                  （{cleanResult.after.image_count} 个镜像，悬空 {cleanResult.after.dangling_count}）
                </p>
              )}
              {cleanResult.errors.length > 0 && (
                <p className="text-xs text-amber-400">
                  部分错误：{cleanResult.errors.join('；')}
                </p>
              )}
            </div>
          )}

          {cleanResult?.skipped && (
            <p className="text-sm text-muted-foreground">
              已跳过：{cleanResult.reason}
            </p>
          )}

          {cleanError && <p className="text-sm text-destructive">{cleanError}</p>}
        </div>
      </CardContent>
    </Card>
  )
}


function KnowledgeBaseCard() {
  const [importing, setImporting] = useState(false)
  const [syncing, setSyncing] = useState(false)
  const [replace, setReplace] = useState(false)
  const [msg, setMsg] = useState<string | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [detail, setDetail] = useState<KbImportResult | null>(null)
  const fileRef = useRef<HTMLInputElement>(null)

  const applyResult = (result: KbImportResult) => {
    setDetail(result)
    setMsg(result.message)
    if (result.errors.length > 0) {
      setErr(result.errors.slice(0, 5).join('；'))
    }
  }

  const handleImport = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    setImporting(true)
    setMsg(null)
    setErr(null)
    setDetail(null)
    try {
      const result = await api.importKbZip(file, replace)
      applyResult(result)
    } catch (e) {
      setErr(String(e))
    } finally {
      setImporting(false)
      if (fileRef.current) fileRef.current.value = ''
    }
  }

  const handleSync = async () => {
    setSyncing(true)
    setMsg(null)
    setErr(null)
    setDetail(null)
    try {
      const result = await api.syncRepoKb(replace)
      applyResult(result)
    } catch (e) {
      setErr(String(e))
    } finally {
      setSyncing(false)
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>知识库导入 / 同步</CardTitle>
        <CardDescription>
          与整库迁移不同：仅合并可提交的{' '}
          <code className="text-xs">{'kb/{slug}/'}</code>{' '}
          条目（默认含 report / PoC / Nuclei；导出时可另选 Exp、docker 靶场与闭源 docs）。导出请在漏洞列表使用「导出知识库」。
          未包含 docker 的 zip 导入后可跑 PoC / Nuclei，但无法一键启动靶场；未包含的 docker / exp / docs 不会覆盖本机已有文件。
          首次空库启动时，若仓库根存在{' '}
          <code className="text-xs">autopoc-kb-completed.zip</code>{' '}
          会自动导入一次。社区贡献请用{' '}
          <code className="text-xs">scripts/kb/merge-kb</code>{' '}
          合并进该种子 zip 后提 PR。
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-5">
        <div className="flex items-center gap-2">
          <Checkbox
            id="kb-replace"
            checked={replace}
            onCheckedChange={(v) => setReplace(!!v)}
          />
          <Label htmlFor="kb-replace" className="text-sm cursor-pointer">
            覆盖已存在同 identifier 的 completed 条目（默认跳过）
          </Label>
        </div>

        <div className="space-y-2">
          <p className="text-sm font-medium">导入 zip</p>
          <p className="text-xs text-muted-foreground">
            上传社区贡献或本机导出的知识库包（根目录为 kb/ 或直接多条 slug 目录）。
          </p>
          <Button
            variant="outline"
            onClick={() => fileRef.current?.click()}
            disabled={importing}
          >
            {importing ? '导入中…' : '选择 zip 并导入'}
          </Button>
          <input
            ref={fileRef}
            type="file"
            accept=".zip"
            className="hidden"
            onChange={(e) => void handleImport(e)}
          />
        </div>

        <Separator />

        <div className="space-y-2">
          <p className="text-sm font-medium">同步仓库 kb/</p>
          <p className="text-xs text-muted-foreground">
            扫描本仓库根目录的 kb/，按 identifier 补缺导入（启动时也会自动补缺一次）。
          </p>
          <Button onClick={() => void handleSync()} disabled={syncing}>
            {syncing ? '同步中…' : '立即同步仓库 kb/'}
          </Button>
        </div>

        {msg && <p className="text-sm text-green-500">{msg}</p>}
        {err && <p className="text-sm text-destructive">{err}</p>}
        {detail && detail.warnings.length > 0 && (
          <p className="text-xs text-muted-foreground break-all">
            警告：{detail.warnings.slice(0, 8).join('；')}
            {detail.warnings.length > 8 ? '…' : ''}
          </p>
        )}
      </CardContent>
    </Card>
  )
}

function MigrationCard() {
  const [exporting, setExporting] = useState(false)
  const [importing, setImporting] = useState(false)
  const [merge, setMerge] = useState(true)
  const [msg, setMsg] = useState<string | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const fileRef = useRef<HTMLInputElement>(null)

  const handleExport = async () => {
    setExporting(true)
    setMsg(null)
    setErr(null)
    try {
      const blob = await api.exportData()
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `autopoc-export-${new Date().toISOString().slice(0, 10)}.tar.gz`
      a.click()
      URL.revokeObjectURL(url)
      setMsg('导出成功，文件已下载')
    } catch (e) {
      setErr(String(e))
    } finally {
      setExporting(false)
    }
  }

  const handleImport = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    const name = file.name.toLowerCase()
    if (!name.endsWith('.tar.gz') && !name.endsWith('.tgz')) {
      setMsg(null)
      setErr('请选择 .tar.gz 或 .tgz 格式的导出文件')
      if (fileRef.current) fileRef.current.value = ''
      return
    }
    setImporting(true)
    setMsg(null)
    setErr(null)
    try {
      const result = await api.importData(file, merge)
      setMsg(
        `${result.message}（任务目录：${result.jobs_copied} 个，数据库：${result.db_merged ? '已合并' : '未处理'}）`,
      )
    } catch (e) {
      setErr(String(e))
    } finally {
      setImporting(false)
      if (fileRef.current) fileRef.current.value = ''
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>跨机器迁移 / 备份</CardTitle>
        <CardDescription>
          将本机所有漏洞数据、产物文件、数据库导出为 tar.gz，再在目标机器上导入还原；也可开启定时自动备份到本地目录。
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-5">
        {/* 导出 */}
        <div className="space-y-2">
          <p className="text-sm font-medium">手动导出</p>
          <p className="text-xs text-muted-foreground">
            打包 data/app.db + data/jobs/ + data/auto/ 为单一压缩包下载。
          </p>
          <Button onClick={() => void handleExport()} disabled={exporting}>
            {exporting ? '打包中…' : '导出 tar.gz'}
          </Button>
        </div>

        <Separator />

        {/* 导入 */}
        <div className="space-y-3">
          <p className="text-sm font-medium">导入数据</p>
          <div className="flex items-center gap-2">
            <Checkbox
              id="merge-mode"
              checked={merge}
              onCheckedChange={(v) => setMerge(!!v)}
            />
            <Label htmlFor="merge-mode" className="text-sm cursor-pointer">
              合并模式（推荐）：保留本机已有数据，追加导入数据；取消则覆盖替换
            </Label>
          </div>
            <p className="text-xs text-muted-foreground">
            ⚠️ 导入后请手动刷新页面。建议先停自动模式 / 跑分，避免导入过程中仍有任务写库；仅停流水线任务不够，后端进程本身会占用数据库。
          </p>
          <div className="flex items-center gap-3">
            <Button
              variant="outline"
              onClick={() => fileRef.current?.click()}
              disabled={importing}
            >
              {importing ? '导入中…' : '选择 tar.gz 文件并导入'}
            </Button>
            <input
              ref={fileRef}
              type="file"
              accept=".gz,.tgz,application/gzip,application/x-gzip,application/x-tar,application/x-gtar,application/x-compressed-tar"
              className="hidden"
              onChange={(e) => void handleImport(e)}
            />
          </div>
        </div>

        {msg && <p className="text-sm text-green-500">{msg}</p>}
        {err && <p className="text-sm text-destructive">{err}</p>}

        <Separator />

        {/* 定时备份 */}
        <ScheduledBackupSection />
      </CardContent>
    </Card>
  )
}

function ScheduledBackupSection() {
  const [status, setStatus] = useState<BackupStatus | null>(null)
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [running, setRunning] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [msg, setMsg] = useState<string | null>(null)

  // 本地编辑态（从 settings 读取后同步，保存时写回 settings）
  const [enabled, setEnabled] = useState(false)
  const [intervalHours, setIntervalHours] = useState(24)
  const [keep, setKeep] = useState(7)
  const [backupDir, setBackupDir] = useState('')

  const refresh = useCallback(async () => {
    try {
      const s = await api.getBackupStatus()
      setStatus(s)
      setEnabled(s.enabled)
      setIntervalHours(s.interval_hours)
      setKeep(s.keep)
      setBackupDir(s.backup_dir)
    } catch (e) {
      setErr(String(e))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { void refresh() }, [refresh])

  const handleSave = async () => {
    setSaving(true)
    setErr(null)
    setMsg(null)
    try {
      await api.updateSettings({
        backup_enabled: enabled,
        backup_interval_hours: intervalHours,
        backup_keep: keep,
        backup_dir: backupDir,
      })
      await refresh()
      setMsg('保存成功')
    } catch (e) {
      setErr(String(e))
    } finally {
      setSaving(false)
    }
  }

  const handleRunNow = async () => {
    setRunning(true)
    setErr(null)
    setMsg(null)
    try {
      const r = await api.runBackupNow()
      setMsg(r.message)
      await refresh()
    } catch (e) {
      setErr(String(e))
    } finally {
      setRunning(false)
    }
  }

  const handleDownload = async (filename: string) => {
    try {
      const blob = await api.downloadBackup(filename)
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = filename
      a.click()
      URL.revokeObjectURL(url)
    } catch (e) {
      setErr(String(e))
    }
  }

  const handleDelete = async (filename: string) => {
    try {
      await api.deleteBackup(filename)
      await refresh()
    } catch (e) {
      setErr(String(e))
    }
  }

  if (loading) return <p className="text-sm text-muted-foreground">加载备份状态…</p>

  const files: BackupFile[] = status?.files ?? []

  return (
    <div className="space-y-4">
      <p className="text-sm font-medium">定时自动备份</p>

      {/* 开关 & 配置 */}
      <div className="grid gap-3 sm:grid-cols-2">
        <div className="sm:col-span-2 flex items-center gap-2">
          <Checkbox
            id="backup-enabled"
            checked={enabled}
            onCheckedChange={(v) => setEnabled(!!v)}
          />
          <Label htmlFor="backup-enabled" className="text-sm cursor-pointer">
            启用定时备份
          </Label>
        </div>

        <div className="space-y-1.5">
          <Label htmlFor="backup-interval">备份间隔（小时）</Label>
          <Input
            id="backup-interval"
            type="number"
            min={1}
            value={intervalHours}
            onChange={(e) => setIntervalHours(Number(e.target.value))}
          />
          <p className="text-xs text-muted-foreground">最小 1 小时，默认 24 小时</p>
        </div>

        <div className="space-y-1.5">
          <Label htmlFor="backup-keep">保留份数</Label>
          <Input
            id="backup-keep"
            type="number"
            min={1}
            value={keep}
            onChange={(e) => setKeep(Number(e.target.value))}
          />
          <p className="text-xs text-muted-foreground">超出后自动删除最旧的备份</p>
        </div>

        <div className="space-y-1.5 sm:col-span-2">
          <Label htmlFor="backup-dir">备份目录（绝对路径，留空用 data/backups/）</Label>
          <Input
            id="backup-dir"
            placeholder="/path/to/backups"
            value={backupDir}
            onChange={(e) => setBackupDir(e.target.value)}
          />
        </div>
      </div>

      {/* 调度状态 */}
      {status && (
        <div className="rounded-md border border-border bg-muted/30 px-3 py-2 text-xs space-y-1 text-muted-foreground">
          <div>状态：{status.enabled ? <span className="text-green-400">运行中</span> : '已停止'}</div>
          {status.next_run_at && (
            <div>下次备份：{new Date(status.next_run_at).toLocaleString('zh-CN')}</div>
          )}
          {status.last_backup_at && (
            <div>上次备份：{new Date(status.last_backup_at).toLocaleString('zh-CN')} — {status.last_backup_file}</div>
          )}
          {status.last_error && (
            <div className="text-destructive">上次错误：{status.last_error}</div>
          )}
        </div>
      )}

      <div className="flex flex-wrap gap-2">
        <Button onClick={() => void handleSave()} disabled={saving}>
          {saving ? '保存中…' : '保存配置'}
        </Button>
        <Button variant="outline" onClick={() => void handleRunNow()} disabled={running}>
          {running ? '备份中…' : '立即备份一次'}
        </Button>
        <Button variant="ghost" size="sm" onClick={() => void refresh()}>刷新</Button>
      </div>

      {msg && <p className="text-sm text-green-500">{msg}</p>}
      {err && <p className="text-sm text-destructive">{err}</p>}

      {/* 备份文件列表 */}
      {files.length > 0 && (
        <div className="space-y-2">
          <p className="text-xs font-medium text-muted-foreground">本地备份文件（{files.length} 份）</p>
          <div className="rounded-md border border-border divide-y divide-border">
            {files.map((f) => (
              <div key={f.filename} className="flex items-center justify-between px-3 py-2 text-xs">
                <div className="space-y-0.5 min-w-0">
                  <p className="font-mono truncate">{f.filename}</p>
                  <p className="text-muted-foreground">
                    {f.size_mb} MB · {new Date(f.created_at).toLocaleString('zh-CN')}
                  </p>
                </div>
                <div className="flex gap-1 ml-3 shrink-0">
                  <Button size="sm" variant="outline" onClick={() => void handleDownload(f.filename)}>
                    下载
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    className="text-destructive hover:text-destructive"
                    onClick={() => void handleDelete(f.filename)}
                  >
                    删除
                  </Button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
