export type JobMode = 'crawler' | 'natural_language' | 'closed_source' // crawler 仅历史任务

export type DockerEnv = {
  id: number
  vulnerability_id: number
  image: string | null
  container_id: string | null
  container_name: string | null
  status: string
  host_port: number | null
  container_port: number | null
  jdwp_host_port: number | null
  jdwp_container_port: number | null
  inspect_host_port: number | null
  inspect_container_port: number | null
  debugpy_host_port: number | null
  debugpy_container_port: number | null
  xdebug_client_port: number | null
  runtime: string | null
  target_url: string | null
  memory_limit: string | null
  cpu_limit: number | null
  compose_or_run_notes: string | null
}

export type DockerContainer = {
  id: string
  short_id: string
  name: string
  status: string
  image: string
  ports: string[]
  labels: Record<string, string>
  vuln_identifier: string | null
  vulnerability_id: number | null
  created: string | null
}

export type DockerStopItem = {
  id: string
  status: string
  error: string | null
}

export type DockerStopBatch = {
  results: DockerStopItem[]
}

export type Artifact = {
  id: number
  vulnerability_id: number
  report_path: string | null
  poc_path: string | null
  nuclei_path: string | null
  exp_path: string | null
  reproduction_result: string
  nuclei_result: string | null
  nuclei_output: string | null
  notes: string | null
}

export type PhaseRun = {
  id: number
  job_id: number | null
  vulnerability_id: number | null
  phase: string
  status: string
  codex_session: string | null
  log_path: string | null
  exit_code: number | null
  error: string | null
  tokens_input?: number | null
  tokens_output?: number | null
  tokens_cached?: number | null
  tokens_total?: number | null
  tokens_observer_input?: number | null
  tokens_observer_output?: number | null
  tokens_observer_cached?: number | null
  tokens_observer_total?: number | null
  started_at: string | null
  finished_at: string | null
}

export type Vulnerability = {
  id: number
  job_id: number
  identifier: string
  title: string
  summary: string | null
  component: string | null
  vuln_type: string | null
  severity: string | null
  source_url: string | null
  affected_versions: string | null
  aliases?: string[]
  status: string
  error: string | null
  review_rounds?: number
  review_forced_pass?: boolean
  created_at: string
  updated_at: string
  docker_env: DockerEnv | null
  artifact: Artifact | null
  phase_runs: PhaseRun[]
  docker_session?: string | null
  poc_session?: string | null
  job_mode?: string | null
}

/** 漏洞侧栏 / 自动模式列表用的轻量摘要 */
export type VulnerabilityListItem = {
  id: number
  job_id: number
  identifier: string
  title: string
  summary?: string | null
  component: string | null
  vuln_type: string | null
  severity: string | null
  aliases?: string[]
  status: string
  updated_at: string
  target_url: string | null
  runtime?: string | null
  job_mode?: string | null
  review_forced_pass?: boolean
}

export type AutoCompletedEntry = {
  docker: boolean
  poc: boolean
  /** ISO 完成时间；旧记录可能缺失 */
  at?: string | null
}

export type AutoCompletedItem = {
  identifier: string
  docker: boolean
  poc: boolean
  at: string | null
}

export type AutoCompletedList = {
  total: number
  offset: number
  limit: number
  docker_done: number
  poc_done: number
  items: AutoCompletedItem[]
}

export type AutoSummary = {
  running?: boolean
  stopped?: boolean
  stopping?: boolean
  current?: string | null
  /** 本轮勾选的严重度（critical / high / medium / low） */
  severities?: string[]
  produce_enten?: boolean
  custom_names?: string[]
  /** 最近完成记录预览（状态接口仅返回最多 10 条） */
  completed?: Record<string, AutoCompletedEntry>
  completed_total?: number
  docker_done?: number
  poc_done?: number
}

export type CustomArtifact = {
  name: string
  version: number
  ext: string
  prompt: string
  format_docs: { title: string; body: string }[]
}

export type AutoStatus = {
  running: boolean
  stopping?: boolean
  summary: AutoSummary | null
}

export type Job = {
  id: number
  component: string
  mode: JobMode | string
  input_text: string | null
  target_url?: string | null
  status: string
  error: string | null
  created_at: string
  updated_at: string
  vulnerabilities: Vulnerability[]
  phase_runs: PhaseRun[]
  discover_session?: string | null
  docs?: string[]
}

export type JobListItem = {
  id: number
  component: string
  mode: JobMode | string
  input_text: string | null
  target_url?: string | null
  status: string
  error: string | null
  created_at: string
  updated_at: string
  vuln_count: number
}

export type HostStats = {
  cpu_percent: number
  memory_percent: number
  memory_used_gb: number
  memory_total_gb: number
  docker_containers_running: number
  docker_containers_total: number
  disk_percent: number
}

export type TokenDailyPoint = {
  date: string
  avg_docker: number | null
  avg_poc: number | null
  avg_review: number | null
  avg_tools_builder?: number | null
  avg_observer: number | null
  avg_total: number | null
  avg_input?: number | null
  avg_output?: number | null
  avg_cached?: number | null
  avg_docker_input?: number | null
  avg_docker_output?: number | null
  avg_docker_cached?: number | null
  avg_poc_input?: number | null
  avg_poc_output?: number | null
  avg_poc_cached?: number | null
  avg_review_input?: number | null
  avg_review_output?: number | null
  avg_review_cached?: number | null
  avg_tools_builder_input?: number | null
  avg_tools_builder_output?: number | null
  avg_tools_builder_cached?: number | null
  avg_observer_input?: number | null
  avg_observer_output?: number | null
  avg_observer_cached?: number | null
  /** 0–100；无 cached 落库时为 null */
  cache_hit_rate?: number | null
  n_docker: number
  n_poc: number
  n_review: number
  n_tools_builder?: number
  n_observer: number
  n_total: number
}

export type ModelPrice = {
  model: string
  input: number
  output: number
  cached: number
}

export type ModelPriceCatalog = {
  currency: string
  unit: string
  path: string
  models: ModelPrice[]
  role_models: Partial<Record<'worker' | 'reviewer' | 'observer' | 'tools_builder', string>>
  error?: string | null
}

export type TokenDaily = {
  days: number
  series: TokenDailyPoint[]
}

export type LlmProvider = {
  id: string
  name: string
  base_url: string
  wire_api: 'responses' | 'chat'
  env_key: string
  api_key_set: boolean
  /** 仅前端草稿：undefined=未改动（保存时传 null 保留）；''=清除；非空=写入 */
  api_key?: string | null
}

export type LlmRoleAssignment = {
  provider_id: string
  model: string
  reasoning_effort: string
}

export type AppSettings = {
  max_concurrent_vuln_phases: number
  default_container_memory: string
  default_container_cpus: number
  max_containers: number
  kb_mcp_host: string
  kb_mcp_port: number
  kb_mcp_token: string
  poc_proxy_enabled: boolean
  log_retention_days: number
  docker_image_prune_mode: 'off' | 'dangling' | 'unused'
  docker_image_prune_build_cache: boolean
  docker_image_prune_interval_hours: number
  docker_image_prune_remove_stopped: boolean
  docker_image_prune_max_gb: number
  docker_image_prune_volumes: boolean
  backup_enabled: boolean
  backup_interval_hours: number
  backup_keep: number
  backup_dir: string
  poc_observer_enabled: boolean
  poc_observer_window_turns: number
  poc_observer_max_interrupts: number
  poc_observer_cooldown_turns: number
  reviewer_enabled: boolean
  review_max_rejects: number
  docker_memory_enabled: boolean
  docker_memory_top_k: number
  poc_memory_enabled: boolean
  metrics_cohort: string
  tools_builder_enabled: boolean
  llm_providers: LlmProvider[]
  llm_roles: Record<'worker' | 'reviewer' | 'observer' | 'tools_builder', LlmRoleAssignment>
}

export type ToolCatalogItem = {
  name: string
  provenance: 'manual' | 'ai' | string
  summary: string
  path: string
  entry: string
  tags: string[]
  version?: number | null
  invoke_count?: number | null
  last_invoked_at?: string | null
  updated_at?: string | null
}

export type ToolsCatalog = {
  tools: ToolCatalogItem[]
  ai_tools_root: string
  manual_tools_root: string
}

export type BackupFile = {
  filename: string
  size_mb: number
  created_at: string
}

export type BackupStatus = {
  enabled: boolean
  interval_hours: number
  keep: number
  backup_dir: string
  next_run_at: string | null
  last_backup_at: string | null
  last_backup_file: string | null
  last_error: string | null
  files: BackupFile[]
}

export type KbImportResult = {
  ok: boolean
  replace: boolean
  imported: number
  skipped: number
  failed: number
  warnings: string[]
  errors: string[]
  message: string
}

/** 知识库导出可选部分。core（report / poc / nuclei）始终包含。 */
export type KbExportParts = {
  docker: boolean
  exp: boolean
  docs: boolean
}

/** 界面默认不导出 docker（体积可能达数百 MB）；API 缺省仍为全开以兼容旧调用。 */
export const DEFAULT_KB_EXPORT_PARTS: KbExportParts = {
  docker: false,
  exp: true,
  docs: true,
}

export function kbExportQuery(parts: KbExportParts): string {
  const q = new URLSearchParams({
    docker: parts.docker ? 'true' : 'false',
    exp: parts.exp ? 'true' : 'false',
    docs: parts.docs ? 'true' : 'false',
  })
  return q.toString()
}

export type BenchmarkSwitches = {
  docker_memory: boolean
  poc_memory: boolean
  reviewer: boolean
  observer: boolean
}

export type BenchmarkSuite = {
  id: string
  name: string
  type?: string
  vuln_ids: number[]
  notes?: string | null
  created_at?: string | null
  updated_at?: string | null
  messages?: string[]
}

export type BenchmarkQueueItem = {
  id?: string | null
  suite_id: string
  label?: string | null
  switches: BenchmarkSwitches
}

export type BenchmarkStatus = {
  running: boolean
  stopping: boolean
  paused?: boolean
  active: Record<string, unknown> | null
}

export type BenchmarkValidateResult = {
  ok: boolean
  messages: string[]
  groups: Record<string, number[]>
}

export type BenchmarkTokenIO = {
  input?: number
  output?: number
  cached?: number
  total?: number
}

export type BenchmarkTokensDetail = {
  total?: BenchmarkTokenIO
  roles?: {
    worker?: BenchmarkTokenIO
    reviewer?: BenchmarkTokenIO
    observer?: BenchmarkTokenIO
    tools_builder?: BenchmarkTokenIO
  }
  phases?: {
    docker?: BenchmarkTokenIO
    poc?: BenchmarkTokenIO
    review?: BenchmarkTokenIO
    tools_builder?: BenchmarkTokenIO
    observer?: BenchmarkTokenIO
  }
}

export type BenchmarkFailureByVuln = {
  clone_id?: number
  source_id?: number
  identifier?: string
  component?: string
  status?: string
  success?: boolean
  failure_reasons?: string[]
}

export type BenchmarkRunSummary = {
  run_id: string
  suite_id?: string
  suite_type?: string
  suite_name?: string
  label?: string
  switches?: BenchmarkSwitches
  /** 同一次队列/单次启动共用；用于结果页合并对比 */
  batch_id?: string | null
  queue_index?: number
  queue_total?: number
  mode?: string
  status?: string
  started_at?: string
  finished_at?: string
  totals?: {
    vuln_count?: number
    success_count?: number
    fail_count?: number
    success_rate?: number
    duration_total_s?: number
    duration_avg_s?: number
    tokens_total?: number
    tokens_avg?: number
    tokens_detail?: BenchmarkTokensDetail
    failure_counts?: Record<string, number>
    failures_by_vuln?: BenchmarkFailureByVuln[]
  }
  vulns?: Array<Record<string, unknown>>
  results?: Array<Record<string, unknown>>
  manifest?: Record<string, unknown>
  error?: string
}

export type LogCleanResult = {
  deleted_count: number
  freed_bytes: number
  freed_mb: number
  retention_days: number
  cutoff: string | null
  skipped: boolean
  reason: string | null
}

export type DockerImageUsage = {
  image_count: number
  dangling_count: number
  total_bytes: number
  total_mb: number
  total_gb: number
}

export type DockerImagePruneResult = {
  mode: string
  skipped: boolean
  reason: string | null
  images_deleted: number
  containers_removed: number
  build_cache_deleted: number
  volumes_deleted: number
  freed_bytes: number
  freed_mb: number
  max_gb: number
  before: DockerImageUsage | null
  after: DockerImageUsage | null
  errors: string[]
}

export type PocProxy = {
  id: number
  name: string
  url: string
  enabled: boolean
  created_at: string | null
}

export type PocProxyBatchResult = {
  created: PocProxy[]
  errors: { line: number; message: string }[]
}

export type KbMcpStatus = {
  running: boolean
  host: string
  port: number
  url: string
  auth_enabled: boolean
  pid: number | null
  error: string | null
  started_at: number | null
}

export type JobLogChunk = {
  offset: number
  text: string
}

export type LogEvent = {
  type?: string
  ts?: string
  kind: string
  text?: string
  source?: string
  command?: string
  output?: string
  exit_code?: number | null
  thread_id?: string
  input?: number
  total?: number
  seq?: string
  phase?: string
  phase_label?: string
}

export type EventsChunk = {
  offset: number
  events: LogEvent[]
}

export type PocArgMeta = {
  name: string
  flags: string[]
  positional: boolean
  required: boolean
  arg_type: 'str' | 'int' | 'float' | 'bool'
  default: unknown
  help: string | null
  choices: string[] | null
}

export type PocScriptMeta = {
  path: string
  description: string | null
  args: PocArgMeta[]
  parse_ok: boolean
}

export type PocRunMeta = {
  scripts: PocScriptMeta[]
  target_url: string | null
  docker_status: string | null
  suggested: Record<string, string>
}

export type PocRunResult = {
  script: string
  command: string[]
  stdout: string
  stderr: string
  exit_code: number | null
  duration_ms: number
  timed_out: boolean
}

export type PocRunStreamEvent =
  | { type: 'start'; script: string; command: string[] }
  | { type: 'stdout'; text: string }
  | { type: 'stderr'; text: string }
  | {
      type: 'done'
      script: string
      command: string[]
      exit_code: number | null
      duration_ms: number
      timed_out: boolean
    }
  | { type: 'error'; message: string }

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json', ...(init?.headers || {}) },
    ...init,
  })
  if (!res.ok) {
    const text = await res.text()
    // 尝试解析 FastAPI 的 {"detail": "..."} 格式
    try {
      const json = JSON.parse(text)
      if (json?.detail) throw new Error(String(json.detail))
    } catch (e) {
      if (e instanceof Error && e.message !== text) throw e
    }
    throw new Error(text || res.statusText)
  }
  if (res.status === 204) return undefined as T
  return res.json()
}

export const api = {
  listJobs: () => request<JobListItem[]>('/api/jobs'),
  createJob: (input: string) =>
    request<Job>('/api/jobs', {
      method: 'POST',
      body: JSON.stringify({ input }),
    }),
  createClosedSourceJob: async (params: {
    targetUrl: string
    input?: string
    component?: string
    files: File[]
  }) => {
    const fd = new FormData()
    fd.append('target_url', params.targetUrl)
    if (params.input?.trim()) fd.append('input', params.input.trim())
    if (params.component?.trim()) fd.append('component', params.component.trim())
    for (const f of params.files) fd.append('files', f)
    const res = await fetch('/api/jobs/closed-source', { method: 'POST', body: fd })
    if (!res.ok) {
      const text = await res.text()
      try {
        const json = JSON.parse(text)
        if (json?.detail) throw new Error(String(json.detail))
      } catch (e) {
        if (e instanceof Error && e.message !== text) throw e
      }
      throw new Error(text || res.statusText)
    }
    return res.json() as Promise<Job>
  },
  getJob: (id: number) => request<Job>(`/api/jobs/${id}`),
  getJobDocs: (id: number) => request<{ files: string[] }>(`/api/jobs/${id}/docs`),
  getJobLog: (id: number, offset = 0) =>
    request<JobLogChunk>(`/api/jobs/${id}/log?offset=${offset}`),
  getJobEvents: (id: number, offset = 0) =>
    request<EventsChunk>(`/api/jobs/${id}/events?offset=${offset}`),
  rerunJob: (id: number, phase: string, resume?: boolean | null, instruction?: string | null) =>
    request<Job>(`/api/jobs/${id}/rerun`, {
      method: 'POST',
      body: JSON.stringify({
        phase,
        resume: resume ?? null,
        instruction: instruction?.trim() || null,
      }),
    }),
  getAutoStatus: () => request<AutoStatus>('/api/auto'),
  startAuto: (
    severities?: string[],
    opts?: { produce_enten?: boolean; custom_names?: string[] },
  ) =>
    request<AutoStatus>('/api/auto/start', {
      method: 'POST',
      body: JSON.stringify({
        severities: severities ?? ['critical', 'high', 'medium'],
        produce_enten: Boolean(opts?.produce_enten),
        custom_names: opts?.custom_names ?? [],
      }),
    }),
  stopAuto: () => request<AutoStatus>('/api/auto/stop', { method: 'POST' }),
  getAutoEvents: (offset = 0) =>
    request<EventsChunk>(`/api/auto/events?offset=${offset}`),
  listAutoCompleted: (offset = 0, limit = 10) =>
    request<AutoCompletedList>(`/api/auto/completed?offset=${offset}&limit=${limit}`),
  listTools: () => request<ToolsCatalog>('/api/tools'),
  runToolsBuilder: (vulnId: number) =>
    request<Vulnerability>(`/api/vulns/${vulnId}/tools-builder`, { method: 'POST' }),

  listBenchmarkSuites: () => request<BenchmarkSuite[]>('/api/benchmark/suites'),
  createBenchmarkSuite: (body: {
    name: string
    vuln_ids: number[]
    notes?: string | null
  }) =>
    request<BenchmarkSuite>('/api/benchmark/suites', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  updateBenchmarkSuite: (
    id: string,
    body: Partial<{ name: string; vuln_ids: number[]; notes: string | null }>,
  ) =>
    request<BenchmarkSuite>(`/api/benchmark/suites/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    }),
  deleteBenchmarkSuite: (id: string) =>
    request<{ ok: boolean }>(
      `/api/benchmark/suites/${encodeURIComponent(id)}`,
      { method: 'DELETE' },
    ),
  validateBenchmarkSuite: (body: {
    name: string
    vuln_ids: number[]
  }) =>
    request<BenchmarkValidateResult>('/api/benchmark/validate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  getBenchmarkQueue: () => request<{ items: BenchmarkQueueItem[] }>('/api/benchmark/queue'),
  putBenchmarkQueue: (items: BenchmarkQueueItem[]) =>
    request<{ items: BenchmarkQueueItem[] }>('/api/benchmark/queue', {
      method: 'PUT',
      body: JSON.stringify({ items }),
    }),
  startBenchmark: (body: {
    suite_id: string
    switches: BenchmarkSwitches
    label?: string | null
    start_auto_after?: boolean
  }) =>
    request<BenchmarkStatus>('/api/benchmark/start', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  runBenchmarkQueue: (from_index = 0, start_auto_after = false) =>
    request<BenchmarkStatus>('/api/benchmark/queue/run', {
      method: 'POST',
      body: JSON.stringify({ from_index, start_auto_after }),
    }),
  stopBenchmark: () => request<BenchmarkStatus>('/api/benchmark/stop', { method: 'POST' }),
  pauseBenchmark: () => request<BenchmarkStatus>('/api/benchmark/pause', { method: 'POST' }),
  resumeBenchmark: () => request<BenchmarkStatus>('/api/benchmark/resume', { method: 'POST' }),
  getBenchmarkStatus: () => request<BenchmarkStatus>('/api/benchmark/status'),
  getBenchmarkEvents: (offset = 0, runId?: string | null) => {
    const q = new URLSearchParams({ offset: String(offset) })
    if (runId) q.set('run_id', runId)
    return request<EventsChunk & { run_id?: string | null }>(
      `/api/benchmark/events?${q.toString()}`,
    )
  },
  listBenchmarkRuns: (limit = 50) =>
    request<BenchmarkRunSummary[]>(`/api/benchmark/runs?limit=${limit}`),
  getBenchmarkRun: (runId: string) =>
    request<BenchmarkRunSummary>(`/api/benchmark/runs/${runId}`),

  listCustomArtifacts: () => request<CustomArtifact[]>('/api/custom-artifacts'),
  validateCustomArtifact: (text: string) =>
    request<{ ok: boolean; template: CustomArtifact | null; error: string | null }>(
      '/api/custom-artifacts/validate',
      { method: 'POST', body: JSON.stringify({ text }) },
    ),
  createCustomArtifact: (text: string) =>
    request<CustomArtifact>('/api/custom-artifacts', {
      method: 'POST',
      body: JSON.stringify({ text }),
    }),
  updateCustomArtifact: (name: string, text: string) =>
    request<CustomArtifact>(`/api/custom-artifacts/${encodeURIComponent(name)}`, {
      method: 'PUT',
      body: JSON.stringify({ text }),
    }),
  deleteCustomArtifact: (name: string) =>
    request<{ ok: boolean; name: string }>(
      `/api/custom-artifacts/${encodeURIComponent(name)}`,
      { method: 'DELETE' },
    ),
  listVulns: (params?: { q?: string }) => {
    const q = params?.q?.trim()
    const qs = q ? `?q=${encodeURIComponent(q)}` : ''
    return request<VulnerabilityListItem[]>(`/api/vulns${qs}`)
  },
  searchVulns: (q: string, limit = 20) =>
    request<VulnerabilityListItem[]>(
      `/api/vulns?q=${encodeURIComponent(q.trim())}`,
    ).then((rows) => rows.slice(0, Math.max(1, Math.min(limit, 50)))),
  getVuln: (id: number) => request<Vulnerability>(`/api/vulns/${id}`),
  patchVulnAliases: (id: number, aliases: string[]) =>
    request<Vulnerability>(`/api/vulns/${id}`, {
      method: 'PATCH',
      body: JSON.stringify({ aliases }),
    }),
  deleteVuln: (id: number) =>
    request<void>(`/api/vulns/${id}`, { method: 'DELETE' }),
  /** 恢复为 discovered：清本漏洞产物/容器/阶段记录，保留组件 Memory */
  resetVuln: (id: number) =>
    request<Vulnerability>(`/api/vulns/${id}/reset`, { method: 'POST' }),
  getVulnLog: (id: number, offset = 0) =>
    request<JobLogChunk>(`/api/vulns/${id}/log?offset=${offset}`),
  getVulnEvents: (id: number, offset = 0) =>
    request<EventsChunk>(`/api/vulns/${id}/events?offset=${offset}`),
  /** 向 Codex 注入消息：运行中打断 resume；空闲则接续最近 session 询问/纠偏 */
  injectVulnMessage: (id: number, text: string) =>
    request<{ ok: boolean; mode: 'inject' | 'resume'; phase?: string | null; message?: string | null }>(
      `/api/vulns/${id}/inject`,
      {
        method: 'POST',
        body: JSON.stringify({ text }),
      },
    ),
  rerunVuln: (id: number, phase: string, resume?: boolean | null, instruction?: string | null) =>
    request<Vulnerability>(`/api/vulns/${id}/rerun`, {
      method: 'POST',
      body: JSON.stringify({
        phase,
        resume: resume ?? null,
        instruction: instruction?.trim() || null,
      }),
    }),
  getArtifact: (id: number, kind: string) =>
    request<{ kind: string; path: string; content?: string; files: { path: string; content: string }[] }>(
      `/api/vulns/${id}/artifacts/${kind}`,
    ),
  getFailureReasons: (id: number) =>
    request<{ items: { phase: string; path: string; content: string }[] }>(
      `/api/vulns/${id}/failure-reasons`,
    ),
  artifactDownloadUrl: (id: number, kind: 'report' | 'poc' | 'nuclei' | 'exp', file?: string) => {
    const qs = file ? `?file=${encodeURIComponent(file)}` : ''
    return `/api/vulns/${id}/artifacts/${kind}/download${qs}`
  },
  vulnPackDownloadUrl: (id: number, parts?: KbExportParts) => {
    const qs = parts ? `?${kbExportQuery(parts)}` : ''
    return `/api/vulns/${id}/download${qs}`
  },
  completedPackDownloadUrl: (parts?: KbExportParts) => {
    const qs = parts ? `?${kbExportQuery(parts)}` : ''
    return `/api/vulns/download/completed${qs}`
  },
  /** 触发浏览器下载 zip（支持 GET / POST） */
  downloadBlob: async (path: string, init?: RequestInit, fallbackName = 'autopoc-artifacts.zip') => {
    const res = await fetch(path, init)
    if (!res.ok) {
      const text = await res.text()
      throw new Error(text || res.statusText)
    }
    const blob = await res.blob()
    const cd = res.headers.get('Content-Disposition') || ''
    const match = /filename="?([^";]+)"?/i.exec(cd)
    const filename = match?.[1] || fallbackName
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = filename
    document.body.appendChild(a)
    a.click()
    a.remove()
    URL.revokeObjectURL(url)
  },
  downloadVulnPack: (id: number, parts: KbExportParts = DEFAULT_KB_EXPORT_PARTS) =>
    api.downloadBlob(api.vulnPackDownloadUrl(id, parts), undefined, `autopoc-kb-${id}.zip`),
  downloadVulnPacks: (ids: number[], parts: KbExportParts = DEFAULT_KB_EXPORT_PARTS) =>
    api.downloadBlob(
      '/api/vulns/download',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ids, ...parts }),
      },
      `autopoc-kb-selected-${ids.length}.zip`,
    ),
  downloadCompletedPacks: (parts: KbExportParts = DEFAULT_KB_EXPORT_PARTS) =>
    api.downloadBlob(api.completedPackDownloadUrl(parts), undefined, 'autopoc-kb-completed.zip'),
  getPhaseLog: async (vulnId: number, phaseRunId: number) => {
    const res = await fetch(`/api/vulns/${vulnId}/phases/${phaseRunId}/log`)
    if (!res.ok) throw new Error(await res.text())
    return res.text()
  },
  getPocRunMeta: (id: number) => request<PocRunMeta>(`/api/vulns/${id}/poc/run/meta`),
  /** SSE 流式执行 PoC；onEvent 每收到一条事件回调一次 */
  runPocStream: async (
    id: number,
    body: { script: string; args?: Record<string, unknown>; extra_args?: string[] },
    onEvent: (ev: PocRunStreamEvent) => void,
    signal?: AbortSignal,
  ) => {
    const res = await fetch(`/api/vulns/${id}/poc/run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'text/event-stream' },
      body: JSON.stringify({
        script: body.script,
        args: body.args ?? {},
        extra_args: body.extra_args ?? [],
      }),
      signal,
    })
    if (!res.ok) {
      const text = await res.text()
      throw new Error(text || res.statusText)
    }
    if (!res.body) throw new Error('响应无 body')

    const reader = res.body.getReader()
    const decoder = new TextDecoder()
    let buffer = ''
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      buffer += decoder.decode(value, { stream: true })
      const parts = buffer.split('\n\n')
      buffer = parts.pop() || ''
      for (const part of parts) {
        const line = part
          .split('\n')
          .map((l) => l.trimEnd())
          .find((l) => l.startsWith('data:'))
        if (!line) continue
        const raw = line.slice(5).trimStart()
        if (!raw || raw === '[DONE]') continue
        try {
          onEvent(JSON.parse(raw) as PocRunStreamEvent)
        } catch {
          // 忽略半包/坏 JSON
        }
      }
    }
  },
  startDocker: (vulnId: number) =>
    request<DockerEnv>(`/api/docker/vulns/${vulnId}/start`, { method: 'POST' }),
  stopDocker: (vulnId: number) =>
    request<DockerEnv>(`/api/docker/vulns/${vulnId}/stop`, { method: 'POST' }),
  getDocker: (vulnId: number) => request<DockerEnv>(`/api/docker/vulns/${vulnId}`),
  patchDocker: (vulnId: number, data: { host_port?: number | null; jdwp_host_port?: number | null; inspect_host_port?: number | null; debugpy_host_port?: number | null; xdebug_client_port?: number | null }) =>
    request<DockerEnv>(`/api/docker/vulns/${vulnId}`, { method: 'PATCH', body: JSON.stringify(data) }),
  listContainers: (runningOnly = false) =>
    request<DockerContainer[]>(
      `/api/docker/containers${runningOnly ? '?running_only=true' : ''}`,
    ),
  stopContainer: (containerId: string) =>
    request<DockerStopItem>(`/api/docker/containers/${encodeURIComponent(containerId)}/stop`, {
      method: 'POST',
    }),
  stopContainers: (ids: string[]) =>
    request<DockerStopBatch>('/api/docker/containers/stop', {
      method: 'POST',
      body: JSON.stringify({ ids }),
    }),
  getDockerImageUsage: () => request<DockerImageUsage>('/api/docker/images/usage'),
  pruneDockerImages: (body?: {
    mode?: 'dangling' | 'unused'
    prune_build_cache?: boolean
    remove_stopped?: boolean
    max_gb?: number
    prune_volumes?: boolean
  }) =>
    request<DockerImagePruneResult>('/api/docker/images/prune', {
      method: 'POST',
      body: JSON.stringify(body ?? {}),
    }),
  stats: () => request<HostStats>('/api/system/stats'),
  getTokenDaily: (days = 30) =>
    request<TokenDaily>(`/api/system/metrics/tokens-daily?days=${days}`),
  getModelPrices: () => request<ModelPriceCatalog>('/api/system/model-prices'),
  updateModelPrices: (models: ModelPrice[]) =>
    request<ModelPriceCatalog>('/api/system/model-prices', {
      method: 'PUT',
      body: JSON.stringify({ models }),
    }),
  getSettings: () => request<AppSettings>('/api/system/settings'),
  updateSettings: (body: Partial<AppSettings>) =>
    request<AppSettings>('/api/system/settings', {
      method: 'PUT',
      body: JSON.stringify(body),
    }),
  listLlmModels: (body: {
    provider_id?: string
    base_url?: string | null
    env_key?: string | null
    api_key?: string | null
  }) =>
    request<{ models: string[]; source: string; count: number }>('/api/system/llm/models', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  testLlmProvider: (body: {
    provider_id?: string
    base_url?: string | null
    env_key?: string | null
    api_key?: string | null
    wire_api?: string | null
    models?: string[]
    model?: string | null
  }) =>
    request<{
      ok: boolean
      latency_ms: number
      message: string
      models_url: string
      model_count: number | null
      has_api_key: boolean
      probe: string
      probe_results: { model: string; ok: boolean; message: string; probe: string }[]
    }>('/api/system/llm/test', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  listProxies: () => request<PocProxy[]>('/api/system/proxies'),
  createProxy: (body: { name: string; url: string; enabled?: boolean }) =>
    request<PocProxy>('/api/system/proxies', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  createProxiesBatch: (body: { text: string; enabled?: boolean }) =>
    request<PocProxyBatchResult>('/api/system/proxies/batch', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  updateProxy: (
    id: number,
    body: Partial<{ name: string; url: string; enabled: boolean }>,
  ) =>
    request<PocProxy>(`/api/system/proxies/${id}`, {
      method: 'PUT',
      body: JSON.stringify(body),
    }),
  deleteProxy: (id: number) =>
    request<{ ok: boolean }>(`/api/system/proxies/${id}`, {
      method: 'DELETE',
    }),
  getKbMcpStatus: () => request<KbMcpStatus>('/api/system/kb-mcp'),
  startKbMcp: (body?: { host?: string; port?: number; token?: string }) =>
    request<KbMcpStatus>('/api/system/kb-mcp/start', {
      method: 'POST',
      body: JSON.stringify(body ?? {}),
    }),
  stopKbMcp: () =>
    request<KbMcpStatus>('/api/system/kb-mcp/stop', {
      method: 'POST',
    }),

  // ── 日志清理 ─────────────────────────────────────────────────────────────
  cleanLogs: (retentionDays?: number) => {
    const qs = retentionDays != null ? `?retention_days=${retentionDays}` : ''
    return request<LogCleanResult>(`/api/system/log/clean${qs}`, { method: 'POST' })
  },

  // ── 跨机器迁移 & 定时备份 ────────────────────────────────────────────────
  exportData: () =>
    fetch('/api/migration/export').then((r) => {
      if (!r.ok) throw new Error('导出失败')
      return r.blob()
    }),
  importData: async (file: File, merge = true) => {
    const fd = new FormData()
    fd.append('file', file)
    const res = await fetch(`/api/migration/import?merge=${merge}`, {
      method: 'POST',
      body: fd,
    })
    if (!res.ok) {
      const text = await res.text()
      throw new Error(text || res.statusText)
    }
    return res.json() as Promise<{
      ok: boolean
      merge_mode: boolean
      db_merged: boolean
      jobs_copied: number
      auto_copied: boolean
      message: string
    }>
  },
  getBackupStatus: () => request<BackupStatus>('/api/migration/backup/status'),
  runBackupNow: () => request<{ ok: boolean; filename: string; message: string }>('/api/migration/backup/run', { method: 'POST' }),
  downloadBackup: (filename: string) =>
    fetch(`/api/migration/backup/download/${encodeURIComponent(filename)}`).then((r) => {
      if (!r.ok) throw new Error('下载失败')
      return r.blob()
    }),
  deleteBackup: (filename: string) =>
    request<{ ok: boolean }>(`/api/migration/backup/${encodeURIComponent(filename)}`, { method: 'DELETE' }),

  // ── 知识库 kb/ 导入与同步 ────────────────────────────────────────────────
  importKbZip: async (file: File, replace = false) => {
    const fd = new FormData()
    fd.append('file', file)
    const res = await fetch(`/api/kb/import?replace=${replace}`, {
      method: 'POST',
      body: fd,
    })
    if (!res.ok) {
      const text = await res.text()
      throw new Error(text || res.statusText)
    }
    return res.json() as Promise<KbImportResult>
  },
  syncRepoKb: (replace = false) =>
    request<KbImportResult>(`/api/kb/sync-repo?replace=${replace}`, { method: 'POST' }),
}

export function modeLabel(mode: string | null | undefined): string {
  if (mode === 'crawler') return '爬虫'
  if (mode === 'closed_source') return '闭源添加'
  return '自然语言'
}

export function isJobActive(status: string): boolean {
  return /pending|discovering|processing|queued|docker|poc_running/i.test(status)
}

export function isClosedSourceJob(mode: string | null | undefined): boolean {
  return mode === 'closed_source'
}

/** 列表展示名：有别名时用首个别名替代正式 identifier */
export function vulnDisplayName(v: {
  identifier: string
  aliases?: string[] | null
}): string {
  const alias = (v.aliases || []).map((a) => a.trim()).find(Boolean)
  return alias || v.identifier
}
