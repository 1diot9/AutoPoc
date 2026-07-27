export type JobMode = 'crawler' | 'natural_language'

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
  target_url: string | null
  memory_limit: string | null
  cpu_limit: number | null
  compose_or_run_notes: string | null
}

export type Artifact = {
  id: number
  vulnerability_id: number
  report_path: string | null
  poc_path: string | null
  nuclei_path: string | null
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
  started_at: string | null
  finished_at: string | null
}

export type Vulnerability = {
  id: number
  job_id: number
  identifier: string
  title: string
  summary: string | null
  severity: string | null
  source_url: string | null
  affected_versions: string | null
  status: string
  error: string | null
  created_at: string
  updated_at: string
  docker_env: DockerEnv | null
  artifact: Artifact | null
  phase_runs: PhaseRun[]
}

export type Job = {
  id: number
  component: string
  mode: JobMode | string
  input_text: string | null
  status: string
  error: string | null
  created_at: string
  updated_at: string
  vulnerabilities: Vulnerability[]
  phase_runs: PhaseRun[]
}

export type JobListItem = {
  id: number
  component: string
  mode: JobMode | string
  input_text: string | null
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

export type AppSettings = {
  max_concurrent_vuln_phases: number
  default_container_memory: string
  default_container_cpus: number
  max_containers: number
}

export type JobLogChunk = {
  offset: number
  text: string
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json', ...(init?.headers || {}) },
    ...init,
  })
  if (!res.ok) {
    const text = await res.text()
    throw new Error(text || res.statusText)
  }
  if (res.status === 204) return undefined as T
  return res.json()
}

export const api = {
  listJobs: () => request<JobListItem[]>('/api/jobs'),
  createJob: (mode: JobMode, input: string) =>
    request<Job>('/api/jobs', { method: 'POST', body: JSON.stringify({ mode, input }) }),
  getJob: (id: number) => request<Job>(`/api/jobs/${id}`),
  getJobLog: (id: number, offset = 0) =>
    request<JobLogChunk>(`/api/jobs/${id}/log?offset=${offset}`),
  rerunJob: (id: number, phase: string) =>
    request<Job>(`/api/jobs/${id}/rerun`, { method: 'POST', body: JSON.stringify({ phase }) }),
  listVulns: () => request<Vulnerability[]>('/api/vulns'),
  getVuln: (id: number) => request<Vulnerability>(`/api/vulns/${id}`),
  rerunVuln: (id: number, phase: string) =>
    request<Vulnerability>(`/api/vulns/${id}/rerun`, {
      method: 'POST',
      body: JSON.stringify({ phase }),
    }),
  getArtifact: (id: number, kind: string) =>
    request<{ kind: string; path: string; content?: string; files: { path: string; content: string }[] }>(
      `/api/vulns/${id}/artifacts/${kind}`,
    ),
  getPhaseLog: async (vulnId: number, phaseRunId: number) => {
    const res = await fetch(`/api/vulns/${vulnId}/phases/${phaseRunId}/log`)
    if (!res.ok) throw new Error(await res.text())
    return res.text()
  },
  startDocker: (vulnId: number) =>
    request<DockerEnv>(`/api/docker/vulns/${vulnId}/start`, { method: 'POST' }),
  stopDocker: (vulnId: number) =>
    request<DockerEnv>(`/api/docker/vulns/${vulnId}/stop`, { method: 'POST' }),
  getDocker: (vulnId: number) => request<DockerEnv>(`/api/docker/vulns/${vulnId}`),
  stats: () => request<HostStats>('/api/system/stats'),
  getSettings: () => request<AppSettings>('/api/system/settings'),
  updateSettings: (body: Partial<AppSettings>) =>
    request<AppSettings>('/api/system/settings', {
      method: 'PUT',
      body: JSON.stringify(body),
    }),
}

export function modeLabel(mode: string | null | undefined): string {
  if (mode === 'crawler') return '爬虫'
  return '自然语言'
}

export function isJobActive(status: string): boolean {
  return /pending|discovering|processing|queued|docker|poc_running/i.test(status)
}
