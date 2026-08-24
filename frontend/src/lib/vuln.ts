export const VULN_TYPE_LABELS: Record<string, string> = {
  rce: 'RCE',
  ssti: 'SSTI',
  deserialization: '反序列化',
  jndi_injection: 'JNDI注入',
  jdbc_attack: 'JDBC攻击',
  file_read: '任意文件读取',
  file_upload: '任意文件上传',
  file_delete: '任意文件删除',
  auth_bypass: '认证绕过',
  sqli: 'SQL注入',
  xxe: 'XXE',
  path_traversal: '路径穿越',
  ssrf: 'SSRF',
  privilege_escalation: '越权',
  dos: 'DoS',
  xss: 'XSS',
  info_disclosure: '信息泄露',
  other: '其他',
}

export const SEVERITY_LABELS: Record<string, string> = {
  critical: '严重',
  high: '高危',
  medium: '中危',
  low: '低危',
}

export type SeverityVariant = 'critical' | 'high' | 'medium' | 'low' | 'default'

export function severityVariant(severity: string | null | undefined): SeverityVariant {
  const s = (severity || '').toLowerCase()
  if (s === 'critical') return 'critical'
  if (s === 'high') return 'high'
  if (s === 'medium') return 'medium'
  if (s === 'low') return 'low'
  return 'default'
}

export function vulnTypeLabel(vulnType: string | null | undefined): string {
  if (!vulnType) return '其他'
  return VULN_TYPE_LABELS[vulnType] || vulnType
}

export function severityLabel(severity: string | null | undefined): string {
  if (!severity) return '—'
  return SEVERITY_LABELS[severity.toLowerCase()] || severity
}

export const RUNTIME_LABELS: Record<string, string> = {
  java: 'Java',
  nodejs: 'Node.js',
  python: 'Python',
  php: 'PHP',
  go: 'Go',
  ruby: 'Ruby',
  rust: 'Rust',
  dotnet: '.NET',
  c: 'C',
  cpp: 'C++',
}

export function runtimeLabel(runtime: string | null | undefined): string {
  if (!runtime) return '—'
  const key = runtime.toLowerCase()
  return RUNTIME_LABELS[key] || runtime
}

/** 列表筛选：空类型视为 other */
export function normalizeVulnTypeFilter(vulnType: string | null | undefined): string {
  const t = (vulnType || '').trim().toLowerCase()
  if (!t || !(t in VULN_TYPE_LABELS)) return 'other'
  return t
}
