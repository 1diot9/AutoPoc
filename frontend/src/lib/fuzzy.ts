/** 简单模糊匹配：子串命中优先，否则按字符顺序匹配（如 amq → activemq）。 */
export function fuzzyScore(haystack: string, needle: string): number {
  const hay = haystack.toLowerCase()
  const q = needle.trim().toLowerCase()
  if (!q) return 1
  if (hay.includes(q)) return 1
  let i = 0
  for (const ch of hay) {
    if (ch === q[i]) i += 1
    if (i >= q.length) return 0.5
  }
  return 0
}

/** 漏洞列表字段模糊匹配（对齐 MCP search_vulns 的 q：CVE / 标题 / 简介 / 组件 / 别名）。 */
export function vulnMatchesQuery(
  v: {
    identifier?: string | null
    title?: string | null
    summary?: string | null
    component?: string | null
    aliases?: string[] | null
  },
  query: string,
): boolean {
  const q = query.trim()
  if (!q) return true
  const blob = [v.identifier, v.title, v.summary, v.component, ...(v.aliases || [])]
    .filter(Boolean)
    .join(' ')
  return fuzzyScore(blob, q) > 0
}
