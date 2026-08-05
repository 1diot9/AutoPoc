import { clsx, type ClassValue } from "clsx"
import { twMerge } from "tailwind-merge"

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs))
}

/** 可读时间：统一按东八区（Asia/Shanghai）展示 */
export function formatDateTime(value: string | null | undefined): string {
  if (!value) return '—'
  let s = value.trim()
  // 后端存 UTC，API 常返回无 Z 的 naive ISO；按 UTC 解析后再转东八区
  if (
    /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}/.test(s) &&
    !/(?:Z|[+-]\d{2}:?\d{2})$/i.test(s)
  ) {
    s = `${s.replace(' ', 'T')}Z`
  }
  const d = new Date(s)
  if (Number.isNaN(d.getTime())) return value
  return d.toLocaleString('zh-CN', { timeZone: 'Asia/Shanghai' })
}

/** Token 数量可读化：1234 → 1.2k，1200000 → 1.2M */
export function formatTokens(n: number | null | undefined): string {
  if (n == null || Number.isNaN(n)) return '—'
  const v = Math.round(n)
  if (v < 1000) return String(v)
  if (v < 1_000_000) {
    const k = v / 1000
    return `${k >= 100 ? Math.round(k) : k.toFixed(k >= 10 ? 1 : 1).replace(/\.0$/, '')}k`
  }
  const m = v / 1_000_000
  return `${m.toFixed(m >= 10 ? 1 : 2).replace(/\.0$/, '')}M`
}
