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
