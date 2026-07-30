import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Search } from 'lucide-react'
import { api, vulnDisplayName, type VulnerabilityListItem } from '@/api'
import { StatusBadge } from '@/components/StatusBadge'
import { ComponentBadge, SeverityBadge, VulnTypeBadge } from '@/components/VulnBadges'
import { Button } from '@/components/ui/button'
import {
  Command,
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
} from '@/components/ui/command'
import { fuzzyScore } from '@/lib/fuzzy'

const DEBOUNCE_MS = 200

function isApplePlatform() {
  if (typeof navigator === 'undefined') return false
  return /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent)
}

/** 顶栏全局漏洞搜索（⌘K / Ctrl+K），字段对齐 MCP search_vulns 的 q。 */
export function GlobalVulnSearch() {
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState('')
  const [items, setItems] = useState<VulnerabilityListItem[]>([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const seqRef = useRef(0)
  const shortcutLabel = isApplePlatform() ? '⌘K' : 'Ctrl+K'

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setOpen((v) => !v)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [])

  useEffect(() => {
    if (!open) return
    const q = query.trim()
    if (!q) {
      setItems([])
      setLoading(false)
      setError(null)
      return
    }
    const seq = ++seqRef.current
    setLoading(true)
    const t = window.setTimeout(() => {
      api
        .searchVulns(q, 30)
        .then((rows) => {
          if (seq !== seqRef.current) return
          const scored = [...rows].sort((a, b) => {
            const blobA = [a.identifier, a.title, a.summary, a.component, ...(a.aliases || [])]
              .filter(Boolean)
              .join(' ')
            const blobB = [b.identifier, b.title, b.summary, b.component, ...(b.aliases || [])]
              .filter(Boolean)
              .join(' ')
            return fuzzyScore(blobB, q) - fuzzyScore(blobA, q) || b.id - a.id
          })
          setItems(scored)
          setError(null)
        })
        .catch((e) => {
          if (seq !== seqRef.current) return
          setItems([])
          setError(String(e))
        })
        .finally(() => {
          if (seq === seqRef.current) setLoading(false)
        })
    }, DEBOUNCE_MS)
    return () => window.clearTimeout(t)
  }, [open, query])

  const go = (id: number) => {
    setOpen(false)
    setQuery('')
    setItems([])
    navigate(`/vulns/${id}`)
  }

  return (
    <>
      <Button
        type="button"
        variant="outline"
        size="sm"
        className="h-8 gap-2 px-2.5 text-muted-foreground hover:text-foreground"
        onClick={() => setOpen(true)}
      >
        <Search className="size-3.5" />
        <span className="hidden sm:inline text-xs">搜索漏洞…</span>
        <kbd className="pointer-events-none hidden md:inline-flex h-5 items-center gap-0.5 rounded border border-border bg-muted px-1.5 font-mono text-[10px] text-muted-foreground">
          {shortcutLabel}
        </kbd>
      </Button>

      <CommandDialog
        open={open}
        onOpenChange={(next) => {
          setOpen(next)
          if (!next) {
            setQuery('')
            setItems([])
            setError(null)
          }
        }}
        title="搜索漏洞"
        description="按 CVE、标题、简介、组件模糊搜索"
        className="sm:max-w-lg"
      >
        <Command shouldFilter={false} className="rounded-xl">
          <CommandInput
            placeholder="CVE / 标题 / 简介 / 组件…"
            value={query}
            onValueChange={setQuery}
          />
          <CommandList>
            {error && (
              <p className="px-3 py-2 text-xs text-destructive break-all">{error}</p>
            )}
            {!error && query.trim() && !loading && items.length === 0 && (
              <CommandEmpty>未找到匹配漏洞</CommandEmpty>
            )}
            {!query.trim() && (
              <p className="px-3 py-6 text-center text-xs text-muted-foreground">
                输入关键词搜索全部漏洞（支持模糊匹配）
              </p>
            )}
            {loading && query.trim() && (
              <p className="px-3 py-6 text-center text-xs text-muted-foreground">搜索中…</p>
            )}
            {items.length > 0 && (
              <CommandGroup heading="漏洞">
                {items.map((v) => (
                  <CommandItem
                    key={v.id}
                    value={`${v.id}:${v.identifier}`}
                    onSelect={() => go(v.id)}
                    className="items-start gap-2 py-2"
                  >
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <code className="text-xs font-mono truncate" title={v.identifier}>
                          {vulnDisplayName(v)}
                        </code>
                        <StatusBadge status={v.status} />
                      </div>
                      <div className="flex flex-wrap items-center gap-1">
                        {v.component && <ComponentBadge component={v.component} />}
                        <VulnTypeBadge vulnType={v.vuln_type} />
                        <SeverityBadge severity={v.severity} />
                      </div>
                      <div className="text-xs text-muted-foreground line-clamp-1">{v.title}</div>
                    </div>
                  </CommandItem>
                ))}
              </CommandGroup>
            )}
          </CommandList>
        </Command>
      </CommandDialog>
    </>
  )
}
