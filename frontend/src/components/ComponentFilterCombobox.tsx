import { useMemo, useState } from 'react'
import { ChevronsUpDownIcon } from 'lucide-react'
import {
  Command,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
} from '@/components/ui/command'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import { cn } from '@/lib/utils'

type Props = {
  options: string[]
  value: string
  onValueChange: (value: string) => void
}

function fuzzyScore(haystack: string, needle: string): number {
  const hay = haystack.toLowerCase()
  const q = needle.trim().toLowerCase()
  if (!q) return 1
  if (hay.includes(q)) return 1
  // 字符顺序匹配（如 amq → activemq）
  let i = 0
  for (const ch of hay) {
    if (ch === q[i]) i += 1
    if (i >= q.length) return 0.5
  }
  return 0
}

/** 组件筛选：可输入模糊搜索，适合组件数量较多时快速定位。 */
export function ComponentFilterCombobox({ options, value, onValueChange }: Props) {
  const [open, setOpen] = useState(false)
  const label = value === 'all' ? '全部组件' : value

  const items = useMemo(
    () => [{ value: 'all', label: '全部组件' }, ...options.map((c) => ({ value: c, label: c }))],
    [options],
  )

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger
        className={cn(
          'flex h-7 w-full items-center justify-between gap-1.5 rounded-[min(var(--radius-md),10px)] border border-input bg-transparent px-2.5 text-sm whitespace-nowrap transition-colors outline-none select-none',
          'focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50',
          'dark:bg-input/30 dark:hover:bg-input/50',
        )}
      >
        <span className="min-w-0 truncate text-left font-mono text-xs">{label}</span>
        <ChevronsUpDownIcon className="size-3.5 shrink-0 text-muted-foreground opacity-60" />
      </PopoverTrigger>
      <PopoverContent align="start" className="w-64 p-0" sideOffset={4}>
        <Command
          filter={(itemValue, search, keywords) => {
            const blob = [itemValue, ...(keywords ?? [])].join(' ')
            return fuzzyScore(blob, search)
          }}
        >
          <CommandInput placeholder="搜索组件…" className="h-8 text-xs font-mono" />
          <CommandList className="max-h-56">
            <CommandEmpty className="py-4 text-xs">未找到匹配组件</CommandEmpty>
            <CommandGroup>
              {items.map((item) => {
                const selected = value === item.value
                return (
                  <CommandItem
                    key={item.value}
                    value={item.label}
                    keywords={item.value === 'all' ? ['全部', 'all'] : [item.value]}
                    data-checked={selected || undefined}
                    className="font-mono text-xs"
                    onSelect={() => {
                      onValueChange(item.value)
                      setOpen(false)
                    }}
                  >
                    <span className="truncate">{item.label}</span>
                  </CommandItem>
                )
              })}
            </CommandGroup>
          </CommandList>
        </Command>
      </PopoverContent>
    </Popover>
  )
}
