import { useState, useRef, useEffect, memo } from 'react'
import ReactMarkdown from 'react-markdown'
import remarkGfm from 'remark-gfm'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'

interface Props {
  text: string
  collapsedHeight?: number
  placeholder?: string
  className?: string
}

/**
 * Markdown 渲染视图，带折叠/展开。
 * 用于 report 等 md 制品展示。
 */
function MarkdownView({
  text,
  collapsedHeight = 400,
  placeholder = '(空)',
  className,
}: Props) {
  const [expanded, setExpanded] = useState(false)
  const [overflow, setOverflow] = useState(false)
  const bodyRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const el = bodyRef.current
    if (!el || expanded) return
    setOverflow(el.scrollHeight > collapsedHeight + 16)
  }, [text, expanded, collapsedHeight])

  const style: React.CSSProperties = expanded ? {} : { maxHeight: collapsedHeight }

  return (
    <div className={cn('relative', className)}>
      <div
        ref={bodyRef}
        style={style}
        className="ap-md overflow-auto rounded-lg border bg-muted/30 p-4 transition-[max-height] duration-200"
      >
        {text ? (
          <ReactMarkdown remarkPlugins={[remarkGfm]}>{text}</ReactMarkdown>
        ) : (
          <p className="text-sm text-muted-foreground">{placeholder}</p>
        )}
      </div>

      {!expanded && overflow && (
        <div className="absolute bottom-0 left-0 right-0 flex flex-col items-center rounded-b-lg bg-gradient-to-t from-background via-background/90 to-transparent pb-2 pt-10">
          <Button
            size="sm"
            variant="ghost"
            className="h-7 px-3 text-xs text-muted-foreground hover:text-foreground"
            onClick={() => setExpanded(true)}
          >
            展开全部 ▼
          </Button>
        </div>
      )}

      {expanded && overflow && (
        <div className="mt-1 flex justify-center">
          <Button
            size="sm"
            variant="ghost"
            className="h-7 px-3 text-xs text-muted-foreground hover:text-foreground"
            onClick={() => {
              setExpanded(false)
              bodyRef.current?.scrollTo({ top: 0 })
            }}
          >
            收起 ▲
          </Button>
        </div>
      )}
    </div>
  )
}

export default memo(MarkdownView)
