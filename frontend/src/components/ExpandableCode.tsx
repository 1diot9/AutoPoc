import { useState, useRef, useEffect } from 'react'
import { Button } from '@/components/ui/button'

interface Props {
  text: string
  /** 折叠时显示的最大高度，px，默认 320 */
  collapsedHeight?: number
  placeholder?: string
  /** 实时流时是否自动滚动到底部，默认 false */
  autoScroll?: boolean
}

/**
 * 带"展开/收起"的等宽文本框。
 * - 内容超过 collapsedHeight 时才显示截断遮罩和展开按钮
 * - autoScroll=true 时（实时日志场景）始终跟踪到最新内容，不显示截断
 */
export default function ExpandableCode({
  text,
  collapsedHeight = 320,
  placeholder = '暂无内容',
  autoScroll = false,
}: Props) {
  const [expanded, setExpanded] = useState(false)
  const [overflow, setOverflow] = useState(false)
  const preRef = useRef<HTMLPreElement>(null)

  // 检测是否真的需要截断
  useEffect(() => {
    const el = preRef.current
    if (!el || autoScroll) return
    // 在 expanded 状态下不更新 overflow，避免闪烁
    if (!expanded) {
      setOverflow(el.scrollHeight > collapsedHeight + 16)
    }
  }, [text, expanded, collapsedHeight, autoScroll])

  // autoScroll 模式：每次内容变化滚到底
  useEffect(() => {
    if (!autoScroll) return
    const el = preRef.current
    if (el) el.scrollTop = el.scrollHeight
  }, [text, autoScroll])

  const style: React.CSSProperties = autoScroll
    ? { maxHeight: 560 }
    : expanded
      ? {}
      : { maxHeight: collapsedHeight }

  return (
    <div className="relative">
      <pre
        ref={preRef}
        style={style}
        className="font-mono text-xs bg-[#1c2420] text-[#e8efe9] rounded-lg p-3 overflow-auto whitespace-pre-wrap transition-[max-height] duration-200"
      >
        {text || placeholder}
      </pre>

      {/* 截断遮罩 + 展开按钮（不是 autoScroll、有溢出、未展开） */}
      {!autoScroll && overflow && !expanded && (
        <div className="absolute bottom-0 left-0 right-0 flex flex-col items-center pb-2 pt-8 bg-gradient-to-t from-[#1c2420] to-transparent rounded-b-lg">
          <Button
            size="sm"
            variant="ghost"
            className="text-[#8fc9a0] hover:text-white hover:bg-[#2a3830] h-7 px-3 text-xs"
            onClick={() => setExpanded(true)}
          >
            展开全部 ▼
          </Button>
        </div>
      )}

      {/* 收起按钮（展开后显示） */}
      {!autoScroll && expanded && overflow && (
        <div className="flex justify-center mt-1">
          <Button
            size="sm"
            variant="ghost"
            className="text-muted-foreground hover:text-foreground h-7 px-3 text-xs"
            onClick={() => {
              setExpanded(false)
              preRef.current?.scrollTo({ top: 0 })
            }}
          >
            收起 ▲
          </Button>
        </div>
      )}
    </div>
  )
}
