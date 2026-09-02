import { useState } from 'react'
import { DEFAULT_KB_EXPORT_PARTS, type KbExportParts } from '@/api'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Label } from '@/components/ui/label'

type Props = {
  open: boolean
  onOpenChange: (open: boolean) => void
  title?: string
  description?: string
  confirmLabel?: string
  busy?: boolean
  onConfirm: (parts: KbExportParts) => void | Promise<void>
}

type PartKey = keyof KbExportParts

const OPTIONAL_PARTS: {
  key: PartKey
  label: string
  hint: string
  restore: string
  warn?: string
}[] = [
  {
    key: 'docker',
    label: 'Docker 靶场',
    hint: '开源条目的 docker/（Dockerfile、compose、env.json 与构建上下文；已排除 jar/war 及 >5MB 文件）',
    restore: '勾选并导入后可「启动靶场」按 Dockerfile 重建。不勾选时新条目没有靶场；覆盖导入不会删除本机已有 docker/。',
    warn: '体积可能达数百 MB',
  },
  {
    key: 'exp',
    label: 'Enten exp',
    hint: 'exp/{组件}/ 下的 .go + .yml',
    restore: '勾选并导入后恢复 Enten 模块。不勾选时覆盖导入不会删除本机已有 exp。',
  },
  {
    key: 'docs',
    label: '闭源文档',
    hint: '闭源条目的 docs/（任务上传文档）。开源条目无此项。',
    restore: '勾选并导入后恢复任务文档。不勾选则不会写入 docs。',
  },
]

export function KbExportDialog({
  open,
  onOpenChange,
  title = '导出知识库',
  description,
  confirmLabel = '开始导出',
  busy = false,
  onConfirm,
}: Props) {
  const [parts, setParts] = useState<KbExportParts>(DEFAULT_KB_EXPORT_PARTS)

  const toggle = (key: PartKey, next: boolean) => {
    setParts((prev) => ({ ...prev, [key]: next }))
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-lg max-h-[90vh] overflow-y-auto" showCloseButton={!busy}>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>
            {description ||
              '选择写入 zip 的部分。导入按 zip 内实际文件恢复；未包含的 docker / exp / docs 不会覆盖本机已有数据。'}
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-3">
          <div className="rounded-lg border border-border bg-muted/30 p-3 space-y-1.5">
            <div className="flex items-start gap-2">
              <Checkbox checked disabled className="mt-0.5" />
              <div className="min-w-0 space-y-1">
                <Label className="text-sm font-medium">核心产物（必选）</Label>
                <p className="text-xs text-muted-foreground leading-relaxed">
                  meta.json、result.json、report.md、poc/、nuclei/
                </p>
                <p className="text-xs text-muted-foreground leading-relaxed">
                  导入后：漏洞以 completed 入库；可查看中文报告、运行通用 PoC 与 Nuclei。不含靶场。
                </p>
              </div>
            </div>
          </div>

          {OPTIONAL_PARTS.map((item) => (
            <div
              key={item.key}
              className="flex items-start gap-2 rounded-lg border border-border p-3"
            >
              <Checkbox
                id={`kb-export-${item.key}`}
                className="mt-0.5"
                checked={parts[item.key]}
                disabled={busy}
                onCheckedChange={(v) => toggle(item.key, v === true)}
              />
              <div className="min-w-0 space-y-1">
                <Label htmlFor={`kb-export-${item.key}`} className="text-sm font-medium cursor-pointer">
                  {item.label}
                  {item.warn ? (
                    <span className="ml-2 text-[11px] font-normal text-amber-500/90">{item.warn}</span>
                  ) : null}
                </Label>
                <p className="text-xs text-muted-foreground leading-relaxed">{item.hint}</p>
                <p className="text-xs text-muted-foreground leading-relaxed">
                  导入后：{item.restore}
                </p>
              </div>
            </div>
          ))}
        </div>

        <DialogFooter>
          <Button variant="outline" disabled={busy} onClick={() => onOpenChange(false)}>
            取消
          </Button>
          <Button
            disabled={busy}
            onClick={() => {
              void onConfirm(parts)
            }}
          >
            {busy ? '导出中…' : confirmLabel}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
