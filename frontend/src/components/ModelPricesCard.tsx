import { useEffect, useState } from 'react'
import { api, type ModelPrice, type ModelPriceCatalog } from '@/api'
import { useModelPrices } from '@/components/ModelPriceProvider'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'

type Draft = {
  model: string
  input: string
  output: string
  cached: string
}

const ROLE_LABEL: Record<string, string> = {
  worker: 'Worker',
  reviewer: 'Reviewer',
  observer: 'Observer',
  tools_builder: 'Tools Builder',
}

function emptyDraft(): Draft {
  return { model: '', input: '', output: '', cached: '' }
}

function toDraft(row: ModelPrice): Draft {
  return {
    model: row.model,
    input: String(row.input),
    output: String(row.output),
    cached: String(row.cached),
  }
}

function parsePrice(raw: string, label: string): number {
  const text = raw.trim()
  if (!text) return 0
  const n = Number(text)
  if (!Number.isFinite(n) || n < 0) {
    throw new Error(`${label} 必须是非负数字`)
  }
  return n
}

export function ModelPricesCard() {
  const prices = useModelPrices()
  const [drafts, setDrafts] = useState<Draft[]>([])
  const [roleModels, setRoleModels] = useState<ModelPriceCatalog['role_models']>({})
  const [fileError, setFileError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [saved, setSaved] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [loaded, setLoaded] = useState(false)

  const load = async () => {
    const catalog = await api.getModelPrices()
    setDrafts((catalog.models || []).map(toDraft))
    setRoleModels(catalog.role_models || {})
    setFileError(catalog.error || null)
    setLoaded(true)
  }

  useEffect(() => {
    load().catch((err) => {
      setError(String(err))
      setLoaded(true)
    })
  }, [])

  const update = (index: number, patch: Partial<Draft>) => {
    setDrafts((rows) => rows.map((row, i) => (i === index ? { ...row, ...patch } : row)))
  }

  const addRoleModels = () => {
    const names = Object.values(roleModels || {})
      .map((name) => (name || '').trim())
      .filter(Boolean)
    setDrafts((rows) => {
      const seen = new Set(rows.map((row) => row.model.trim().toLowerCase()))
      const extra = names
        .filter((name) => !seen.has(name.toLowerCase()))
        .filter((name, idx, all) => all.findIndex((item) => item.toLowerCase() === name.toLowerCase()) === idx)
        .map((model) => ({ model, input: '', output: '', cached: '' }))
      return extra.length ? [...rows, ...extra] : rows
    })
  }

  const save = async () => {
    setBusy(true)
    setError(null)
    setSaved(false)
    try {
      const models = drafts
        .map((row) => ({
          model: row.model.trim(),
          input: parsePrice(row.input, `${row.model || '未命名'} 输入单价`),
          output: parsePrice(row.output, `${row.model || '未命名'} 输出单价`),
          cached: parsePrice(row.cached, `${row.model || '未命名'} 缓存单价`),
        }))
        .filter((row) => row.model)
      const next = await api.updateModelPrices(models)
      setDrafts((next.models || []).map(toDraft))
      setRoleModels(next.role_models || {})
      setFileError(next.error || null)
      await prices.reload()
      setSaved(true)
      window.setTimeout(() => setSaved(false), 2000)
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setBusy(false)
    }
  }

  const roleLine = (['worker', 'reviewer', 'observer', 'tools_builder'] as const)
    .map((role) => {
      const name = (roleModels?.[role] || '').trim()
      return `${ROLE_LABEL[role]} ${name || '未绑定'}`
    })
    .join(' · ')

  return (
    <Card id="section-prices">
      <CardHeader>
        <CardTitle className="text-base">模型价格</CardTitle>
        <CardDescription>
          单价单位是美元 / 百万 token，写入仓库{' '}
          <code className="text-xs">config/model_prices.json</code>
          。提交后其他克隆这份仓库的人会直接用到这些价格，也可以在这里继续增改再提交。
          缓存按输入的子集计价：未命中走输入价，命中走缓存价。填好并能对上当前角色模型后，token
          用量改显示为金额；只配了一条价格时，未绑定模型的用量也用这一条。
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <p className="text-xs text-muted-foreground">当前已保存角色：{roleLine}</p>
        {fileError && <p className="text-sm text-destructive">{fileError}</p>}
        {!loaded ? (
          <p className="text-sm text-muted-foreground">加载中…</p>
        ) : (
          <div className="space-y-3">
            {drafts.length === 0 ? (
              <p className="text-sm text-muted-foreground">还没有价格。添加后保存，用量就会按金额显示。</p>
            ) : (
              <div className="space-y-2">
                <div className="hidden sm:grid sm:grid-cols-[minmax(0,1.4fr)_repeat(3,minmax(0,0.8fr))_auto] gap-2 px-1 text-xs text-muted-foreground">
                  <span>模型名</span>
                  <span>输入 $/1M</span>
                  <span>输出 $/1M</span>
                  <span>缓存 $/1M</span>
                  <span />
                </div>
                {drafts.map((row, index) => (
                  <div
                    key={index}
                    className="grid gap-2 sm:grid-cols-[minmax(0,1.4fr)_repeat(3,minmax(0,0.8fr))_auto]"
                  >
                    <Input
                      value={row.model}
                      placeholder="模型名，如 gpt-5.4"
                      aria-label="模型名"
                      onChange={(e) => update(index, { model: e.target.value })}
                    />
                    <Input
                      value={row.input}
                      inputMode="decimal"
                      placeholder="输入"
                      aria-label="输入单价"
                      onChange={(e) => update(index, { input: e.target.value })}
                    />
                    <Input
                      value={row.output}
                      inputMode="decimal"
                      placeholder="输出"
                      aria-label="输出单价"
                      onChange={(e) => update(index, { output: e.target.value })}
                    />
                    <Input
                      value={row.cached}
                      inputMode="decimal"
                      placeholder="缓存"
                      aria-label="缓存单价"
                      onChange={(e) => update(index, { cached: e.target.value })}
                    />
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => setDrafts((rows) => rows.filter((_, i) => i !== index))}
                    >
                      删除
                    </Button>
                  </div>
                ))}
              </div>
            )}
            <div className="flex flex-wrap items-center gap-2">
              <Button type="button" variant="outline" size="sm" onClick={() => setDrafts((rows) => [...rows, emptyDraft()])}>
                添加价格
              </Button>
              <Button type="button" variant="outline" size="sm" onClick={addRoleModels}>
                填入当前角色模型
              </Button>
              <Button type="button" size="sm" disabled={busy} onClick={() => void save()}>
                {busy ? '保存中…' : '保存价格'}
              </Button>
              {saved && <span className="text-sm text-green-400">已写入配置文件 ✓</span>}
              {error && <span className="text-sm text-destructive">{error}</span>}
            </div>
            <Label className="text-xs text-muted-foreground font-normal">
              历史记录没有单独保存模型名，金额按当前已保存的角色模型计算。只有合计、没有输入/输出拆分的旧数据仍显示 token。
            </Label>
          </div>
        )}
      </CardContent>
    </Card>
  )
}
