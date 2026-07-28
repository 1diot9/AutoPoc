import { useEffect, useMemo, useRef, useState } from 'react'
import { Play } from 'lucide-react'
import {
  api,
  type PocArgMeta,
  type PocRunMeta,
  type PocScriptMeta,
} from '@/api'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Separator } from '@/components/ui/separator'

type Props = {
  vulnId: number
  dockerStatus?: string | null
}

type LiveResult = {
  command: string[]
  output: string
  exit_code: number | null
  duration_ms: number | null
  timed_out: boolean
  done: boolean
}

function defaultValueForArg(arg: PocArgMeta, suggested: Record<string, string>): string | boolean {
  if (arg.arg_type === 'bool') {
    return Boolean(arg.default)
  }
  if (suggested[arg.name] != null && suggested[arg.name] !== '') {
    return suggested[arg.name]
  }
  if (arg.default != null && arg.default !== '') {
    return String(arg.default)
  }
  return ''
}

function buildInitialValues(script: PocScriptMeta | undefined, suggested: Record<string, string>) {
  const values: Record<string, string | boolean> = {}
  if (!script) return values
  for (const arg of script.args) {
    values[arg.name] = defaultValueForArg(arg, suggested)
  }
  return values
}

function flagLabel(arg: PocArgMeta): string {
  const long = arg.flags.find((f) => f.startsWith('--'))
  const short = arg.flags.find((f) => f.startsWith('-') && !f.startsWith('--'))
  if (long && short) return `${long} (${short})`
  if (long || short) return long || short || arg.name
  return arg.name
}

export default function PocRunPanel({ vulnId, dockerStatus }: Props) {
  const [meta, setMeta] = useState<PocRunMeta | null>(null)
  const [scriptPath, setScriptPath] = useState('')
  const [values, setValues] = useState<Record<string, string | boolean>>({})
  const [extraArgs, setExtraArgs] = useState('')
  const [running, setRunning] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<LiveResult | null>(null)
  const abortRef = useRef<AbortController | null>(null)
  const outputRef = useRef<HTMLPreElement | null>(null)

  useEffect(() => {
    let cancelled = false
    setMeta(null)
    setScriptPath('')
    setValues({})
    setExtraArgs('')
    setResult(null)
    setError(null)
    abortRef.current?.abort()
    abortRef.current = null
    api
      .getPocRunMeta(vulnId)
      .then((data) => {
        if (cancelled) return
        setMeta(data)
        const first = data.scripts[0]?.path || ''
        setScriptPath(first)
        setValues(buildInitialValues(data.scripts[0], data.suggested))
      })
      .catch((e) => {
        if (!cancelled) setError(String(e))
      })
    return () => {
      cancelled = true
      abortRef.current?.abort()
    }
  }, [vulnId])

  useEffect(() => {
    if (!outputRef.current) return
    outputRef.current.scrollTop = outputRef.current.scrollHeight
  }, [result?.output])

  const script = useMemo(
    () => meta?.scripts.find((s) => s.path === scriptPath),
    [meta, scriptPath],
  )

  const onSelectScript = (path: string) => {
    setScriptPath(path)
    setResult(null)
    setError(null)
    const next = meta?.scripts.find((s) => s.path === path)
    setValues(buildInitialValues(next, meta?.suggested || {}))
    setExtraArgs('')
  }

  const setArgValue = (name: string, value: string | boolean) => {
    setValues((prev) => ({ ...prev, [name]: value }))
  }

  const run = async () => {
    if (!scriptPath) return
    abortRef.current?.abort()
    const ac = new AbortController()
    abortRef.current = ac

    setRunning(true)
    setError(null)
    setResult({
      command: [],
      output: '',
      exit_code: null,
      duration_ms: null,
      timed_out: false,
      done: false,
    })

    try {
      const args: Record<string, unknown> = {}
      for (const [k, v] of Object.entries(values)) {
        if (typeof v === 'boolean') {
          args[k] = v
        } else if (v.trim() !== '') {
          args[k] = v.trim()
        }
      }
      const extra = extraArgs
        .trim()
        .split(/\s+/)
        .filter(Boolean)

      await api.runPocStream(
        vulnId,
        { script: scriptPath, args, extra_args: extra },
        (ev) => {
          if (ev.type === 'start') {
            setResult((prev) => ({
              command: ev.command,
              output: prev?.output || '',
              exit_code: null,
              duration_ms: null,
              timed_out: false,
              done: false,
            }))
          } else if (ev.type === 'stdout' || ev.type === 'stderr') {
            setResult((prev) =>
              prev
                ? { ...prev, output: prev.output + ev.text }
                : {
                    command: [],
                    output: ev.text,
                    exit_code: null,
                    duration_ms: null,
                    timed_out: false,
                    done: false,
                  },
            )
          } else if (ev.type === 'done') {
            setResult((prev) => ({
              command: ev.command,
              output: prev?.output || '',
              exit_code: ev.exit_code,
              duration_ms: ev.duration_ms,
              timed_out: ev.timed_out,
              done: true,
            }))
          } else if (ev.type === 'error') {
            setError(ev.message)
          }
        },
        ac.signal,
      )
    } catch (e) {
      if ((e as Error)?.name === 'AbortError') return
      setError(String(e))
    } finally {
      if (abortRef.current === ac) abortRef.current = null
      setRunning(false)
    }
  }

  if (!meta) {
    return (
      <div className="mb-4 rounded-lg border p-3 text-sm text-muted-foreground">
        {error ? <span className="text-destructive">{error}</span> : '加载一键复现…'}
      </div>
    )
  }

  if (!meta.scripts.length) {
    return (
      <div className="mb-4 rounded-lg border border-dashed p-3 text-sm text-muted-foreground">
        暂无可运行的 Python PoC
      </div>
    )
  }

  const status = dockerStatus ?? meta.docker_status
  const dockerHint = status !== 'running'

  return (
    <div className="mb-4 space-y-3 rounded-lg border p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <p className="text-sm font-medium">一键复现</p>
          <p className="text-xs text-muted-foreground">
            在本机运行 Python PoC
            {meta.target_url ? ` · 靶场 ${meta.target_url}` : ''}
          </p>
        </div>
        <Button size="sm" disabled={running || !scriptPath} onClick={() => void run()}>
          <Play className="size-3.5" />
          {running ? '运行中…' : '一键复现'}
        </Button>
      </div>

      {dockerHint && (
        <p className="text-xs text-amber-500/90">建议先启动 Docker 靶场后再复现</p>
      )}

      {meta.scripts.length > 1 ? (
        <div className="space-y-1.5">
          <Label className="text-xs">脚本</Label>
          <Select
            value={scriptPath}
            onValueChange={(value) => {
              if (value == null) return
              onSelectScript(value)
            }}
          >
            <SelectTrigger size="sm" className="w-full max-w-md">
              <SelectValue placeholder="选择脚本">{scriptPath}</SelectValue>
            </SelectTrigger>
            <SelectContent alignItemWithTrigger={false} align="start" className="w-(--anchor-width)">
              {meta.scripts.map((s) => (
                <SelectItem key={s.path} value={s.path}>
                  {s.path}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      ) : (
        <p className="text-xs font-mono text-muted-foreground">{scriptPath}</p>
      )}

      {script?.description && (
        <p className="text-xs text-muted-foreground">{script.description}</p>
      )}

      {script && script.parse_ok && script.args.length > 0 && (
        <div className="grid gap-2 sm:grid-cols-2">
          {script.args.map((arg) => (
            <ArgField
              key={arg.name}
              arg={arg}
              value={values[arg.name]}
              onChange={(v) => setArgValue(arg.name, v)}
              disabled={running}
            />
          ))}
        </div>
      )}

      {script && (!script.parse_ok || script.args.length === 0) && (
        <p className="text-xs text-muted-foreground">
          未能解析 argparse 参数，请在下方填写额外参数（空格分隔）。
        </p>
      )}

      <div className="space-y-1.5">
        <Label className="text-xs">额外参数（可选）</Label>
        <Input
          value={extraArgs}
          onChange={(e) => setExtraArgs(e.target.value)}
          disabled={running}
          placeholder="例如 --verbose"
          className="h-8 font-mono text-xs"
        />
      </div>

      {error && <p className="text-sm text-destructive break-all">{error}</p>}

      {result && (
        <>
          <Separator />
          <div className="space-y-1.5">
            <div className="flex flex-wrap gap-3 text-xs text-muted-foreground">
              <span>
                退出码：
                <b
                  className={
                    !result.done
                      ? 'text-muted-foreground'
                      : result.timed_out || (result.exit_code != null && result.exit_code !== 0)
                        ? 'text-destructive'
                        : 'text-green-400'
                  }
                >
                  {!result.done ? '运行中…' : result.timed_out ? '超时' : result.exit_code}
                </b>
              </span>
              {result.duration_ms != null && <span>耗时：{result.duration_ms} ms</span>}
            </div>
            <pre
              ref={outputRef}
              className="max-h-64 overflow-auto rounded-md border bg-[#0d1110] p-2 text-xs font-mono text-[#e8efe9] whitespace-pre-wrap break-all"
            >
              {result.command.length > 0
                ? `$ ${result.command.join(' ')}\n${result.output || (running ? '' : '(无输出)')}`
                : result.output || (running ? '' : '(无输出)')}
            </pre>
          </div>
        </>
      )}
    </div>
  )
}

function ArgField({
  arg,
  value,
  onChange,
  disabled,
}: {
  arg: PocArgMeta
  value: string | boolean | undefined
  onChange: (v: string | boolean) => void
  disabled?: boolean
}) {
  const label = flagLabel(arg)
  if (arg.arg_type === 'bool') {
    return (
      <label className="flex items-center gap-2 text-sm cursor-pointer select-none sm:col-span-2">
        <Checkbox
          checked={value === true}
          onCheckedChange={(v) => onChange(v === true)}
          disabled={disabled}
        />
        <span>
          {label}
          {arg.help ? <span className="text-xs text-muted-foreground ml-1">— {arg.help}</span> : null}
        </span>
      </label>
    )
  }

  if (arg.choices && arg.choices.length > 0) {
    const strVal = typeof value === 'string' ? value : String(arg.default ?? arg.choices[0])
    return (
      <div className="space-y-1.5">
        <Label className="text-xs">
          {label}
          {arg.required && <span className="text-destructive ml-0.5">*</span>}
        </Label>
        <Select
          value={strVal}
          onValueChange={(v) => {
            if (v == null) return
            onChange(v)
          }}
          disabled={disabled}
        >
          <SelectTrigger size="sm" className="w-full">
            <SelectValue>{strVal}</SelectValue>
          </SelectTrigger>
          <SelectContent alignItemWithTrigger={false} align="start" className="w-(--anchor-width)">
            {arg.choices.map((c) => (
              <SelectItem key={c} value={c}>
                {c}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        {arg.help && <p className="text-[11px] text-muted-foreground">{arg.help}</p>}
      </div>
    )
  }

  return (
    <div className="space-y-1.5">
      <Label className="text-xs">
        {label}
        {arg.required && <span className="text-destructive ml-0.5">*</span>}
      </Label>
      <Input
        value={typeof value === 'string' ? value : ''}
        onChange={(e) => onChange(e.target.value)}
        disabled={disabled}
        type={arg.arg_type === 'int' || arg.arg_type === 'float' ? 'number' : 'text'}
        step={arg.arg_type === 'float' ? 'any' : undefined}
        placeholder={arg.help || arg.name}
        className="h-8 font-mono text-xs"
      />
    </div>
  )
}
