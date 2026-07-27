import { useEffect, useState } from 'react'
import { api, type AppSettings } from '../api'
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Separator } from '@/components/ui/separator'

export default function SettingsPage() {
  const [settings, setSettings] = useState<AppSettings | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [saved, setSaved] = useState(false)

  useEffect(() => {
    api.getSettings().then(setSettings).catch((e) => setError(String(e)))
  }, [])

  const save = async () => {
    if (!settings) return
    setBusy(true)
    setError(null)
    setSaved(false)
    try {
      const next = await api.updateSettings(settings)
      setSettings(next)
      setSaved(true)
      setTimeout(() => setSaved(false), 2000)
    } catch (err) {
      setError(String(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="max-w-2xl mx-auto space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">设置</h1>
        <p className="text-sm text-muted-foreground mt-1">配置运行时资源限制</p>
      </div>

      <Separator />

      <Card>
        <CardHeader>
          <CardTitle className="text-base">容器资源</CardTitle>
          <CardDescription>控制 Docker 靶场容器使用的 CPU、内存上限，以及最大并发数量。</CardDescription>
        </CardHeader>
        <CardContent>
          {settings ? (
            <div className="space-y-5">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <Label htmlFor="max-phases">并发阶段数</Label>
                  <Input
                    id="max-phases"
                    type="number"
                    min={1}
                    value={settings.max_concurrent_vuln_phases}
                    onChange={(e) =>
                      setSettings({ ...settings, max_concurrent_vuln_phases: Number(e.target.value) })
                    }
                  />
                  <p className="text-xs text-muted-foreground">同时运行的漏洞处理阶段数上限</p>
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="max-containers">最大容器数</Label>
                  <Input
                    id="max-containers"
                    type="number"
                    min={1}
                    value={settings.max_containers}
                    onChange={(e) =>
                      setSettings({ ...settings, max_containers: Number(e.target.value) })
                    }
                  />
                  <p className="text-xs text-muted-foreground">同时存活的 Docker 容器数上限</p>
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="container-memory">容器内存</Label>
                  <Input
                    id="container-memory"
                    value={settings.default_container_memory}
                    onChange={(e) =>
                      setSettings({ ...settings, default_container_memory: e.target.value })
                    }
                  />
                  <p className="text-xs text-muted-foreground">如 512m、1g</p>
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="container-cpu">容器 CPU</Label>
                  <Input
                    id="container-cpu"
                    type="number"
                    step={0.1}
                    min={0.1}
                    value={settings.default_container_cpus}
                    onChange={(e) =>
                      setSettings({ ...settings, default_container_cpus: Number(e.target.value) })
                    }
                  />
                  <p className="text-xs text-muted-foreground">CPU 核心数（可为小数）</p>
                </div>
              </div>
              <div className="flex items-center gap-3">
                <Button onClick={save} disabled={busy}>
                  {busy ? '保存中…' : '保存设置'}
                </Button>
                {saved && <span className="text-sm text-green-400">已保存 ✓</span>}
                {error && <span className="text-sm text-destructive">{error}</span>}
              </div>
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">{error ?? '加载中…'}</p>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
