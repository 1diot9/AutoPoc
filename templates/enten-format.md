# Enten exp 格式（AutoPoc 产物）

Enten exp 是 **一对一双文件**：`.go` 负责真正执行，`.yml` 负责前端表单渲染。二者字段必须对齐。

与 PoC 有重合，但利用更深入，且需满足本格式以便集成到 Enten 工具。

## AutoPoc 目录约定

产物平铺在漏洞目录的 `exp/` 下（**不**套 `{app}/` 子目录）：

```
exp/
├── app.go       # 可选，定义 const AppName
├── xxx.go       # 执行逻辑（Info / Attacks / Execute + init）
└── xxx.yml      # 前端渲染配置（与 Go 镜像）
```

文件内容里：`package` 名、`AppName`、`info.app` 三者应对齐。集成到 Enten 仓库时可再按 `modules/exps/{app}/` 归类。

---

## 1. YML：前端框渲染

```yaml
info:
  name: CVE-2021-21974          # 模块唯一名
  app: esxi                     # 所属应用（与 Go AppName 一致）
  author: autopoc
  version: 1.0.0
  vul_type: RCE                 # 漏洞类型
  severity: critical            # 严重级别
  version_detect: "..."         # 影响版本描述
  vul_id: CVE-2021-21974        # 可选
  reference: https://...        # 可选
  default_config:               # 模块默认配置
    timeout: 120s
    user_agent: "..."

attacks:
  - name: check                 # 攻击动作名（与 Execute 的 attackName 对应）
    alias: 漏洞检测             # 前端展示名
  - name: exploit
    alias: 命令执行
    config:                     # 该攻击覆盖默认配置
      timeout: 300s
    args:                       # 表单字段
      - key: cmd                # 参数键（与 params["cmd"] 对应）
        title: 命令             # 表单项标题
        type: string            # string | textarea
        default_value: "..."
        required: true
        tips: 提示文案          # 可选
```

要点：

- `attacks[].name` ↔ Go `Execute(..., attackName, ...)` 分支
- `args[].key` ↔ `params[key]`
- `type` 目前：`string`、`textarea`
- 无参数攻击（如 `check`）可只写 `name` + `alias`

---

## 2. Go：真正执行

模块需实现三方法，并在 `init` 注册：

```go
type XxxModule struct{}

func (m *XxxModule) Info() core.ModuleInfo { ... }
func (m *XxxModule) Attacks() []core.Attack { ... }
func (m *XxxModule) Execute(
    ctx context.Context,
    target core.Target,
    attackName string,
    params map[string]any,
    emitter core.EventEmitter,
) *core.ExpResult { ... }

func init() {
    module := &XxxModule{}
    core.RegisterFuncs(AppName, module.Info, module.Attacks, module.Execute)
}
```

| 方法 | 作用 |
|------|------|
| `Info()` | 元信息，对应 yml 的 `info` |
| `Attacks()` | 攻击列表与参数定义，对应 yml 的 `attacks` |
| `Execute()` | 按 `attackName` 分支执行，读 `params`，经 `emitter` 打日志，返回 `*core.ExpResult` |

执行侧常用约定：

- 配置三层合并后注入：`params[core.ParamConfigKey]` → `core.Config`（timeout / UA / proxy / headers）
- 参数用 `args.StringParam(params, "key", default)` 或直接取 `params["key"]`
- 目标用 `target.Address` / `target.Host` / `target.Port`
- 结果：`Success`、`Summary`、`Error`、`Details`、`Result`（`Result` 可给攻击链下游引用）
- 事件：`emitter.Emit(core.EventInfo|Success|Warning|Debug|..., msg, ...)`
- HTTP 优先使用 `enten/pkg/http`

建议至少提供：

1. `check`（或 `detect`）——漏洞检测
2. 实际利用动作（如 `exploit` / `cmd`）——带必要表单参数

---

## 对应关系一句话

**yml 只描述「叫什么、有哪些攻击、表单怎么画」；go 用同名 `Info`/`Attacks` 声明元数据，在 `Execute` 里按 `attackName` + `params` 真正打目标。** 两边 `name` / `attacks.name` / `args.key` 必须一致。
