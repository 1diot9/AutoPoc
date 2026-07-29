# Enten exp 格式（AutoPoc 产物）

Enten exp 是 **一对一双文件**：`.go` 负责真正执行，`.yml` 负责前端表单渲染。二者字段必须对齐。

## 定位：深度利用（相对 PoC）

| 产物 | 职责 |
|------|------|
| PoC（Python） | **通用验证脚本**：对任意可达目标做存在性/可利用性验证（CLI 传目标，不绑定容器靶场） |
| Enten exp | **深度利用**：面向实战集成，暴露可组合的攻击动作与参数 |

Exp **不是** PoC 的 Go 翻译。应在已确认利用链上做更深一层的能力封装，而不是只跑一遍 `whoami`。

### 代码执行类漏洞（强制）

若漏洞类型可达成代码执行——典型包括但不限于 **RCE、反序列化、SSTI、表达式注入、JNDI/LDAP 注入、模板注入、脚本引擎滥用** 等——Enten exp **必须**提供「执行任意代码」能力，而不是仅封装固定命令字符串。

推荐（优先）做法：

1. 提供攻击动作（如 `bytecode` / `exec` / `load`），表单参数接收 **自定义 base64 编码的字节码 / 类文件 / 序列化载荷 / 脚本正文** 等。
2. 在 `Execute` 中解码后，通过该漏洞的真实利用路径加载并执行（defineClass、反序列化 gadget、SSTI payload 嵌入等——以漏洞机制为准）。
3. 可选再提供便捷的 `cmd`（命令执行）或 `check`（检测），但 **不能用「仅 cmd」替代任意代码加载**。

非代码执行类（如纯信息泄露、未授权读文件且无法升到代码执行）按实际影响设计攻击动作即可，不强行做字节码加载。

---

## AutoPoc 目录约定

产物按 Enten 集成布局写在漏洞目录的 `exp/{组件名}/` 下（`{组件名}` = `info.app` / `AppName` / 漏洞 `component`，三者应对齐）：

```
exp/
└── {组件名}/              # 如 activemq、ecology9、n8n
    ├── app.go             # 可选，定义 const AppName
    ├── {模块名}.go        # 执行逻辑（Info / Attacks / Execute + init）
    └── {模块名}.yml       # 前端渲染配置（与 Go 镜像，文件名完全一致）
```

**模块文件命名规则（`.go` 与 `.yml` 文件名完全相同）：**
- 有 CVE 编号：`cve_{年}_{编号}.go`，全小写下划线（如 `cve_2023_46604.go`）
- 无 CVE 编号：`{漏洞功能描述}.go`（如 `python_sandbox_escape.go`、`form_ssti_rce.go`）
- 与 PoC 主入口文件名主干对齐（`cve_2023_46604.py` ↔ `cve_2023_46604.go`）
- **禁止**平铺于 `exp/` 根目录，必须有组件子目录

打包下载时 zip 内同样为 `{组件名}/xxx.go` + `xxx.yml`，可直接落到 Enten 的 `modules/exps/`。兼容旧平铺文件（`exp/*.go`）；下载时仍会包进 `{组件名}/`。

文件内容里：`package` 名、`AppName`、`info.app`、目录名四者应对齐。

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
  - name: bytecode              # 代码执行类：加载自定义字节码
    alias: 加载字节码
    config:
      timeout: 300s
    args:
      - key: bytecode_b64       # base64 编码的自定义字节码 / 类 / 载荷
        title: Base64 字节码
        type: textarea
        required: true
        tips: 自定义 Java 字节码或利用链载荷的 base64；解码后经漏洞路径加载执行
  - name: cmd                   # 可选便捷动作，不能替代 bytecode
    alias: 命令执行
    args:
      - key: cmd
        title: 命令
        type: string
        default_value: "id"
        required: true
```

要点：

- `attacks[].name` ↔ Go `Execute(..., attackName, ...)` 分支
- `args[].key` ↔ `params[key]`
- `type` 目前：`string`、`textarea`（长 base64 用 `textarea`）
- 无参数攻击（如 `check`）可只写 `name` + `alias`
- 代码执行类：至少有一个接收自定义 base64 载荷的攻击动作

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
- 代码执行类：对 base64 参数 `encoding/base64` 解码后走真实利用路径；不要把「固定写死的一段命令」冒充任意代码执行

建议攻击组合：

1. `check`（或 `detect`）——漏洞检测
2. **代码执行类必选**：`bytecode` / `exec` / `load` 等——接收自定义 base64 字节码/载荷并执行
3. 可选：`cmd` 等便捷动作

---

## 对应关系一句话

**yml 只描述「叫什么、有哪些攻击、表单怎么画」；go 用同名 `Info`/`Attacks` 声明元数据，在 `Execute` 里按 `attackName` + `params` 真正打目标。** 两边 `name` / `attacks.name` / `args.key` 必须一致。代码执行类漏洞的 exp 必须以可加载自定义 base64 载荷的方式暴露任意代码执行能力。
