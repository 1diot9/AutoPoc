# AutoPoc 漏洞库 MCP（`autopoc-vuln-kb`）工具手册

供 Codex / Cursor 等 Agent 在**已确定组件 / 漏洞类型**后查询 **completed** 知识库：检索 → Nuclei 筛命中 →（可选）跑 PoC → 读报告 / PoC 自行适配。

**不做指纹识别**；不负责编写 Nuclei 模板。全文经 MCP 拉取（可分页），**不暴露本机绝对路径**。`run_nuclei` / `run_poc` 仅对**已授权目标**使用。

同能力的终端入口见 [`autopoc-kb-cli/`](../autopoc-kb-cli/)（kb-only；子命令为 kebab-case，如 `search-vulns`）。**`run-poc` / `run-nuclei` 立刻返回 `job_id`，须再 `get-poc-result` / `get-nuclei-result` 手动轮询**（与 MCP 相同；可选 `--wait` 本进程阻塞）。

---

## 启动

### 本机 stdio

```bash
# Linux / macOS
./scripts/kb/vuln-kb-mcp.sh

# Windows
scripts\kb\vuln-kb-mcp.cmd
```

Codex `~/.codex/config.toml`：

```toml
[mcp_servers.autopoc-vuln-kb]
command = "/absolute/path/to/AutoPoc/scripts/kb/vuln-kb-mcp.sh"
args = []
```

### 团队 HTTP

```bash
AUTOPOC_KB_TOKEN=your-secret ./scripts/kb/vuln-kb-mcp.sh \
  --transport http --host 0.0.0.0 --port 8765
```

客户端：`http://<host>:8765/mcp`，Header `Authorization: Bearer your-secret`（也支持 `?token=`）。也可在前端 **设置 → 漏洞库 MCP** 启停。

---

## 推荐工作流

```
0. list_components       →（可选）不知组件标签时先列出 / 模糊搜
1. search_vulns          → 候选 vuln_id
2. run_nuclei            → 立刻拿到 job_id
3. get_nuclei_result     → 轮询至 status=done，看 results[].hit
4. get_poc_meta          →（可选）看可跑脚本与 CLI flag
5. run_poc               → 立刻拿到 job_id
6. get_poc_result        → 轮询至 done/failed
7. get_vuln / get_artifact → 读报告与 PoC，自行适配交付物
```

所有工具返回值均为 **JSON 字符串**（服务端 `json.dumps`）；错误统一为：

```json
{
  "error": true,
  "code": "not_found",
  "message": "vulnerability not found"
}
```

常见 `code`：`not_found`、`bad_request`、`ambiguous`、`io_error`。

---

## 工具一览

| 工具 | 同步/异步 | 用途 |
|------|-----------|------|
| [`list_components`](#0-list_components) | 同步 | 列出 / 模糊搜组件标签 |
| [`search_vulns`](#1-search_vulns) | 同步 | 检索 completed 条目 |
| [`run_nuclei`](#2-run_nuclei) | 异步启动 | 后台 Nuclei 扫描 |
| [`get_nuclei_result`](#3-get_nuclei_result) | 同步查询 | 轮询；运行中仅 status，完成后返回命中 |
| [`get_poc_meta`](#4-get_poc_meta) | 同步 | 可运行 `.py` 与 CLI flag |
| [`run_poc`](#5-run_poc) | 异步启动 | 后台执行 PoC |
| [`get_poc_result`](#6-get_poc_result) | 同步查询 | 轮询 PoC 结果 |
| [`get_vuln`](#7-get_vuln) | 同步 | 元数据 + 相对路径文件清单 |
| [`get_artifact`](#8-get_artifact) | 同步 | 按 path 读产物文本（可分页） |

---

## 0. `list_components`

列出 completed 知识库中的**不重复组件标签**及条目数。不知 `search_vulns` 该传什么 `component` 时先用本工具。

### 参数

| 参数 | 类型 | 默认 | 说明 |
|------|------|------|------|
| `q` | string \| null | `null` | 组件名模糊关键词（子串，不区分大小写）；省略则列出全部 |
| `limit` | int | `0` | 返回条数上限；`0` 表示不截断 |

### 示例输入

列出全部：

```json
{}
```

模糊搜：

```json
{
  "q": "spring",
  "limit": 20
}
```

### 示例输出

```json
{
  "count": 2,
  "total": 2,
  "limit": null,
  "q": "spring",
  "status_filter": "completed",
  "items": [
    {"component": "spring-cloud-gateway", "count": 3},
    {"component": "spring-framework", "count": 8}
  ]
}
```

`items[].component` 可直接作为 `search_vulns(component=…)` 的参数。

---

## 1. `search_vulns`

检索漏洞库；**固定** `status=completed`；严重度默认 `critical`。

### 参数

| 参数 | 类型 | 默认 | 说明 |
|------|------|------|------|
| `q` | string \| null | `null` | 自由文本，模糊匹配 identifier / title / summary / component |
| `component` | string \| null | `null` | 组件标签，如 `confluence`、`activemq` |
| `severity` | string \| null | `"critical"` | 逗号或 `+` 分隔，如 `critical,high`；不区分大小写 |
| `limit` | int | `10` | 返回条数，范围 1–50 |

### 示例输入

```json
{
  "component": "confluence",
  "severity": "critical,high",
  "limit": 3
}
```

或按 CVE / 关键词：

```json
{
  "q": "CVE-2024-21683",
  "severity": "critical,high,medium",
  "limit": 5
}
```

### 示例输出

列表项为身份字段，**不含** `summary`（减少候选列表 token；需要简介时调 [`get_vuln`](#7-get_vuln)）。`q` 仍可模糊匹配库内 `summary`。

```json
{
  "count": 3,
  "total": 12,
  "limit": 3,
  "status_filter": "completed",
  "severity_filter": ["critical", "high"],
  "items": [
    {
      "id": 365,
      "identifier": "CVE-2024-21683",
      "title": "Confluence Data Center & Server 认证 RCE",
      "component": "confluence",
      "vuln_type": "rce",
      "severity": "critical"
    },
    {
      "id": 363,
      "identifier": "CVE-2024-21674",
      "title": "Confluence Data Center & Server 未授权 RCE",
      "component": "confluence",
      "vuln_type": "rce",
      "severity": "critical"
    }
  ]
}
```

`count` 为本页返回条数；`total` 为当前过滤条件下的匹配总数（不受 `limit` 截断）。

后续工具一律使用 `items[].id` 作为 `vuln_id`。

---

## 2. `run_nuclei`

启动后台 Nuclei 扫描，**立刻**返回 `job_id`。用 [`get_nuclei_result`](#3-get_nuclei_result) 轮询。

### 参数

| 参数 | 类型 | 默认 | 说明 |
|------|------|------|------|
| `vuln_ids` | int[] | （必填） | 漏洞库 ID 列表；最多 **10** 条漏洞（按条数，不按展开后的 yaml 模板数） |
| `target` | string | （必填） | 目标 URL/host；多目标时换行分隔 |
| `extra_flags` | string \| null | `null` | 附加 nuclei CLI（按空白拆分透传，勿含 shell 元字符），如 `"-rate-limit 50"` |
| `timeout` | int \| null | `300` | 整批超时秒数，范围 1–3600（按有模板的条目均分） |

### 示例输入

```json
{
  "vuln_ids": [365, 363],
  "target": "http://127.0.0.1:8090",
  "extra_flags": "-rate-limit 50",
  "timeout": 300
}
```

多目标：

```json
{
  "vuln_ids": [365],
  "target": "http://10.0.0.1:8090\nhttp://10.0.0.2:8090"
}
```

### 示例输出

```json
{
  "job_id": "a1b2c3d4e5f6789012345678abcdef01",
  "message": "已启动后台扫描；用 get_nuclei_result(job_id) 轮询，完成后看 results[].hit。"
}
```

### 错误示例（条数超限）

```json
{
  "error": true,
  "code": "bad_request",
  "message": "vuln_ids too many (max 10, got 11)"
}
```

---

## 3. `get_nuclei_result`

查询异步 Nuclei 任务。`status`：`running` | `done` | `failed`。  
**未全部完成时只返回** `job_id` + `status=running`（不含 `results` / 进度字段），避免轮询反复输出增量结果。  
`status=done|failed` 时才返回完整快照；`results` **仅含**漏洞身份与是否命中（无原始 nuclei dump）。

### 参数

| 参数 | 类型 | 说明 |
|------|------|------|
| `job_id` | string | `run_nuclei` 返回的 `job_id` |

### 示例输入

```json
{
  "job_id": "a1b2c3d4e5f6789012345678abcdef01"
}
```

### 示例输出（运行中）

```json
{
  "job_id": "a1b2c3d4e5f6789012345678abcdef01",
  "status": "running"
}
```

### 示例输出（全部完成）

```json
{
  "job_id": "a1b2c3d4e5f6789012345678abcdef01",
  "status": "done",
  "target": ["http://127.0.0.1:8090"],
  "total": 2,
  "completed": 2,
  "hit_count": 1,
  "results": [
    {
      "vuln_id": 365,
      "identifier": "CVE-2024-21683",
      "title": "Confluence Data Center & Server 认证 RCE",
      "hit": true
    },
    {
      "vuln_id": 363,
      "identifier": "CVE-2024-21674",
      "title": "Confluence Data Center & Server 未授权 RCE",
      "hit": false
    }
  ],
  "error": null
}
```

### 条目可选字段

| 字段 | 说明 |
|------|------|
| `skipped` + `reason` | 跳过（如无 nuclei 模板） |
| `timed_out` | 该条超时 |
| `error` | 该条执行错误信息 |

```json
{
  "vuln_id": 100,
  "identifier": "CVE-XXXX-YYYY",
  "title": "…",
  "hit": false,
  "skipped": true,
  "reason": "无 nuclei 模板"
}
```

### 任务不存在

```json
{
  "error": true,
  "code": "not_found",
  "message": "nuclei job not found or expired"
}
```

---

## 4. `get_poc_meta`

列出可运行的 Python PoC 及精简 CLI 参数（仅 `flag` / `required` / `arg_type` / `help`）。  
供 `run_poc` 的 `args` 键名对齐。

### 参数

| 参数 | 类型 | 说明 |
|------|------|------|
| `vuln_id` | int | 漏洞库内部数字 ID |

### 示例输入

```json
{
  "vuln_id": 365
}
```

### 示例输出

```json
{
  "vuln_id": 365,
  "identifier": "CVE-2024-21683",
  "scripts": [
    {
      "path": "cve_2024_21683.py",
      "description": "CVE-2024-21683 - Confluence Data Center & Server 认证 RCE 验证脚本\n通过 Code 宏语言文件上传 → Nashorn JS 引擎执行 → 任意命令执行",
      "args": [
        {
          "flag": "--target",
          "required": true,
          "arg_type": "str",
          "help": "Confluence 目标 URL"
        },
        {
          "flag": "--username",
          "required": false,
          "arg_type": "str",
          "help": "Confluence 管理员用户名"
        },
        {
          "flag": "--password",
          "required": false,
          "arg_type": "str",
          "help": "Confluence 管理员密码"
        },
        {
          "flag": "--cmd",
          "required": false,
          "arg_type": "str",
          "help": "要执行的命令（默认: id）"
        }
      ]
    }
  ]
}
```

`scripts[].path` 可传给 `run_poc` 的 `script`（相对 `poc/`）。省略 `script` 时服务端按偏好选默认脚本。

---

## 5. `run_poc`

启动后台 PoC，**立刻**返回 `job_id`。用 [`get_poc_result`](#6-get_poc_result) 轮询。  
会在本机**真实发起网络请求**。

### 参数

| 参数 | 类型 | 默认 | 说明 |
|------|------|------|------|
| `vuln_id` | int | （必填） | 漏洞库 ID |
| `args` | object | （必填） | CLI flag 键值；键须以 `-` 开头且与 `get_poc_meta` 的 `flag` 一致 |
| `script` | string \| null | `null` | 相对 `poc/` 的 `.py`；省略则选默认脚本 |
| `timeout` | int \| null | 服务配置 | 超时秒数，范围 1–600 |

`args` 约定：

- 字符串 / 数字：传 `--flag value`
- `true`（bool）：只传 flag，不带值（适合 `--check` 一类开关）
- `false` / `null`：通常表示不传该 flag

### 示例输入

```json
{
  "vuln_id": 365,
  "script": "cve_2024_21683.py",
  "args": {
    "--target": "http://127.0.0.1:8090",
    "--username": "admin",
    "--password": "admin",
    "--cmd": "id"
  },
  "timeout": 120
}
```

带布尔开关的通用形态：

```json
{
  "vuln_id": 42,
  "args": {
    "--url": "http://victim:8080",
    "--check": true
  }
}
```

### 示例输出

```json
{
  "job_id": "f0e1d2c3b4a5968778695a4b3c2d1e0f",
  "message": "已启动后台 PoC；用 get_poc_result(job_id) 轮询结果。"
}
```

### 错误示例（args 非法）

```json
{
  "error": true,
  "code": "bad_request",
  "message": "args must be an object of CLI flags"
}
```

---

## 6. `get_poc_result`

查询异步 PoC 任务。`status`：`running` | `done` | `failed`。完成后含 `command` / `exit_code` / `stdout` / `stderr`。

### 参数

| 参数 | 类型 | 说明 |
|------|------|------|
| `job_id` | string | `run_poc` 返回的 `job_id` |

### 示例输入

```json
{
  "job_id": "f0e1d2c3b4a5968778695a4b3c2d1e0f"
}
```

### 示例输出（运行中）

```json
{
  "job_id": "f0e1d2c3b4a5968778695a4b3c2d1e0f",
  "status": "running",
  "vuln_id": 365,
  "identifier": "CVE-2024-21683",
  "command": [],
  "exit_code": null,
  "timed_out": false,
  "stdout": "",
  "stderr": "",
  "max_output_chars": 50000,
  "error": null
}
```

### 示例输出（完成）

```json
{
  "job_id": "f0e1d2c3b4a5968778695a4b3c2d1e0f",
  "status": "done",
  "vuln_id": 365,
  "identifier": "CVE-2024-21683",
  "command": [
    "python",
    "cve_2024_21683.py",
    "--target",
    "http://127.0.0.1:8090",
    "--username",
    "admin",
    "--password",
    "admin",
    "--cmd",
    "id"
  ],
  "exit_code": 0,
  "timed_out": false,
  "stdout": "[+] 登录成功\n[+] 命令执行结果: uid=0(root) gid=0(root)\n",
  "stderr": "",
  "max_output_chars": 50000,
  "error": null
}
```

### 示例输出（失败）

```json
{
  "job_id": "f0e1d2c3b4a5968778695a4b3c2d1e0f",
  "status": "failed",
  "vuln_id": 365,
  "identifier": "CVE-2024-21683",
  "command": [],
  "exit_code": null,
  "timed_out": false,
  "stdout": "",
  "stderr": "",
  "max_output_chars": 50000,
  "error": "script path not allowed"
}
```

### 任务过期

```json
{
  "error": true,
  "code": "not_found",
  "message": "poc job not found or expired"
}
```

---

## 7. `get_vuln`

获取单条漏洞元数据与相对路径产物清单（**不含绝对路径**）。  
`files` 当前列出 `report` / `poc`；`nuclei` / `exp` 仍可通过 [`get_artifact`](#8-get_artifact) 按相对路径读取。

### 参数

| 参数 | 类型 | 说明 |
|------|------|------|
| `vuln_id` | int | 漏洞库内部数字 ID |

### 示例输入

```json
{
  "vuln_id": 365
}
```

### 示例输出

```json
{
  "id": 365,
  "identifier": "CVE-2024-21683",
  "title": "Confluence Data Center & Server 认证 RCE",
  "summary": "Confluence Data Center & Server 5.2 引入的 RCE 漏洞，已认证攻击者无需用户交互即可执行任意代码。受影响版本 7.19.0-7.19.24、7.20.0-7.20.3、8.0.0-8.5.11、8.6.0-8.6.2、8.9.0-8.9.3。",
  "component": "confluence",
  "vuln_type": "rce",
  "severity": "critical",
  "source_url": "https://nvd.nist.gov/vuln/detail/CVE-2024-21683",
  "affected_versions": "7.19.0-7.19.24, 7.20.0-7.20.3, 8.0.0-8.5.11, 8.6.0-8.6.2, 8.9.0-8.9.3",
  "files": {
    "report": [
      { "path": "report.md", "size": 5927 }
    ],
    "poc": [
      { "path": "README.md", "size": 2654 },
      { "path": "cve_2024_21683.py", "size": 14105 }
    ]
  }
}
```

---

## 8. `get_artifact`

按相对 `path` 读取产物文本（自动判定 `kind`：`report` / `poc` / `nuclei` / `exp`）。  
若 `truncated=true`，用 `offset=next_offset` 续读。**不要**用本机绝对路径 `Read`。

### 参数

| 参数 | 类型 | 默认 | 说明 |
|------|------|------|------|
| `vuln_id` | int | （必填） | 漏洞库 ID |
| `path` | string | （必填） | 相对路径，如 `report.md`、`cve_2024_21683.py`；跨 kind 唯一匹配 |
| `offset` | int | `0` | 字符偏移；取上次返回的 `next_offset` |
| `max_chars` | int | `30000` | 本次最多返回字符数；`0` 表示按大块分页 |
| `full` | bool | `false` | `true` 时按更大分块（仍可能 truncated） |

### 示例输入（首段）

```json
{
  "vuln_id": 365,
  "path": "report.md",
  "offset": 0,
  "max_chars": 400
}
```

### 示例输出（截断）

```json
{
  "vuln_id": 365,
  "identifier": "CVE-2024-21683",
  "kind": "report",
  "path": "report.md",
  "offset": 0,
  "next_offset": 400,
  "max_chars": 400,
  "total_chars": 3975,
  "truncated": true,
  "content": "# CVE-2024-21683：Confluence Data Center & Server 认证 RCE\n\n## 漏洞概述\n\n| 项目 | 内容 |\n|------|------|\n| CVE 编号 | CVE-2024-21683 |\n| 漏洞类型 | 远程代码执行（RCE） |\n……"
}
```

### 示例输入（续读）

```json
{
  "vuln_id": 365,
  "path": "report.md",
  "offset": 400,
  "max_chars": 400
}
```

### 示例输出（读完）

```json
{
  "vuln_id": 365,
  "identifier": "CVE-2024-21683",
  "kind": "report",
  "path": "report.md",
  "offset": 3600,
  "next_offset": null,
  "max_chars": 400,
  "total_chars": 3975,
  "truncated": false,
  "content": "……报告末尾内容……"
}
```

读 PoC 脚本：

```json
{
  "vuln_id": 365,
  "path": "cve_2024_21683.py"
}
```

路径歧义时：

```json
{
  "error": true,
  "code": "ambiguous",
  "message": "path 'xxx.py' matches multiple kinds (poc, exp); rename/disambiguate or pick a unique relative path"
}
```

---

## 端到端示例（伪代码）

```text
# 0. （可选）不知组件标签时先模糊搜
list_components(q="confluence")
# → items[].component = "confluence"

# 1. 按组件检索
search_vulns(component="confluence", severity="critical,high", limit=10)
# → items[].id = [365, 363, ...]

# 2. 对授权目标跑 nuclei
run_nuclei(vuln_ids=[365, 363], target="http://lab:8090")
# → job_id = "aaa..."

# 3. 轮询直到 done
loop:
  get_nuclei_result(job_id="aaa...")
  until status in (done, failed)
# → hit 的 vuln_id = 365

# 4. 看 PoC CLI
get_poc_meta(vuln_id=365)
# → flag: --target, --username, ...

# 5. 异步验证（仅授权目标）
run_poc(vuln_id=365, args={"--target": "http://lab:8090", "--username": "admin", "--password": "admin"})
# → job_id = "bbb..."

get_poc_result(job_id="bbb...")
# → exit_code / stdout

# 6. 读报告与脚本，自行适配交付物（勿 verbatim 照搬）
get_vuln(vuln_id=365)
get_artifact(vuln_id=365, path="report.md")
get_artifact(vuln_id=365, path="cve_2024_21683.py")
```

---

## 相关限制与约定

| 项 | 值 / 说明 |
|----|-----------|
| 检索状态 | 固定 `completed` |
| 默认严重度 | `critical` |
| `list_components` limit | 默认 `0`（不截断） |
| `search_vulns` limit | 默认 10，最大 50 |
| Nuclei 单次规则上限 | 10（vuln 条数与模板展开总数） |
| Nuclei 默认超时 | 300s（整批） |
| PoC 超时 | 默认取服务配置，最长 600s |
| `get_artifact` 默认块 | 30000 字符 |
| 产物语言 | `report.md` 全文中文；PoC 为通用 Python CLI |
| 安全 | 仅授权目标；勿依赖宿主绝对路径 |

实现入口：`backend/app/mcp/vuln_kb_server.py`、`backend/app/services/vuln_kb.py`。  
产物格式见 [`templates/artifact-format.md`](../templates/artifact-format.md)、[`templates/enten-format.md`](../templates/enten-format.md)。
