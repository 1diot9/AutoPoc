# AutoPoc

本机单用户工具：发现可 Docker 复现的组件漏洞 →（可选）Docker 靶场 → 复现并产出报告 / PoC / Nuclei / Enten exp。Java / Node.js / Python / PHP 走远程调试 MCP；Go / Ruby / Rust / .NET 等其它语言走基础复现（模型自行搭场与验证）。

支持两类任务：

| 类型 | 入口 | 流程 |
|------|------|------|
| **开源** | 任务列表 → 自然语言收集 | `discover` 建档；`docker` / `poc` 由全局自动模式或漏洞详情手动触发 |
| **闭源** | 任务列表 → 闭源添加 | 上传文档 + 靶场 URL（+ 可选提示词）→ 判别建档后**任务内自动**跑 `poc`（无 docker / 动态调试）；全局自动模式**排除**闭源漏洞 |

---

## 要求

- Python 3.11+
- Node 20+
- Docker Desktop / Docker Engine（开源靶场阶段需要）
- 本机已安装并登录可用的 `codex` CLI
- Codex 调试 MCP（`Java-debug-mcp` / `Node-debug-mcp` / `Python-debug-mcp` / `Php-debug-mcp`）写在 `~/.codex/config.toml` 或 `~/.cursor/mcp.json`；AutoPoc **按语言按需注入**，不会把宿主里所有 MCP 全量带进每次 `codex exec`
- 可选：`nuclei`（PoC 阶段自测模板；前端「漏洞利用」页批量扫描也需要）

---

## 启动

**一键启动 / 停止**（仓库根目录，Windows 与 Linux 通用一套）

```bash
# macOS / Linux
./start.sh                    # 启动前后端（仅本机 127.0.0.1）
./start.sh --host 0.0.0.0     # 对所有网卡开放（局域网可访问）
./start.sh --reload           # 开启 uvicorn 热重载（改代码时用）
./start.sh --api-port 5192 --ui-port 5191
./stop.sh                     # 停止前后端
```

```bat
REM Windows：双击 start.cmd / stop.cmd，或在 cmd 里执行
start.cmd
start.cmd --host 0.0.0.0
start.cmd --api-port 5192 --ui-port 5191
stop.cmd
```

> - Windows 启动后窗口会**停在「按任意键继续」**，方便看清 API / UI 端口；按键后窗口关闭，前后端在后台**隐藏运行**（任务栏不留黑框）。脚本 / CI 里调用请设 `AUTOPOC_NO_PAUSE=1` 跳过等待。`stop.cmd` 行为相同。
> - 前台调试：`./start.sh --reload`（或 `start.cmd --reload`）即可边改边看；日志在 `.run/backend.log`、`.run/frontend.log`。

- API: http://127.0.0.1:5092 （健康检查 `/api/health`）
- UI: http://127.0.0.1:5091
- 启动时会在 `backend/.venv` 创建（或复用）Python 虚拟环境并安装依赖；当前 pip 源失败时会依次改用阿里云镜像、官方 PyPI
- 端口冲突时用 `--api-port` / `--ui-port` 指定，例如 `start.cmd --api-port 5192 --ui-port 5191`（`stop` 会按 `.run/ports` 记录清理）
- 绑定 `0.0.0.0` 时，可用本机局域网 IP 从其他设备访问；本工具**无登录鉴权**，勿对公网裸暴露

---

## 前端页面

| 路由 | 说明 |
|------|------|
| `/` 漏洞列表 | 全局漏洞浏览、筛选、详情（报告 / PoC / Nuclei / Exp）、手动触发 docker/poc、一键复现、**导出知识库**（`kb/{slug}/` zip，可选 docker / exp / docs） |
| `/auto` 自动模式 | 对未 `completed` 的开源漏洞排队跑 `docker` → `poc` |
| `/exploit` 漏洞利用 | 按组件筛选，对已有产物批量跑 Nuclei / Python PoC（仅授权目标） |
| `/containers` 容器监控 | 查看 / 停止 `autopoc-*` 靶场容器 |
| `/jobs` 任务列表 | 创建开源收集或闭源添加；查看任务日志与文档 |
| `/settings` 设置 | 容器资源、PoC Observer、代理池、漏洞库 MCP、**知识库导入/同步**、日志清理、跨机迁移/备份 |

---

## 流水线

| 阶段 | 职责 | 主要产物 |
|------|------|----------|
| `discover` | 按任务收集/建档漏洞（NL 为两轮：Codex 自搜 → GHSA 脚本补漏） | `data/jobs/{id}/discover/vulnerabilities.json` |
| `docker` | 为单漏洞搭最小靶场（Java JDWP / Node `--inspect` / Python debugpy / PHP Xdebug；其它语言仅业务端口） | `vulns/{id}/docker/`、`env.json`、Dockerfile |
| `poc` | 复现并写产物（开源：有 debug MCP 则优先用；否则 HTTP/`docker exec`/公开 PoC） | `report.md`、`poc/`、`nuclei/*.yaml`、`exp/` |

### 开源 vs 闭源

- **开源**（`natural_language`）：创建只做 **discover**；`docker` / `poc` 由 `/auto` 或漏洞详情手动触发。两轮 Codex——先自行检索建档，再自动启动第二轮调用 `tools/discover/ghsa_crawl.py`（GitHub Advisories，近 3 年，默认 maven/npm/pip/composer/go/nuget/rubygems/rust，相对已有列表去重）核验合并。可选环境变量 `GITHUB_TOKEN`（或 `GH_TOKEN`）提高 GHSA API 限额。
- **闭源**（`closed_source`）：文档落在 `data/jobs/{id}/docs/`；正式 `identifier` 为 `CS-{job_id}-{seq}`（可编辑 `aliases`）；建档后任务内自动 `poc`，**不搭 docker、不用 shell/动态调试**；全局 `/auto` **不纳入**闭源条目。

### 语言生态与调试

| 生态 | Discover 范围 | 靶场调试端口（常见） | MCP |
|------|---------------|----------------------|-----|
| Java / JVM | JVM 库、Java 中间件 | JDWP `5005` | `Java-debug-mcp` |
| Node.js | npm 包、Node 中间件/框架 | `--inspect` `9229` | `Node-debug-mcp` |
| Python | PyPI、Django/Flask/FastAPI 等 | debugpy `5678` | `Python-debug-mcp` |
| PHP | Composer/Packagist、ThinkPHP/Laravel 等 | Xdebug 反向连接 `9003` | `Php-debug-mcp` |
| 其它 | 可 Docker 化的库 / 中间件 / 网络服务（Go、Ruby、Rust、.NET、C/C++ 等） | 不启用 | 无；基础复现 |

`env.json` 应写明 `runtime`：有调试 MCP 时用 `java` | `nodejs` | `python` | `php`；其它语言用短 slug（如 `go`）。  
PHP 靶场是 **Xdebug 3 反向连接**：容器连到宿主机 `xdebug_client_port`（常见 9003），`Php-debug-mcp` 的 `debug_attach` 在该端口监听；不要把 9003 当成容器对外映射的业务调试口。

容器命名：主服务 `autopoc-{slug}`，附属 `autopoc-{slug}-{service}`；`slug` 优先小写 CVE。

每次启动 Codex 时，流水线用 `-c mcp_servers.*.enabled` **只注入当前 poc 需要的调试 MCP**（按 `runtime`：java/nodejs/python/php；未知 runtime 以及 discover / docker / review / 补产出不注入，也不注入 `autopoc-vuln-kb`）。定义来自 `~/.codex/config.toml`，缺省时回退 `~/.cursor/mcp.json`。

https://github.com/1diot9/Java-debug-mcp

https://github.com/1diot9/Node-debug-mcp

https://github.com/1diot9/Python-debug-mcp

https://github.com/1diot9/Php-debug-mcp

### 产物约定

- `report.md`：**全文中文**（CVE/组件专有名词可保留英文）
- PoC：**Python（`.py`）通用验证脚本**（CLI 指定目标，不写死本机/容器地址）；`-h`、用户可见提示、注释、`poc/README.md` 用中文
- Nuclei：`nuclei/*.yaml`（`info` 可不强制中文；**先搜公开 nuclei-templates 再自建**）
- Enten exp：`exp/{组件名}/<module>.go` + 同名 `.yml`（深度利用；下载 zip 适配 Enten `modules/exps/`）
- **`poc` 标 `completed` 硬条件**：磁盘上齐套 `report.md` + 可运行 PoC + `nuclei/*.yaml` + Enten 配对 `.go`+`.yml`，且 `result.json` 中 `reproduction_result=success`、`nuclei_result=hit`。缺任一则 `failed`

完整规范：`templates/artifact-format.md`、`templates/enten-format.md`。Agent 侧细节见 `AGENTS.md`。

### 一键复现

漏洞详情 **PoC** Tab 上方可直接跑库内 Python 脚本：预填靶场 `target_url`，解析 argparse 参数。超时默认 `AUTOPOC_POC_RUN_TIMEOUT`（120s）。也可走「漏洞利用」页批量执行。

---

## 自动模式

前端 **`/auto`**：对全局**开源**漏洞中未 `completed` 的条目动态排队（严重度 → CVE 新鲜度），按设置中的「并发阶段数」并行 `docker` → `poc`；运行中新增漏洞也会纳入（不锁定启动快照）。

- 启动 / 停止：页面按钮，或 `/api/auto/start`、`/api/auto/stop`；事件 `/api/auto/events`；已完成分页 `/api/auto/completed`
- 状态：`running` / `stopping`；停止会取消活跃 Codex 进程
- 失败重试：`AUTOPOC_AUTO_MAX_RESUMES`（默认 2）：**docker 接续**、**poc 新开**（新开仍按磁盘完成度注入 focus 提示词）
- 摘要 / 事件：`data/auto/summary.json`、`data/auto/live.events.jsonl`
- 并发上限与手动 docker/poc **共用**「并发阶段数」

---

## 设置页能力

| 区块 | 作用 |
|------|------|
| **容器资源** | 并发阶段数、最大容器数、默认 CPU/内存（写入 DB，优先于环境变量默认值） |
| **PoC Observer** | PoC 长任务目标漂移审查：确认偏移才打断并注入纠偏消息；可配窗口轮次、最大打断次数、冷却 |
| **PoC 代理池** | 网页一键 / 批量跑 PoC 时轮换 HTTP(S) 代理；支持批量粘贴 |
| **漏洞库 MCP** | 启动/停止 HTTP 版 `autopoc-vuln-kb`（见下文） |
| **日志清理** | 按保留天数清理过期 live 日志等；可后台定时 |
| **知识库** | 导入社区/本机导出的 `kb/` zip；同步仓库根目录 `kb/`；贡献用 `scripts/kb/merge-kb` 合并进种子 zip 后提 PR |
| **跨机器迁移** | 导出/导入 `data/`（`app.db` + `jobs/` + `auto/`）tar.gz；定时备份到本地目录并保留最近 N 份 |

---

## 知识库贡献（`kb/`）

社区共享种子为仓库根 **`autopoc-kb-completed.zip`**（与运行时 `data/` 分离）：

1. 本机将漏洞做到 `completed` 后，漏洞列表 **导出知识库**（或选中 / 详情单条）；可勾选 docker 靶场 / Enten / 闭源 docs。勾选 docker 的开源条目导入后可直接启动靶场
2. 在 fork 根目录用脚本合并进种子包（打印新增漏洞清单，默认按 identifier 补缺不覆盖）：

   ```bash
   ./scripts/kb/merge-kb.sh path/to/your-export.zip
   ```

3. 审阅清单、闭源脱敏后，提交更新后的 `autopoc-kb-completed.zip` 开 PR
4. 他人 pull 后：空库首次启动会导入该 zip；也可在设置页手动导入 / 同步仓库 `kb/`

规范与脱敏说明见 [`docs/kb.md`](docs/kb.md)。整库搬家仍用「跨机器迁移」tar.gz。

## 环境变量（可选，前缀 `AUTOPOC_`）

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `AUTOPOC_HOST` / `AUTOPOC_PORT` | `127.0.0.1` / `5092` | API 监听 |
| `AUTOPOC_CODEX_BIN` | `codex` | Codex CLI 路径 |
| `AUTOPOC_CODEX_MODEL` | 空 | 指定 model |
| `AUTOPOC_CODEX_BASE_URL` | 空 | 自定义 OpenAI 兼容端点（空则用 `~/.codex/config.toml`） |
| `AUTOPOC_CODEX_WIRE_API` | `responses` | `responses` \| `chat`（`chat` 时 Codex 经本地透明代理转 Responses） |
| `AUTOPOC_WIRE_GATEWAY_PORT` | `18765` | Chat→Responses 透明代理监听端口（仅 `127.0.0.1`） |
| `AUTOPOC_WIRE_GATEWAY_MAX_RETRIES` | `5` | 上游限流/不可用时透明重试次数（不含首次） |
| `AUTOPOC_WIRE_GATEWAY_RETRY_BASE_SECONDS` | `2` | 重试指数退避起始秒 |
| `AUTOPOC_WIRE_GATEWAY_RETRY_MAX_SECONDS` | `60` | 单次重试等待上限秒 |
| `AUTOPOC_CODEX_ENV_KEY` | `OPENAI_API_KEY` | API Key 环境变量名 |
| `AUTOPOC_CODEX_REASONING_EFFORT` | 空 | `minimal` \| `low` \| `medium` \| `high` |
| `AUTOPOC_CODEX_TIMEOUT_DISCOVER` | `1800` | discover 超时（秒） |
| `AUTOPOC_CODEX_TIMEOUT_DOCKER` | `1800` | docker 超时（秒） |
| `AUTOPOC_CODEX_TIMEOUT_POC` | `3600` | poc 超时（秒） |
| `AUTOPOC_CODEX_TIMEOUT_CONCLUDE` | `1800` | 失败后 conclude 超时（秒） |
| `AUTOPOC_MAX_CONCURRENT_VULN_PHASES` | `1` | 并发 docker/poc 数 |
| `AUTOPOC_AUTO_MAX_RESUMES` | `2` | 自动模式失败重试次数（不含首次） |
| `AUTOPOC_DEFAULT_CONTAINER_MEMORY` | `1g` | 默认容器内存 |
| `AUTOPOC_DEFAULT_CONTAINER_CPUS` | `1.0` | 默认容器 CPU |
| `AUTOPOC_MAX_CONTAINERS` | `8` | 最大 autopoc 容器数 |
| `AUTOPOC_TARGET_HOST` | `127.0.0.1` | 靶场对外访问主机名 |
| `AUTOPOC_POC_RUN_TIMEOUT` | `120` | 网页/API 一键跑 PoC 超时（秒） |
| `AUTOPOC_KB_MCP_HOST` | `127.0.0.1` | 漏洞库 MCP HTTP 绑定 |
| `AUTOPOC_KB_MCP_PORT` | `8765` | 漏洞库 MCP HTTP 端口 |
| `AUTOPOC_KB_TOKEN` | 空 | 漏洞库 MCP 共享密钥（非本机绑定时必填） |

容器资源、MCP 绑定、Observer、代理开关、备份与日志保留等也可在前端 **设置** 页调整（写入 `data/app.db`）。

---

## Agent 漏洞库 MCP（`autopoc-vuln-kb`）

供 Codex / Cursor 等在**已确定组件/类型**后查询 **completed** 漏洞的报告、PoC、Nuclei、Enten exp：先检索，再 `run_nuclei` + `get_nuclei_result` 筛命中，可用 `get_poc_meta` + `run_poc` + `get_poc_result` 按 CLI flag 异步验证，再拉产物作参考并自行适配 PoC。指纹识别与编写 Nuclei 模板属于项目其它能力/流水线，不在本 MCP。全文经 MCP 拉取（可分页），不暴露本机绝对路径。

**本机 stdio**

```bash
# Linux / macOS
./scripts/kb/vuln-kb-mcp.sh
# 或：cd backend && .venv/bin/python -m app.mcp.vuln_kb_server
```

```bat
REM Windows
scripts\kb\vuln-kb-mcp.cmd
REM 或：cd backend && .venv\Scripts\python.exe -m app.mcp.vuln_kb_server
```

Codex `~/.codex/config.toml` 示例：

```toml
[mcp_servers.autopoc-vuln-kb]
command = "/absolute/path/to/AutoPoc/scripts/kb/vuln-kb-mcp.sh"
args = []
```

**团队 HTTP**（Streamable HTTP，路径 `/mcp`）

前端 **设置 → 漏洞库 MCP**，或：

```bash
AUTOPOC_KB_TOKEN=your-secret ./scripts/kb/vuln-kb-mcp.sh \
  --transport http --host 0.0.0.0 --port 8765
```

客户端：`http://<host>:8765/mcp`，Header `Authorization: Bearer your-secret`（也支持 `?token=`）。非 loopback 且无 token 会拒绝启动。

| 工具 | 用途 |
|------|------|
| `search_vulns` | 检索（固定 completed；严重度默认 critical） |
| `run_nuclei` | 启动后台扫描（立刻返回 `job_id`；单次最多 10 条漏洞） |
| `get_nuclei_result` | 轮询扫描任务；运行中仅 `status=running`，完成后才返回 `results` |
| `get_poc_meta` | 可运行 `.py` 与精简 CLI（`flag` / `required` / `arg_type` / `help`） |
| `run_poc` | 启动后台 PoC（立刻返回 `job_id`；args 为 CLI flag 键，如 `{"--url":"http://x","--check":true}`） |
| `get_poc_result` | 轮询 PoC 任务；`status=running\|done\|failed`，完成后含 command/exit_code/stdout/stderr |
| `get_vuln` / `get_artifact` | 元数据与产物文本（报告 / PoC 等） |

各工具的**参数说明与示例输入/输出**见 [`docs/vuln-kb-mcp.md`](docs/vuln-kb-mcp.md)。

定位：定组件后查库 → `run_nuclei` 启动后台扫描 → `get_nuclei_result` 轮询 →（可选）`get_poc_meta` / `run_poc` / `get_poc_result` 验证 → 读文档/PoC 再自行适配。指纹识别与编写 Nuclei 不在本 MCP。仅对已授权目标使用；nuclei 整批默认 300s；`run_poc` 单次超时默认取服务配置（最长 600s）。

不接 MCP 时可用下方 **漏洞库 CLI**（子命令为 kebab-case；`run-poc` / `run-nuclei` 立刻返回 `job_id`，须再 `get-poc-result` / `get-nuclei-result` 手动轮询，与 MCP 相同）。

---

## 漏洞库 CLI（`autopoc-kb`）

与 MCP **同一套检索 / 读产物 / Nuclei / PoC 能力**，适合终端、shell 脚本或不支持 MCP 的 Agent。子命令与 MCP 工具一一对应（见下表）。

**仅扫可移植 `kb/` 目录**（不读 `app.db` / 不依赖 backend）。入口：[`autopoc-kb-cli/`](autopoc-kb-cli/)。仅需系统 **Python 3**（标准库）；执行 `run-nuclei` 时本机还需 `nuclei`。`--kb-dir` 默认 `./kb`，也可用环境变量 `AUTOPOC_KB_DIR`。`--id` / `--ids` 可用数字稳定 id、CVE identifier 或目录 slug。

本机已入库数据若要用终端查：先导出知识库 zip / 使用仓库 `kb/`（默认即读 `./kb`）；在线查库请用 MCP / 前端。

### 便携部署

拷贝 **`autopoc-kb-cli/`** 与 **`kb/`**（或漏洞列表导出的 zip 解压结果）到任意机器即可：

```text
your-machine/
├── autopoc-kb/          # 即 autopoc-kb-cli 整目录
│   ├── autopoc_kb/
│   └── autopoc-kb.sh
└── kb/
    └── {slug}/meta.json + report.md + poc/ + nuclei/ + …
```

### 示例

```bash
# Linux / macOS（默认读 ./kb）
./autopoc-kb-cli/autopoc-kb.sh -h
./autopoc-kb-cli/autopoc-kb.sh list-components
./autopoc-kb-cli/autopoc-kb.sh list-components -q spring
./autopoc-kb-cli/autopoc-kb.sh search-vulns --component confluence --severity critical,high
./autopoc-kb-cli/autopoc-kb.sh get-vuln --id CVE-2024-21683
./autopoc-kb-cli/autopoc-kb.sh get-artifact --id cve-2024-21683 --path report.md
./autopoc-kb-cli/autopoc-kb.sh get-poc-meta --id CVE-2024-21683
# run-* 立刻返回 job_id；须再 get-*-result 手动取结果
./autopoc-kb-cli/autopoc-kb.sh run-nuclei --ids CVE-2024-21683 --target http://127.0.0.1:8090
./autopoc-kb-cli/autopoc-kb.sh get-nuclei-result --job-id <job_id>
./autopoc-kb-cli/autopoc-kb.sh run-poc --id CVE-2024-21683 -- --target http://127.0.0.1:8090 --check
./autopoc-kb-cli/autopoc-kb.sh get-poc-result --job-id <job_id>

# 其他路径 / 直接调用独立包
./autopoc-kb-cli/autopoc-kb.sh --kb-dir /path/to/kb search-vulns -c confluence

# 或模块方式（需 PYTHONPATH 指向 autopoc-kb-cli）
export AUTOPOC_KB_DIR=/path/to/kb
export PYTHONPATH=/path/to/AutoPoc/autopoc-kb-cli
python3 -m autopoc_kb search-vulns -c confluence
```

```bat
REM Windows
autopoc-kb-cli\autopoc-kb.cmd --kb-dir C:\path\to\kb search-vulns --component confluence
```

PoC 参数写在 `--` 之后（与 MCP 的 flag 对象相同语义），或用 `run-poc --args-json '{"--url":"http://x"}'`。

**重要**：`run-poc` / `run-nuclei` **只启动任务并返回 `job_id`，不会自动打印最终结果**；须再调用 `get-poc-result` / `get-nuclei-result` 轮询，直到 `status` 为 `done` / `failed`。可选 `--wait` 在本进程内阻塞到结束。**仅对已授权目标**使用。

### 子命令对照

| CLI 子命令 | MCP 工具 | 说明 |
|------------|----------|------|
| `list-components` | `list_components` | 列出 / 模糊搜组件标签（不知组件名时先用） |
| `search-vulns` | `search_vulns` | 检索；严重度默认 `critical` |
| `get-vuln` | `get_vuln` | 元数据 + report/poc 相对路径清单 |
| `get-artifact` | `get_artifact` | 读产物文本；`--raw` 只输出 content |
| `get-poc-meta` | `get_poc_meta` | 可运行 `.py` 与 CLI flag 元数据 |
| `run-poc` | `run_poc` | 立刻返回 `job_id`（**须再** `get-poc-result`） |
| `get-poc-result` | `get_poc_result` | **手动轮询** PoC 结果 |
| `run-nuclei` | `run_nuclei` | 立刻返回 `job_id`（**须再** `get-nuclei-result`）；`--ids` 最多 10 条 |
| `get-nuclei-result` | `get_nuclei_result` | **手动轮询** Nuclei 结果 |

stdout 默认 **JSON**（含 `"source": "kb-dir"`）；业务错误亦为 JSON，退出码非 0。PoC 非 0 退出码时（含 `--wait` 等到结束）进程退出码为 1。

更多细节：[`autopoc-kb-cli/README.md`](autopoc-kb-cli/README.md)、[`kb/README.md`](kb/README.md)、[`docs/vuln-kb-mcp.md`](docs/vuln-kb-mcp.md)（MCP 契约）。

---

## 数据目录

```
data/
  app.db
  auto/
    summary.json
    live.events.jsonl
  backups/                    # 定时备份（若启用）
  jobs/{job_id}/
    docs/                     # 闭源上传文档
    discover/
    vulns/{vuln_id}/
      docker/                 # env.json；失败时可能有 failure_reason.md
      poc/                    # result.json；失败时可能有 failure_reason.md
      nuclei/
      exp/                    # Enten：{组件名}/xxx.go + xxx.yml
      tmp/                    # docker / poc 临时与 scratch（非产物）
      tools_builder/          # Tools Builder 工作区（可选）
      report.md
      live.events.jsonl
  tools/                      # AI 工具：{tool_name}/ + catalog.json（与仓库 tools/ 隔离）
```

运行时数据请勿提交仓库。Agent 开发约定见 `AGENTS.md`。

---

## 项目结构（摘要）

```
AutoPoc/
├── backend/app/          # FastAPI + SQLite
│   ├── api/              # jobs / vulns / auto / docker / exploit / system / migration / shell
│   ├── prompts/          # Codex 阶段提示词
│   ├── services/pipeline/# discover / docker / poc / auto 编排
│   └── mcp/              # autopoc-vuln-kb MCP
├── frontend/             # React + Vite + shadcn/ui
├── templates/            # 产物格式与 Enten 示例
├── tools/autopoc-kb/     # 可移植 kb CLI（对齐 MCP，仅扫 kb/）
├── scripts/              # start / stop / dev / vuln-kb-mcp / autopoc-kb
└── data/                 # 运行时（本地）
```

---

## 常用 API（摘要）

| 前缀 | 用途 |
|------|------|
| `/api/jobs` | 任务 CRUD、闭源创建、日志/事件、重跑 |
| `/api/vulns` | 漏洞列表/详情、产物读写下载、一键 PoC、阶段重跑 |
| `/api/auto` | 自动模式状态、启停、完成列表、事件 |
| `/api/docker` | 容器列表、启停靶场 |
| `/api/exploit` | 利用页：组件列表、批量 nuclei / poc |
| `/api/system` | 主机统计、设置、代理池、KB MCP、日志清理 |
| `/api/migration` | 导出/导入、定时备份状态与下载 |
| `/api/health` | 健康检查 |

OpenAPI：启动后端后访问 http://127.0.0.1:5092/docs 。

# 已完成漏洞 · 按组件统计

组件数：**51** · 漏洞数：**551**

| 组件                        | 已完成数量 |
| --------------------------- | ---------: |
| langflow                    |         77 |
| n8n                         |         43 |
| django                      |         39 |
| vm2                         |         38 |
| jeecg-boot                  |         32 |
| dify                        |         25 |
| litellm                     |         23 |
| confluence                  |         21 |
| xxl-job                     |         21 |
| spring-framework            |         20 |
| jetty                       |         18 |
| ruoyi                       |         18 |
| hadoop                      |         17 |
| spring-security             |         17 |
| geoserver                   |         16 |
| tomcat                      |         16 |
| jumpserver                  |         13 |
| jenkins                     |          9 |
| spring-cloud                |          9 |
| activemq                    |          8 |
| kafka                       |          8 |
| spring-data                 |          7 |
| ruoyi-vue-pro               |          5 |
| spring-cloud-gateway        |          5 |
| nacos                       |          4 |
| comfyui                     |          3 |
| flink                       |          3 |
| langgraph-checkpoint        |          3 |
| langgraph-checkpoint-sqlite |          3 |
| ruoyi-vue-plus              |          3 |
| undertow                    |          3 |
| ruoyi-ai                    |          2 |
| spring-boot                 |          2 |
| spring-integration          |          2 |
| spring-webflow              |          2 |
| comfyui-ace-nodes           |          1 |
| comfyui-bmad-nodes          |          1 |
| comfyui-impact-pack         |          1 |
| fastjson                    |          1 |
| flink-cdc                   |          1 |
| ics-park                    |          1 |
| langgraph                   |          1 |
| nacos-spring-project        |          1 |
| ruoyi-vue                   |          1 |
| spring-ai                   |          1 |
| spring-amqp                 |          1 |
| spring-batch                |          1 |
| spring-graphql              |          1 |
| spring-statemachine         |          1 |
| spring-ws                   |          1 |
| zowe                        |          1 |
