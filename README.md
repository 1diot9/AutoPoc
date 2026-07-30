# AutoPoc v0.1

本机单用户工具：输入 Java / Node.js / Python 组件名 → Codex 分阶段发现漏洞、搭建 Docker 靶场、复现并产出报告 / PoC / Nuclei / Enten exp。

## 要求

- Python 3.11+
- Node 20+
- Docker Desktop / Docker Engine
- 本机已安装并登录可用的 `codex` CLI（已配置 `Java-debug-mcp`、`Node-debug-mcp` 与 `Python-debug-mcp`）
- 可选：`nuclei`（POC 阶段自测模板）

## 启动

**一键（后台）**

```bash
# macOS / Linux
./scripts/start.sh                 # 启动前后端（仅本机 127.0.0.1）
./scripts/start.sh --host 0.0.0.0  # 对所有网卡开放（局域网可访问）
./scripts/stop.sh                  # 停止前后端
```

```bat
REM Windows（推荐 cmd，避免 PowerShell 执行策略问题）
scripts\start.cmd
scripts\start.cmd --host 0.0.0.0
scripts\stop.cmd
```

日志目录：`.run/backend.log`、`.run/frontend.log`

**分终端（前台调试）**

```bash
# macOS / Linux
./scripts/dev-backend.sh                 # 可选 --host 0.0.0.0
./scripts/dev-frontend.sh                # 可选 --host 0.0.0.0
```

```bat
REM Windows
scripts\dev-backend.cmd
scripts\dev-frontend.cmd --host 0.0.0.0
```

- API: http://127.0.0.1:8000
- UI: http://127.0.0.1:5173
- 绑定 `0.0.0.0` 时，可用本机局域网 IP 从其他设备访问 UI / API

## 流水线

| 阶段 | 职责 | 主要产物 |
|------|------|----------|
| `discover` | 按任务收集/建档漏洞 | `data/jobs/{id}/discover/vulnerabilities.json` |
| `docker` | 为单漏洞搭最小靶场（Java 开 JDWP / Node 开 `--inspect` / Python 开 debugpy） | `vulns/{id}/docker/`、`env.json` |
| `poc` | 复现并写产物（优先用对应 debug MCP 动态调试） | `report.md`、`poc/`、`nuclei/*.yaml`、`exp/` |

任务创建只做 **discover**；`docker` / `poc` 由全局自动模式或漏洞详情页手动触发。

**产物约定（摘要）**

- `report.md`：全文中文
- PoC：通用 Python 验证脚本（CLI 指定目标，中文帮助与注释）
- Nuclei：`nuclei/*.yaml`
- Enten exp：`exp/{组件名}/<module>.go` + `exp/{组件名}/<module>.yml`（深度利用；打包 zip 为 `{组件名}/…`，见 `templates/enten-format.md`）
- `poc` 标 `completed` 须齐套上述产物，且 `result.json` 中 `reproduction_result=success`、`nuclei_result=hit`

完整规范见 `templates/artifact-format.md`、`templates/enten-format.md`；Agent 侧细节见 `AGENTS.md`。

## 自动模式

前端 **自动模式**（`/auto`）：对全局漏洞列表中未 `completed` 的条目动态排队（严重度 → CVE 新鲜度），按「并发阶段数」并行跑 `docker` → `poc`；运行中新增漏洞也会纳入。

- 启动 / 停止：页面按钮，或 API `/api/auto/start`、`/api/auto/stop`；事件流 `/api/auto/events`
- 状态：`running` / `stopping`；停止会取消活跃 Codex 进程
- 失败重试按 `AUTOPOC_AUTO_MAX_RESUMES`（默认 3）：docker 接续、poc 新开（新开仍按磁盘完成度注入 focus 提示词）
- 摘要与事件：`data/auto/summary.json`、`data/auto/live.events.jsonl`
- 并发上限与手动 docker/poc **共用**设置中的「并发阶段数」

## 环境变量（可选，前缀 `AUTOPOC_`）

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `AUTOPOC_CODEX_MODEL` | 空 | 指定 codex model |
| `AUTOPOC_MAX_CONCURRENT_VULN_PHASES` | 1 | 并发 docker/poc 数（手动阶段与自动模式共用） |
| `AUTOPOC_AUTO_MAX_RESUMES` | 3 | 自动模式失败后最多重试次数（不含首次；docker 接续、poc 新开） |
| `AUTOPOC_DEFAULT_CONTAINER_MEMORY` | 1g | 默认容器内存 |
| `AUTOPOC_MAX_CONTAINERS` | 5 | 最大 autopoc 容器数 |
| `AUTOPOC_KB_MCP_HOST` | 127.0.0.1 | 漏洞库 MCP HTTP 绑定地址 |
| `AUTOPOC_KB_MCP_PORT` | 8765 | 漏洞库 MCP HTTP 端口 |
| `AUTOPOC_KB_TOKEN` | 空 | 漏洞库 MCP 共享密钥（非本机绑定时必填） |

容器 CPU/内存、并发阶段数也可在前端 **设置** 页调整（写入数据库，优先于环境变量默认值）。

## Agent 漏洞库 MCP（`autopoc-vuln-kb`）

供 Codex / Cursor 等 Agent 查询 **completed** 漏洞的报告、PoC、Nuclei、Enten exp，并可在本机**执行**库中的 Python PoC。全文经 MCP 拉取（可分页），不暴露本机绝对路径，便于团队远程共用。

**本机 stdio（Cursor / Codex）**

Linux / macOS：

```bash
./scripts/vuln-kb-mcp.sh
# 或：cd backend && .venv/bin/python -m app.mcp.vuln_kb_server
```

Windows（cmd / PowerShell）：

```bat
scripts\vuln-kb-mcp.cmd
REM 或 PowerShell：
.\scripts\vuln-kb-mcp.ps1
REM 或：cd backend && .venv\Scripts\python.exe -m app.mcp.vuln_kb_server
```

Codex `~/.codex/config.toml` 示例：

```toml
# Linux / macOS
[mcp_servers.autopoc-vuln-kb]
command = "/absolute/path/to/AutoPoc/scripts/vuln-kb-mcp.sh"
args = []

# Windows（推荐用 cmd 包装，避免 PowerShell 执行策略问题）
# [mcp_servers.autopoc-vuln-kb]
# command = "C:\\absolute\\path\\to\\AutoPoc\\scripts\\vuln-kb-mcp.cmd"
# args = []
#
# 也可直接调 venv Python：
# command = "C:\\absolute\\path\\to\\AutoPoc\\backend\\.venv\\Scripts\\python.exe"
# args = ["-m", "app.mcp.vuln_kb_server"]
# cwd = "C:\\absolute\\path\\to\\AutoPoc\\backend"
```

Cursor MCP（stdio）同理配置 command/args。

**团队 HTTP（Streamable HTTP，路径 `/mcp`）**

可在前端 **设置 → 漏洞库 MCP** 填写端口后点击启动；也可命令行：

```bash
# Linux / macOS
AUTOPOC_KB_TOKEN=your-secret ./scripts/vuln-kb-mcp.sh \
  --transport http --host 0.0.0.0 --port 8765

# Windows cmd
set AUTOPOC_KB_TOKEN=your-secret
scripts\vuln-kb-mcp.cmd --transport http --host 0.0.0.0 --port 8765
```

客户端配置 URL：`http://<host>:8765/mcp`，Header：`Authorization: Bearer your-secret`（也支持 `?token=`）。  
非 loopback 绑定且无 token 时进程会拒绝启动；勿无鉴权暴露到公网。

工具：

| 工具 | 用途 |
|------|------|
| `search_vulns` | 检索条目（默认 completed） |
| `get_vuln` / `list_artifact_files` / `get_artifact` | 元数据与产物文本（`offset` / `full` 拉全文） |
| `get_poc_meta` | 列出可运行 `.py`、argparse 参数、靶场建议 URL |
| `run_poc` | 本机执行 PoC（`args` 按参数名填，或 `extra_args` 透传 CLI） |
| `run_nuclei` | 批量用库内 nuclei 模板扫描目标（单次最多 10 条模板规则） |

执行示例：先 `get_poc_meta(vuln_id=…)`，再 `run_poc(vuln_id=…, script="exploit.py", args={"url": "http://127.0.0.1:PORT"})`。  
Nuclei：`search_vulns(…, limit=10)` → `run_nuclei(vuln_ids=[…], target="http://TARGET")`。仅对已授权目标使用；PoC 超时默认 `AUTOPOC_POC_RUN_TIMEOUT`（120s），nuclei 整批默认 300s。

## 目录

```
data/jobs/{job_id}/vulns/{vuln_id}/
  docker/
  poc/
  nuclei/
  exp/              # Enten：{组件名}/xxx.go + xxx.yml
  report.md
  live.events.jsonl
```
