# AutoPoc v0.1

本机单用户工具：输入 Java / Node.js 组件名 → Codex 分阶段发现漏洞、搭建 Docker 靶场、复现并产出报告 / POC / Nuclei YAML。

## 要求

- Python 3.11+
- Node 20+
- Docker Desktop / Docker Engine
- 本机已安装并登录可用的 `codex` CLI（已配置 `Java-debug-mcp` 与 `Node-debug-mcp`）
- 可选：`nuclei`（POC 阶段自测模板）

## 启动

**一键（后台）**

```bash
./scripts/start.sh   # 启动前后端
./scripts/stop.sh    # 停止前后端
```

日志目录：`.run/backend.log`、`.run/frontend.log`

**分终端（前台调试）**

```bash
./scripts/dev-backend.sh
./scripts/dev-frontend.sh
```

- API: http://127.0.0.1:8000
- UI: http://127.0.0.1:5173

## 流水线

1. `discover`：Codex 搜索组件相关 Java / Node.js 漏洞 → `data/jobs/{id}/discover/vulnerabilities.json`
2. `docker`：每漏洞独立上下文搭建容器（Java 开 JDWP / Node 开 `--inspect`）→ `env.json`
3. `poc`：搜索/生成 POC，结合对应 debug MCP 动态调试复现 → `report.md`、`poc/`、`nuclei/*.yaml`

## 环境变量（可选，前缀 `AUTOPOC_`）

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `AUTOPOC_CODEX_MODEL` | 空 | 指定 codex model |
| `AUTOPOC_MAX_CONCURRENT_VULN_PHASES` | 1 | 并发 docker/poc 数（手动阶段与自动模式共用） |
| `AUTOPOC_DEFAULT_CONTAINER_MEMORY` | 1g | 默认容器内存 |
| `AUTOPOC_MAX_CONTAINERS` | 5 | 最大 autopoc 容器数 |
| `AUTOPOC_KB_MCP_HOST` | 127.0.0.1 | 漏洞库 MCP HTTP 绑定地址 |
| `AUTOPOC_KB_MCP_PORT` | 8765 | 漏洞库 MCP HTTP 端口 |
| `AUTOPOC_KB_TOKEN` | 空 | 漏洞库 MCP 共享密钥（非本机绑定时必填） |

## Agent 漏洞库 MCP（`autopoc-vuln-kb`）

供 Codex / Cursor 等 Agent 查询 **completed** 漏洞的报告、PoC、Nuclei、Enten exp。全文经 MCP 拉取（可分页），不暴露本机绝对路径，便于团队远程共用。

**本机 stdio（Cursor / Codex）**

```bash
./scripts/vuln-kb-mcp.sh
# 或：cd backend && .venv/bin/python -m app.mcp.vuln_kb_server
```

Codex `~/.codex/config.toml` 示例：

```toml
[mcp_servers.autopoc-vuln-kb]
command = "/absolute/path/to/AutoPoc/scripts/vuln-kb-mcp.sh"
args = []
```

Cursor MCP（stdio）同理配置 command/args。

**团队 HTTP（Streamable HTTP，路径 `/mcp`）**

可在前端 **设置 → 漏洞库 MCP** 填写端口后点击启动；也可命令行：

```bash
AUTOPOC_KB_TOKEN=your-secret ./scripts/vuln-kb-mcp.sh \
  --transport http --host 0.0.0.0 --port 8765
```

客户端配置 URL：`http://<host>:8765/mcp`，Header：`Authorization: Bearer your-secret`（也支持 `?token=`）。  
非 loopback 绑定且无 token 时进程会拒绝启动；勿无鉴权暴露到公网。

工具：`search_vulns` → `get_vuln` / `list_artifact_files` → `get_artifact`（`offset` / `full` 拉全文）。

## 目录

```
data/jobs/{job_id}/vulns/{vuln_id}/
  docker/
  poc/
  nuclei/
  report.md
```
