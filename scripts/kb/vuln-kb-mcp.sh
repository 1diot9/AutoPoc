#!/usr/bin/env bash
# Agent 漏洞库 MCP：stdio（默认）或 HTTP（Linux / macOS）
# Windows 请用 scripts/kb/vuln-kb-mcp.cmd 或 scripts/kb/vuln-kb-mcp.ps1
# 示例：
#   ./scripts/kb/vuln-kb-mcp.sh
#   ./scripts/kb/vuln-kb-mcp.sh --transport http --port 8765
#   AUTOPOC_KB_TOKEN=secret ./scripts/kb/vuln-kb-mcp.sh --transport http --host 0.0.0.0
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT/backend"
if [[ ! -d .venv ]]; then
  python3 -m venv .venv
  .venv/bin/pip install -r requirements.txt
fi
# 确保 mcp 已安装（旧 venv 可能缺依赖）
.venv/bin/python -c "import mcp" 2>/dev/null || .venv/bin/pip install -r requirements.txt
exec .venv/bin/python -m app.mcp.vuln_kb_server "$@"
