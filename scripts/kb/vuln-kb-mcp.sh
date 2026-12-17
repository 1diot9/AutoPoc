#!/usr/bin/env bash
# Agent 漏洞库 MCP：stdio（默认）或 HTTP（Linux / macOS）
# Windows 请用 scripts/kb/vuln-kb-mcp.cmd 或 scripts/kb/vuln-kb-mcp.ps1
# 示例：
#   ./scripts/kb/vuln-kb-mcp.sh
#   ./scripts/kb/vuln-kb-mcp.sh --transport http --port 8765
#   AUTOPOC_KB_TOKEN=secret ./scripts/kb/vuln-kb-mcp.sh --transport http --host 0.0.0.0
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BACKEND_DIR="$ROOT/backend"
VENV_PY="$BACKEND_DIR/.venv/bin/python"
REQ_FILE="$BACKEND_DIR/requirements.txt"

if [[ ! -x "$VENV_PY" ]]; then
  host_py=""
  if command -v python3 >/dev/null 2>&1; then
    host_py="python3"
  elif command -v python >/dev/null 2>&1; then
    host_py="python"
  else
    echo "未找到 Python，请先安装 Python 3.11+" >&2
    exit 1
  fi
  echo "正在创建后端虚拟环境…"
  (cd "$BACKEND_DIR" && "$host_py" -m venv .venv)
fi

if ! "$VENV_PY" -c 'import mcp, fastapi, uvicorn' >/dev/null 2>&1; then
  echo "正在安装后端依赖…"
  "$VENV_PY" -m pip install -r "$REQ_FILE" \
    || "$VENV_PY" -m pip install -r "$REQ_FILE" -i https://mirrors.aliyun.com/pypi/simple/ --trusted-host mirrors.aliyun.com \
    || "$VENV_PY" -m pip install -r "$REQ_FILE" -i https://pypi.org/simple --trusted-host pypi.org --trusted-host files.pythonhosted.org
fi

cd "$BACKEND_DIR"
exec "$VENV_PY" -m app.mcp.vuln_kb_server "$@"
