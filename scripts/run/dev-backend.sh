#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

HOST="127.0.0.1"

usage() {
  cat <<EOF
用法: $(basename "$0") [--host ADDR]

  --host, -H ADDR   绑定地址（默认 127.0.0.1；对局域网开放可用 0.0.0.0）
  -h, --help        显示帮助
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host|-H)
      [[ $# -ge 2 ]] || { echo "缺少 --host 参数值" >&2; exit 1; }
      HOST="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "未知参数: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

cd "$ROOT/backend"
if [[ ! -d .venv ]]; then
  python3 -m venv .venv
  .venv/bin/pip install -r requirements.txt
fi
# --timeout-graceful-shutdown：避免前端轮询/SSE/WS 长连接卡住 reload，
# 导致进程停在 “Waiting for connections to close” 而 API 永久无响应。
# --reload-dir：只监视应用代码，避免 data/ 等运行时文件误触发重载。
exec .venv/bin/uvicorn app.main:app \
  --app-dir "$ROOT/backend" \
  --host "$HOST" \
  --port 8000 \
  --reload \
  --reload-dir "$ROOT/backend/app" \
  --timeout-graceful-shutdown 0
