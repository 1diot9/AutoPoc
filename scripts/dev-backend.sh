#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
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
  --host 127.0.0.1 \
  --port 8000 \
  --reload \
  --reload-dir "$ROOT/backend/app" \
  --timeout-graceful-shutdown 0
