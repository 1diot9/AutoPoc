#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
RUN_DIR="$ROOT/.run"
BACKEND_PID="$RUN_DIR/backend.pid"
FRONTEND_PID="$RUN_DIR/frontend.pid"
BACKEND_LOG="$RUN_DIR/backend.log"
FRONTEND_LOG="$RUN_DIR/frontend.log"

HOST="127.0.0.1"

RELOAD=0

usage() {
  cat <<EOF
用法: $(basename "$0") [--host ADDR] [--reload]

  --host, -H ADDR   绑定地址（默认 127.0.0.1；对局域网开放可用 0.0.0.0）
  --reload          启用 uvicorn 热重载（默认关闭；开发改代码可用）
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
    --reload)
      RELOAD=1
      shift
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

mkdir -p "$RUN_DIR"

is_running() {
  local pid_file="$1"
  [[ -f "$pid_file" ]] || return 1
  local pid
  pid="$(cat "$pid_file")"
  [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null
}

if is_running "$BACKEND_PID"; then
  echo "后端已在运行 (PID $(cat "$BACKEND_PID"))，请先执行 ./scripts/run/stop.sh"
  exit 1
fi
if is_running "$FRONTEND_PID"; then
  echo "前端已在运行 (PID $(cat "$FRONTEND_PID"))，请先执行 ./scripts/run/stop.sh"
  exit 1
fi

# 端口占用检查
for port in 8000 5173; do
  if lsof -ti ":$port" >/dev/null 2>&1; then
    echo "端口 $port 已被占用，请先释放或执行 ./scripts/run/stop.sh"
    exit 1
  fi
done

echo "正在启动 AutoPoc（host=${HOST}）…"

# 后端
cd "$ROOT/backend"
if [[ ! -d .venv ]]; then
  python3 -m venv .venv
  .venv/bin/pip install -r requirements.txt
fi
# --timeout-graceful-shutdown：避免前端轮询/SSE/WS 长连接卡住优雅退出，
# 导致进程停在 “Waiting for connections to close” 而 API 永久无响应。
# 默认不 --reload；需要热重载时传 --reload（只监视 app/，避免 data/ 误触发）。
UVICORN_ARGS=(
  app.main:app
  --app-dir "$ROOT/backend"
  --host "$HOST"
  --port 8000
  --timeout-graceful-shutdown 0
)
if [[ "$RELOAD" -eq 1 ]]; then
  UVICORN_ARGS+=(--reload --reload-dir "$ROOT/backend/app")
fi
nohup "$ROOT/backend/.venv/bin/uvicorn" "${UVICORN_ARGS[@]}" \
  >"$BACKEND_LOG" 2>&1 &
echo $! >"$BACKEND_PID"

# 前端
cd "$ROOT/frontend"
if [[ ! -d node_modules ]]; then
  npm install
fi
nohup npm run dev -- --host "$HOST" --port 5173 >"$FRONTEND_LOG" 2>&1 &
echo $! >"$FRONTEND_PID"

sleep 1
if ! is_running "$BACKEND_PID"; then
  echo "后端启动失败，查看日志: $BACKEND_LOG"
  tail -20 "$BACKEND_LOG" 2>/dev/null || true
  exit 1
fi
if ! is_running "$FRONTEND_PID"; then
  echo "前端启动失败，查看日志: $FRONTEND_LOG"
  tail -20 "$FRONTEND_LOG" 2>/dev/null || true
  "$ROOT/scripts/run/stop.sh" 2>/dev/null || true
  exit 1
fi

DISPLAY_HOST="$HOST"
if [[ "$HOST" == "0.0.0.0" ]]; then
  DISPLAY_HOST="127.0.0.1"
fi

echo ""
echo "AutoPoc 已启动（绑定 ${HOST}）"
echo "  API:  http://${DISPLAY_HOST}:8000"
echo "  UI:   http://${DISPLAY_HOST}:5173"
if [[ "$HOST" == "0.0.0.0" ]]; then
  echo "  提示: 已对所有网卡开放，可用本机局域网 IP 从其他设备访问"
fi
echo "  日志: $RUN_DIR/*.log"
echo "  停止: ./scripts/run/stop.sh"
echo ""
