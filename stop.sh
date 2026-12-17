#!/usr/bin/env bash
# AutoPoc 一键停止（Linux / macOS）
# 用法:
#   ./stop.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUN_DIR="$ROOT/.run"
BACKEND_PID="$RUN_DIR/backend.pid"
FRONTEND_PID="$RUN_DIR/frontend.pid"
PORTS_FILE="$RUN_DIR/ports"
API_PORT=5092
UI_PORT=5091
if [[ -f "$PORTS_FILE" ]]; then
  while IFS='=' read -r key val; do
    case "$key" in
      api) API_PORT="$val" ;;
      ui) UI_PORT="$val" ;;
    esac
  done <"$PORTS_FILE"
fi

kill_tree() {
  local pid="$1"
  [[ -n "$pid" ]] || return 0
  if ! kill -0 "$pid" 2>/dev/null; then
    return 0
  fi
  # 先结束子进程（npm / vite / reloader 等）
  if command -v pgrep >/dev/null 2>&1; then
    local child
    while IFS= read -r child; do
      [[ -n "$child" ]] && kill -TERM "$child" 2>/dev/null || true
    done < <(pgrep -P "$pid" 2>/dev/null || true)
  fi
  kill -TERM "$pid" 2>/dev/null || true
  for _ in 1 2 3 4 5; do
    kill -0 "$pid" 2>/dev/null || return 0
    sleep 0.4
  done
  kill -KILL "$pid" 2>/dev/null || true
}

port_pids() {
  local port="$1"
  if command -v lsof >/dev/null 2>&1; then
    lsof -ti ":$port" 2>/dev/null || true
  elif command -v ss >/dev/null 2>&1; then
    ss -ltnp 2>/dev/null | grep ":$port[[:space:]]" | grep -o 'pid=[0-9]*' | cut -d= -f2 || true
  fi
}

stop_by_port() {
  local port="$1"
  local pids
  pids="$(port_pids "$port")"
  [[ -z "$pids" ]] && return 0
  while IFS= read -r pid; do
    [[ -n "$pid" ]] && kill_tree "$pid"
  done <<<"$pids"
}

stopped=0

if [[ -f "$BACKEND_PID" ]]; then
  kill_tree "$(cat "$BACKEND_PID")"
  rm -f "$BACKEND_PID"
  stopped=1
fi

if [[ -f "$FRONTEND_PID" ]]; then
  kill_tree "$(cat "$FRONTEND_PID")"
  rm -f "$FRONTEND_PID"
  stopped=1
fi

# 兜底：按本次启动记录的端口清理残留
stop_by_port "$API_PORT"
stop_by_port "$UI_PORT"
rm -f "$PORTS_FILE"

if [[ "$stopped" -eq 1 ]]; then
  echo "AutoPoc 已停止"
else
  # 无 pid 文件时仍可能清掉端口占用
  if [[ -n "$(port_pids "$API_PORT")" || -n "$(port_pids "$UI_PORT")" ]]; then
    echo "已清理 ${API_PORT}/${UI_PORT} 端口上的进程"
  else
    echo "AutoPoc 未在运行（无 pid 记录）"
  fi
fi
