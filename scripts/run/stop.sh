#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
RUN_DIR="$ROOT/.run"
BACKEND_PID="$RUN_DIR/backend.pid"
FRONTEND_PID="$RUN_DIR/frontend.pid"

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

stop_by_port() {
  local port="$1"
  local pids
  pids="$(lsof -ti ":$port" 2>/dev/null || true)"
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

# 兜底：按项目常用端口清理残留
stop_by_port 8000
stop_by_port 5173

if [[ "$stopped" -eq 1 ]]; then
  echo "AutoPoc 已停止"
else
  # 无 pid 文件时仍可能清掉端口占用
  if lsof -ti :8000 >/dev/null 2>&1 || lsof -ti :5173 >/dev/null 2>&1; then
    echo "已清理 8000/5173 端口上的进程"
  else
    echo "AutoPoc 未在运行（无 pid 记录）"
  fi
fi
