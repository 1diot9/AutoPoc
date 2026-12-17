#!/usr/bin/env bash
# AutoPoc 一键启动（后台，Linux / macOS）
# 用法:
#   ./start.sh
#   ./start.sh --host 0.0.0.0
#   ./start.sh --reload
#   ./start.sh --api-port 5192 --ui-port 5191
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUN_DIR="$ROOT/.run"
BACKEND_PID="$RUN_DIR/backend.pid"
FRONTEND_PID="$RUN_DIR/frontend.pid"
PORTS_FILE="$RUN_DIR/ports"
BACKEND_LOG="$RUN_DIR/backend.log"
FRONTEND_LOG="$RUN_DIR/frontend.log"
BACKEND_DIR="$ROOT/backend"
FRONTEND_DIR="$ROOT/frontend"

HOST="127.0.0.1"
RELOAD=0
API_PORT=5092
UI_PORT=5091

usage() {
  cat <<EOF
用法: $(basename "$0") [--host ADDR] [--reload] [--api-port PORT] [--ui-port PORT]

  --host, -H ADDR   绑定地址（默认 127.0.0.1；对局域网开放可用 0.0.0.0）
  --reload          启用 uvicorn 热重载（默认关闭；开发改代码可用）
  --api-port PORT   后端端口（默认 5092；端口冲突时手动指定）
  --ui-port PORT    前端端口（默认 5091；端口冲突时手动指定）
  -h, --help        显示帮助
EOF
}

parse_port() {
  local name="$1" value="$2"
  if [[ ! "$value" =~ ^[0-9]+$ ]] || (( 10#$value < 1 || 10#$value > 65535 )); then
    echo "$name 必须是 1-65535 的整数端口" >&2
    exit 1
  fi
  echo "$((10#$value))"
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
    --api-port)
      [[ $# -ge 2 ]] || { echo "缺少 --api-port 参数值" >&2; exit 1; }
      API_PORT="$(parse_port --api-port "$2")"
      shift 2
      ;;
    --ui-port)
      [[ $# -ge 2 ]] || { echo "缺少 --ui-port 参数值" >&2; exit 1; }
      UI_PORT="$(parse_port --ui-port "$2")"
      shift 2
      ;;
    --port)
      echo "请分别使用 --api-port 与 --ui-port" >&2
      usage >&2
      exit 1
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

if [[ "$API_PORT" -eq "$UI_PORT" ]]; then
  echo "API 与 UI 不能使用同一端口" >&2
  exit 1
fi

mkdir -p "$RUN_DIR"

is_running() {
  local pid_file="$1"
  [[ -f "$pid_file" ]] || return 1
  local pid
  pid="$(cat "$pid_file")"
  [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null
}

if is_running "$BACKEND_PID"; then
  echo "后端已在运行 (PID $(cat "$BACKEND_PID"))，请先执行 ./stop.sh"
  exit 1
fi
if is_running "$FRONTEND_PID"; then
  echo "前端已在运行 (PID $(cat "$FRONTEND_PID"))，请先执行 ./stop.sh"
  exit 1
fi

port_in_use() {
  local port="$1"
  if command -v lsof >/dev/null 2>&1; then
    lsof -ti ":$port" >/dev/null 2>&1
  elif command -v ss >/dev/null 2>&1; then
    ss -ltn 2>/dev/null | grep -q ":$port[[:space:]]"
  else
    return 1
  fi
}

conflict=0
if port_in_use "$API_PORT"; then
  echo "API 端口 $API_PORT 已被占用。请用 --api-port 指定其他端口，或先执行 ./stop.sh"
  echo "  示例: ./start.sh --api-port PORT"
  conflict=1
fi
if port_in_use "$UI_PORT"; then
  echo "UI 端口 $UI_PORT 已被占用。请用 --ui-port 指定其他端口，或先执行 ./stop.sh"
  echo "  示例: ./start.sh --ui-port PORT"
  conflict=1
fi
if [[ "$conflict" -eq 1 ]]; then
  exit 1
fi

# ---------- 后端虚拟环境 ----------
ensure_backend_venv() {
  local req_file="$BACKEND_DIR/requirements.txt"
  local venv_dir="$BACKEND_DIR/.venv"
  local python_exe="$venv_dir/bin/python"

  if [[ ! -d "$BACKEND_DIR" ]]; then
    echo "未找到后端目录: $BACKEND_DIR" >&2
    return 1
  fi
  if [[ ! -f "$req_file" ]]; then
    echo "未找到依赖文件: $req_file" >&2
    return 1
  fi

  backend_ready() {
    [[ -x "$python_exe" ]] || return 1
    [[ -x "$venv_dir/bin/uvicorn" ]] || return 1
    "$python_exe" -c 'import fastapi, uvicorn' >/dev/null 2>&1
  }

  pip_install() {
    "$python_exe" -m pip install -r "$req_file" "$@"
  }

  pip_index_url() {
    local url=""
    url="$("$python_exe" -m pip config get global.index-url 2>/dev/null || true)"
    if [[ -z "$url" ]]; then
      url="$("$python_exe" -m pip config get install.index-url 2>/dev/null || true)"
    fi
    printf '%s' "$url"
  }

  echo "正在准备后端虚拟环境: $venv_dir"
  if [[ ! -x "$python_exe" ]]; then
    if [[ -e "$venv_dir" ]]; then
      echo "虚拟环境不完整，正在重建…"
      rm -rf "$venv_dir"
    fi
    local host_py=""
    if command -v python3 >/dev/null 2>&1; then
      host_py="python3"
    elif command -v python >/dev/null 2>&1; then
      host_py="python"
    else
      echo "未找到 Python，请先安装 Python 3.11+" >&2
      return 1
    fi
    echo "正在创建虚拟环境…"
    (cd "$BACKEND_DIR" && "$host_py" -m venv .venv)
    if [[ ! -x "$python_exe" ]]; then
      echo "虚拟环境已创建，但未找到 $python_exe" >&2
      return 1
    fi
    echo "虚拟环境已创建"
  fi

  if ! backend_ready; then
    local index_url="" installed=0
    index_url="$(pip_index_url)"
    if [[ "$index_url" == *tuna.tsinghua* || "$index_url" == *tsinghua.edu.cn* ]]; then
      echo "检测到清华 pip 源，改用阿里云镜像安装依赖…"
    else
      echo "正在安装后端依赖…"
      if pip_install; then
        installed=1
      else
        echo "默认 PyPI 源失败，改用阿里云镜像重试…"
      fi
    fi
    if [[ "$installed" -eq 0 ]]; then
      if pip_install -i https://mirrors.aliyun.com/pypi/simple/ --trusted-host mirrors.aliyun.com; then
        installed=1
      else
        echo "阿里云镜像失败，改用官方 PyPI 重试…"
        if pip_install -i https://pypi.org/simple --trusted-host pypi.org --trusted-host files.pythonhosted.org; then
          installed=1
        fi
      fi
    fi
    if [[ "$installed" -eq 0 ]]; then
      echo "后端依赖安装失败。请检查网络，或更换 pip 镜像后重试。" >&2
      return 1
    fi
    if ! backend_ready; then
      echo "依赖已安装，但无法 import fastapi/uvicorn，请查看上方 pip 输出。" >&2
      return 1
    fi
  fi

  echo "后端虚拟环境已就绪"
}

ensure_backend_venv

echo "正在启动 AutoPoc（host=${HOST}, api=${API_PORT}, ui=${UI_PORT}）…"

cat >"$PORTS_FILE" <<EOF
api=$API_PORT
ui=$UI_PORT
EOF

# ---------- 后端 ----------
cd "$BACKEND_DIR"
# --timeout-graceful-shutdown：避免前端轮询/SSE/WS 长连接卡住优雅退出，
# 导致进程停在 “Waiting for connections to close” 而 API 永久无响应。
# 默认不 --reload；需要热重载时传 --reload（只监视 app/，避免 data/ 误触发）。
UVICORN_ARGS=(
  app.main:app
  --app-dir "$BACKEND_DIR"
  --host "$HOST"
  --port "$API_PORT"
  --timeout-graceful-shutdown 0
)
if [[ "$RELOAD" -eq 1 ]]; then
  UVICORN_ARGS+=(--reload --reload-dir "$BACKEND_DIR/app")
fi
nohup "$BACKEND_DIR/.venv/bin/uvicorn" "${UVICORN_ARGS[@]}" \
  >"$BACKEND_LOG" 2>&1 &
echo $! >"$BACKEND_PID"

# ---------- 前端 ----------
cd "$FRONTEND_DIR"
if [[ ! -d node_modules ]]; then
  npm install
fi
export AUTOPOC_API_PORT="$API_PORT"
export AUTOPOC_UI_PORT="$UI_PORT"
nohup npm run dev -- --host "$HOST" --port "$UI_PORT" >"$FRONTEND_LOG" 2>&1 &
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
  "$ROOT/stop.sh" 2>/dev/null || true
  exit 1
fi

DISPLAY_HOST="$HOST"
if [[ "$HOST" == "0.0.0.0" ]]; then
  DISPLAY_HOST="127.0.0.1"
fi

echo ""
echo "AutoPoc 已启动（绑定 ${HOST}）"
echo "  API:  http://${DISPLAY_HOST}:${API_PORT}"
echo "  UI:   http://${DISPLAY_HOST}:${UI_PORT}"
if [[ "$HOST" == "0.0.0.0" ]]; then
  echo "  提示: 已对所有网卡开放，可用本机局域网 IP 从其他设备访问"
fi
echo "  日志: $RUN_DIR/*.log"
echo "  停止: ./stop.sh"
echo ""
