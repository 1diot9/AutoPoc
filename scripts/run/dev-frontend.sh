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

cd "$ROOT/frontend"
if [[ ! -d node_modules ]]; then
  npm install
fi
exec npm run dev -- --host "$HOST" --port 5173
