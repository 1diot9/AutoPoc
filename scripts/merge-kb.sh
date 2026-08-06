#!/usr/bin/env bash
# 将贡献者知识库 zip 合并进仓库根 autopoc-kb-completed.zip
# 示例：
#   ./scripts/merge-kb.sh ~/Downloads/autopoc-kb-completed.zip
#   ./scripts/merge-kb.sh my-export.zip --dry-run
#   ./scripts/merge-kb.sh my-export.zip --json
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
exec python3 "$ROOT/scripts/merge_kb.py" "$@"
