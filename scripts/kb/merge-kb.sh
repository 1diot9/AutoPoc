#!/usr/bin/env bash
# 将贡献者知识库 zip 合并进仓库根 autopoc-kb-completed.zip
# 示例：
#   ./scripts/kb/merge-kb.sh ~/Downloads/autopoc-kb-completed.zip
#   ./scripts/kb/merge-kb.sh my-export.zip --dry-run
#   ./scripts/kb/merge-kb.sh my-export.zip --json
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
exec python3 "$HERE/merge_kb.py" "$@"
