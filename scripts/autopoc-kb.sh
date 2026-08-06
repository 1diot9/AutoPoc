#!/usr/bin/env bash
# AutoPoc 漏洞库 CLI：转调 tools/autopoc-kb（仅扫可移植 kb/）
# 示例：
#   ./scripts/autopoc-kb.sh --kb-dir ./kb list-components
#   ./scripts/autopoc-kb.sh --kb-dir ./kb list-components -q spring
#   ./scripts/autopoc-kb.sh --kb-dir ./kb search-vulns --component confluence
#   ./scripts/autopoc-kb.sh --kb-dir ./kb get-vuln --id CVE-2024-21683
#   ./scripts/autopoc-kb.sh --kb-dir ./kb run-poc --id CVE-xxx -- --url http://127.0.0.1:8080
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
exec "$ROOT/tools/autopoc-kb/autopoc-kb.sh" "$@"
