#!/usr/bin/env bash
# AutoPoc 漏洞库 CLI：转调独立 kb-only 包（tools/autopoc-kb）
# 示例：
#   ./scripts/autopoc-kb.sh --kb-dir ./kb search-vulns --component confluence
#   ./scripts/autopoc-kb.sh --kb-dir ./kb get-vuln --id CVE-2024-21683
#   ./scripts/autopoc-kb.sh --kb-dir ./kb run-poc --id CVE-xxx -- --url http://127.0.0.1:8080
# 本机 app.db 模式请用：cd backend && .venv/bin/python -m app.cli …
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
exec "$ROOT/tools/autopoc-kb/autopoc-kb.sh" "$@"
