# AutoPoc 漏洞库 CLI：转调独立 kb-only 包（tools/autopoc-kb）
# 示例：
#   .\scripts\autopoc-kb.ps1 --kb-dir .\kb search-vulns --component confluence
# 本机 app.db 模式请用：cd backend; .\.venv\Scripts\python.exe -m app.cli …
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
& (Join-Path $Root 'tools\autopoc-kb\autopoc-kb.ps1') @args
exit $LASTEXITCODE
