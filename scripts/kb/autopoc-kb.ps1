# AutoPoc 漏洞库 CLI：转调 tools/autopoc-kb（仅扫可移植 kb/）
# 示例：
#   .\scripts\autopoc-kb.ps1 --kb-dir .\kb search-vulns --component confluence
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
& (Join-Path $Root 'tools\autopoc-kb\autopoc-kb.ps1') @args
exit $LASTEXITCODE
