# 将贡献者知识库 zip 合并进仓库根 autopoc-kb-completed.zip
# 示例：
#   .\scripts\kb\merge-kb.ps1 .\my-export.zip
#   .\scripts\kb\merge-kb.ps1 .\my-export.zip --dry-run
$ErrorActionPreference = 'Stop'
& python (Join-Path $PSScriptRoot 'merge_kb.py') @args
exit $LASTEXITCODE
