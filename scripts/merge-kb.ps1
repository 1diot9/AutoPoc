# 将贡献者知识库 zip 合并进仓库根 autopoc-kb-completed.zip
# 示例：
#   .\scripts\merge-kb.ps1 .\my-export.zip
#   .\scripts\merge-kb.ps1 .\my-export.zip --dry-run
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
& python "$Root\scripts\merge_kb.py" @args
exit $LASTEXITCODE
