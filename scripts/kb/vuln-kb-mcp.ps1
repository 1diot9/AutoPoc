# Agent 漏洞库 MCP：stdio（默认）或 HTTP（Windows PowerShell）
# 示例：
#   .\scripts\kb\vuln-kb-mcp.ps1
#   .\scripts\kb\vuln-kb-mcp.ps1 --transport http --port 8765
#   $env:AUTOPOC_KB_TOKEN='secret'; .\scripts\kb\vuln-kb-mcp.ps1 --transport http --host 0.0.0.0
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location (Join-Path $Root 'backend')

$Python = Join-Path (Get-Location) '.venv\Scripts\python.exe'
if (-not (Test-Path $Python)) {
    $py = Get-Command python -ErrorAction SilentlyContinue
    if (-not $py) { $py = Get-Command py -ErrorAction SilentlyContinue }
    if (-not $py) { throw 'Failed to create venv. Install Python 3 and retry.' }
    if ($py.Name -eq 'py.exe') {
        & py -3 -m venv .venv
    } else {
        & python -m venv .venv
    }
    & $Python -m pip install -r requirements.txt
}

& $Python -c 'import mcp' 2>$null
if ($LASTEXITCODE -ne 0) {
    & $Python -m pip install -r requirements.txt
}

# 不捕获 stdout/stderr，保证 MCP stdio 正常工作
& $Python -m app.mcp.vuln_kb_server @args
exit $LASTEXITCODE
