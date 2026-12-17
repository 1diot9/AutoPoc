# Agent 漏洞库 MCP：stdio（默认）或 HTTP（Windows PowerShell）
# 示例：
#   .\scripts\kb\vuln-kb-mcp.ps1
#   .\scripts\kb\vuln-kb-mcp.ps1 --transport http --port 8765
#   $env:AUTOPOC_KB_TOKEN='secret'; .\scripts\kb\vuln-kb-mcp.ps1 --transport http --host 0.0.0.0
# Encoding: UTF-8 with BOM (required by Windows PowerShell 5.1).
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$BackendDir = Join-Path $Root 'backend'
$ReqFile = Join-Path $BackendDir 'requirements.txt'
$VenvPy = Join-Path $BackendDir '.venv\Scripts\python.exe'

if (-not (Test-Path $VenvPy)) {
    Write-Host '正在创建后端虚拟环境…'
    Push-Location $BackendDir
    try {
        $py = Get-Command python -ErrorAction SilentlyContinue
        if ($py) {
            & python -m venv .venv
        } else {
            & py -3 -m venv .venv
        }
        if ($LASTEXITCODE -ne 0) { throw '创建虚拟环境失败，请先安装 Python 3.11+' }
    } finally {
        Pop-Location
    }
}

& $VenvPy -c 'import mcp, fastapi, uvicorn' 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host '正在安装后端依赖…'
    & $VenvPy -m pip install -r $ReqFile
    if ($LASTEXITCODE -ne 0) {
        & $VenvPy -m pip install -r $ReqFile -i https://mirrors.aliyun.com/pypi/simple/ --trusted-host mirrors.aliyun.com
    }
    if ($LASTEXITCODE -ne 0) {
        & $VenvPy -m pip install -r $ReqFile -i https://pypi.org/simple --trusted-host pypi.org --trusted-host files.pythonhosted.org
    }
    if ($LASTEXITCODE -ne 0) { throw '后端依赖安装失败' }
}

Set-Location $BackendDir

# 不捕获 stdout/stderr，保证 MCP stdio 正常工作
& $VenvPy -m app.mcp.vuln_kb_server @args
exit $LASTEXITCODE
