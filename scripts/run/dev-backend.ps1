# AutoPoc 后端前台调试（Windows）
# 示例：
#   .\scripts\run\dev-backend.ps1
#   .\scripts\run\dev-backend.ps1 --host 0.0.0.0
#   scripts\run\dev-backend.cmd --host 0.0.0.0
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$HostAddr = '127.0.0.1'

function Show-Usage {
    @"
用法: dev-backend.ps1 / dev-backend.cmd [--host ADDR]

  --host, -H ADDR   绑定地址（默认 127.0.0.1；对局域网开放可用 0.0.0.0）
  -h, --help        显示帮助
"@
}

$i = 0
while ($i -lt $args.Count) {
    $arg = [string]$args[$i]
    if ($arg -eq '--host' -or $arg -eq '-H') {
        if ($i + 1 -ge $args.Count) { throw '缺少 --host 参数值' }
        $HostAddr = [string]$args[$i + 1]
        $i += 2
        continue
    }
    if ($arg -eq '--help' -or $arg -eq '-h') {
        Show-Usage
        exit 0
    }
    Write-Error "未知参数: $arg"
    Show-Usage
    exit 1
}

$BackendDir = Join-Path $Root 'backend'
Set-Location $BackendDir

$Python = Join-Path $BackendDir '.venv\Scripts\python.exe'
$Uvicorn = Join-Path $BackendDir '.venv\Scripts\uvicorn.exe'

if (-not (Test-Path $Python)) {
    $py = Get-Command python -ErrorAction SilentlyContinue
    if (-not $py) { $py = Get-Command py -ErrorAction SilentlyContinue }
    if (-not $py) { throw '未找到 Python，请先安装 Python 3.11+' }
    if ($py.Name -eq 'py.exe') {
        & py -3 -m venv .venv
    } else {
        & python -m venv .venv
    }
    & $Python -m pip install -r requirements.txt
}

& $Uvicorn app.main:app `
    --app-dir $BackendDir `
    --host $HostAddr `
    --port 8000 `
    --reload `
    --reload-dir (Join-Path $BackendDir 'app') `
    --timeout-graceful-shutdown 0
exit $LASTEXITCODE
