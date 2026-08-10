# AutoPoc 前端前台调试（Windows）
# 示例：
#   .\scripts\run\dev-frontend.ps1
#   .\scripts\run\dev-frontend.ps1 --host 0.0.0.0
#   scripts\run\dev-frontend.cmd --host 0.0.0.0
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$HostAddr = '127.0.0.1'

function Show-Usage {
    @"
用法: dev-frontend.ps1 / dev-frontend.cmd [--host ADDR]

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

$FrontendDir = Join-Path $Root 'frontend'
Set-Location $FrontendDir

if (-not (Test-Path (Join-Path $FrontendDir 'node_modules'))) {
    npm install
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

npm run dev -- --host $HostAddr --port 5173
exit $LASTEXITCODE
