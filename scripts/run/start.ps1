# AutoPoc 一键启动（Windows）
# 示例：
#   .\scripts\run\start.ps1
#   .\scripts\run\start.ps1 --host 0.0.0.0
#   .\scripts\run\start.ps1 --reload
#   scripts\run\start.cmd --host 0.0.0.0
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$RunDir = Join-Path $Root '.run'
$BackendPidFile = Join-Path $RunDir 'backend.pid'
$FrontendPidFile = Join-Path $RunDir 'frontend.pid'
$BackendLog = Join-Path $RunDir 'backend.log'
$FrontendLog = Join-Path $RunDir 'frontend.log'
$HostAddr = '127.0.0.1'
$Reload = $false

function Show-Usage {
    @"
用法: start.ps1 / start.cmd [--host ADDR] [--reload]

  --host, -H ADDR   绑定地址（默认 127.0.0.1；对局域网开放可用 0.0.0.0）
  --reload          启用 uvicorn 热重载（默认关闭；开发改代码可用）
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
    if ($arg -eq '--reload') {
        $Reload = $true
        $i += 1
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

function Test-PidRunning([string]$PidFile) {
    if (-not (Test-Path $PidFile)) { return $false }
    $procId = (Get-Content $PidFile -ErrorAction SilentlyContinue | Select-Object -First 1).Trim()
    if (-not $procId) { return $false }
    try {
        $null = Get-Process -Id ([int]$procId) -ErrorAction Stop
        return $true
    } catch {
        return $false
    }
}

function Test-PortInUse([int]$Port) {
    try {
        $conns = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
        return $null -ne $conns
    } catch {
        $lines = netstat -ano | Select-String ":$Port\s+.*LISTENING"
        return $null -ne $lines
    }
}

New-Item -ItemType Directory -Force -Path $RunDir | Out-Null

if (Test-PidRunning $BackendPidFile) {
    Write-Host "后端已在运行 (PID $(Get-Content $BackendPidFile))，请先执行 scripts\run\stop.cmd"
    exit 1
}
if (Test-PidRunning $FrontendPidFile) {
    Write-Host "前端已在运行 (PID $(Get-Content $FrontendPidFile))，请先执行 scripts\run\stop.cmd"
    exit 1
}

foreach ($port in 8000, 5173) {
    if (Test-PortInUse $port) {
        Write-Host "端口 $port 已被占用，请先释放或执行 scripts\run\stop.cmd"
        exit 1
    }
}

Write-Host "正在启动 AutoPoc（host=$HostAddr）…"

$BackendDir = Join-Path $Root 'backend'
$FrontendDir = Join-Path $Root 'frontend'
$Python = Join-Path $BackendDir '.venv\Scripts\python.exe'
$Uvicorn = Join-Path $BackendDir '.venv\Scripts\uvicorn.exe'

Push-Location $BackendDir
try {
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
} finally {
    Pop-Location
}

# 用 cmd 重定向，避免 Start-Process 无法把 stdout/stderr 写到同一文件
# 默认不 --reload；需要热重载时传 --reload（只监视 app/，避免 data/ 误触发）
$reloadArgs = if ($Reload) { " --reload --reload-dir `"$BackendDir\app`"" } else { '' }
$backendCmd = @"
"$Uvicorn" app.main:app --app-dir "$BackendDir" --host $HostAddr --port 8000$reloadArgs --timeout-graceful-shutdown 0 > "$BackendLog" 2>&1
"@
$backend = Start-Process -FilePath 'cmd.exe' -ArgumentList @('/c', $backendCmd) `
    -WorkingDirectory $BackendDir `
    -WindowStyle Hidden `
    -PassThru
$backend.Id | Set-Content -Path $BackendPidFile -Encoding ascii

Push-Location $FrontendDir
try {
    if (-not (Test-Path (Join-Path $FrontendDir 'node_modules'))) {
        npm install
        if ($LASTEXITCODE -ne 0) { throw 'npm install 失败' }
    }
} finally {
    Pop-Location
}

$npm = (Get-Command npm.cmd -ErrorAction SilentlyContinue)
if (-not $npm) { $npm = Get-Command npm -ErrorAction Stop }
$frontendCmd = @"
"$($npm.Source)" run dev -- --host $HostAddr --port 5173 > "$FrontendLog" 2>&1
"@
$frontend = Start-Process -FilePath 'cmd.exe' -ArgumentList @('/c', $frontendCmd) `
    -WorkingDirectory $FrontendDir `
    -WindowStyle Hidden `
    -PassThru
$frontend.Id | Set-Content -Path $FrontendPidFile -Encoding ascii

Start-Sleep -Seconds 1

if (-not (Test-PidRunning $BackendPidFile)) {
    Write-Host "后端启动失败，查看日志: $BackendLog"
    if (Test-Path $BackendLog) { Get-Content $BackendLog -Tail 20 }
    exit 1
}
if (-not (Test-PidRunning $FrontendPidFile)) {
    Write-Host "前端启动失败，查看日志: $FrontendLog"
    if (Test-Path $FrontendLog) { Get-Content $FrontendLog -Tail 20 }
    & (Join-Path $PSScriptRoot 'stop.ps1') 2>$null
    exit 1
}

$DisplayHost = if ($HostAddr -eq '0.0.0.0') { '127.0.0.1' } else { $HostAddr }
Write-Host ""
Write-Host "AutoPoc 已启动（绑定 $HostAddr）"
Write-Host "  API:  http://${DisplayHost}:8000"
Write-Host "  UI:   http://${DisplayHost}:5173"
if ($HostAddr -eq '0.0.0.0') {
    Write-Host "  提示: 已对所有网卡开放，可用本机局域网 IP 从其他设备访问"
}
Write-Host "  日志: $RunDir\*.log"
Write-Host "  停止: scripts\run\stop.cmd"
Write-Host ""
