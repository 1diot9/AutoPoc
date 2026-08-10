# AutoPoc 停止前后端（Windows）
# 示例：
#   .\scripts\run\stop.ps1
#   scripts\run\stop.cmd
$ErrorActionPreference = 'Continue'
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$RunDir = Join-Path $Root '.run'
$BackendPidFile = Join-Path $RunDir 'backend.pid'
$FrontendPidFile = Join-Path $RunDir 'frontend.pid'

function Stop-Tree([int]$ProcessId) {
    if ($ProcessId -le 0) { return }
    try {
        $null = Get-Process -Id $ProcessId -ErrorAction Stop
    } catch {
        return
    }
    # /T：结束进程树（uvicorn reloader / npm / vite 等子进程）
    & taskkill.exe /PID $ProcessId /T /F 2>$null | Out-Null
}

function Stop-ByPort([int]$Port) {
    $pids = @()
    try {
        $pids = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue |
            Select-Object -ExpandProperty OwningProcess -Unique)
    } catch {
        $pids = @(
            netstat -ano |
            Select-String ":$Port\s+.*LISTENING\s+(\d+)$" |
            ForEach-Object { $_.Matches.Groups[1].Value } |
            Select-Object -Unique
        )
    }
    foreach ($procId in $pids) {
        if ($procId) { Stop-Tree ([int]$procId) }
    }
}

$stopped = $false

foreach ($pidFile in @($BackendPidFile, $FrontendPidFile)) {
    if (Test-Path $pidFile) {
        $procId = (Get-Content $pidFile -ErrorAction SilentlyContinue | Select-Object -First 1).Trim()
        if ($procId) {
            Stop-Tree ([int]$procId)
            $stopped = $true
        }
        Remove-Item $pidFile -Force -ErrorAction SilentlyContinue
    }
}

Stop-ByPort 8000
Stop-ByPort 5173

if ($stopped) {
    Write-Host 'AutoPoc 已停止'
} else {
    Write-Host 'AutoPoc 未在运行（无 pid 记录）；已尝试清理 8000/5173 端口'
}
