@echo off
REM Agent 漏洞库 MCP：stdio（默认）或 HTTP（Windows）
REM 示例：
REM   scripts\kb\vuln-kb-mcp.cmd
REM   scripts\kb\vuln-kb-mcp.cmd --transport http --port 8765
REM   set AUTOPOC_KB_TOKEN=secret&& scripts\kb\vuln-kb-mcp.cmd --transport http --host 0.0.0.0
setlocal EnableExtensions
set "ROOT=%~dp0..\.."
pushd "%ROOT%\backend" || exit /b 1

if not exist ".venv\Scripts\python.exe" (
  where python >nul 2>&1
  if not errorlevel 1 (
    python -m venv .venv
  ) else (
    py -3 -m venv .venv
  )
  if errorlevel 1 (
    echo Failed to create venv. Install Python 3 and retry. 1>&2
    popd
    exit /b 1
  )
  ".venv\Scripts\python.exe" -m pip install -r requirements.txt
  if errorlevel 1 (
    popd
    exit /b 1
  )
)

".venv\Scripts\python.exe" -c "import mcp" 1>nul 2>nul
if errorlevel 1 (
  ".venv\Scripts\python.exe" -m pip install -r requirements.txt
  if errorlevel 1 (
    popd
    exit /b 1
  )
)

REM MCP stdio 必须把 stdin/stdout 交给子进程；用 call 保持当前控制台句柄
".venv\Scripts\python.exe" -m app.mcp.vuln_kb_server %*
set "EC=%ERRORLEVEL%"
popd
exit /b %EC%
