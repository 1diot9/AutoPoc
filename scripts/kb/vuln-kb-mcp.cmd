@echo off
REM AutoPoc vuln-kb MCP: stdio (default) or HTTP (Windows)
REM Examples:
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

REM MCP stdio must keep stdin/stdout on the child; call preserves console handles
".venv\Scripts\python.exe" -m app.mcp.vuln_kb_server %*
set "EC=%ERRORLEVEL%"
popd
exit /b %EC%
