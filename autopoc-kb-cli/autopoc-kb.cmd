@echo off
REM AutoPoc kb-only CLI (stdlib + Python 3; no backend / venv)
REM Example:
REM   autopoc-kb.cmd --kb-dir C:\path\to\kb search-vulns -c confluence
setlocal EnableExtensions
set "HERE=%~dp0"
set "PYTHONPATH=%HERE%;%PYTHONPATH%"
where python >nul 2>&1
if not errorlevel 1 (
  python -m autopoc_kb %*
  exit /b %ERRORLEVEL%
)
py -3 -m autopoc_kb %*
exit /b %ERRORLEVEL%
