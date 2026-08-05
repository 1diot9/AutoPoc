@echo off
REM AutoPoc 漏洞库 CLI：转调独立 kb-only 包（tools\autopoc-kb）
REM 示例：
REM   scripts\autopoc-kb.cmd --kb-dir .\kb search-vulns --component confluence
REM 本机 app.db 模式请用：cd backend && .venv\Scripts\python.exe -m app.cli …
setlocal EnableExtensions
set "ROOT=%~dp0.."
call "%ROOT%\tools\autopoc-kb\autopoc-kb.cmd" %*
exit /b %ERRORLEVEL%
