@echo off
REM AutoPoc 漏洞库 CLI：转调 tools\autopoc-kb（仅扫可移植 kb/）
REM 示例：
REM   scripts\autopoc-kb.cmd --kb-dir .\kb search-vulns --component confluence
setlocal EnableExtensions
set "ROOT=%~dp0.."
call "%ROOT%\tools\autopoc-kb\autopoc-kb.cmd" %*
exit /b %ERRORLEVEL%
