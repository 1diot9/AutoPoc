@echo off
REM AutoPoc 前端前台调试（Windows）
REM 示例：
REM   scripts\run\dev-frontend.cmd
REM   scripts\run\dev-frontend.cmd --host 0.0.0.0
setlocal EnableExtensions
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0dev-frontend.ps1" %*
exit /b %ERRORLEVEL%
