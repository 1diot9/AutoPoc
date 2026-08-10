@echo off
REM AutoPoc 后端前台调试（Windows）
REM 示例：
REM   scripts\run\dev-backend.cmd
REM   scripts\run\dev-backend.cmd --host 0.0.0.0
setlocal EnableExtensions
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0dev-backend.ps1" %*
exit /b %ERRORLEVEL%
