@echo off
REM AutoPoc 停止前后端（Windows）
REM 示例：
REM   scripts\run\stop.cmd
setlocal EnableExtensions
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0stop.ps1" %*
exit /b %ERRORLEVEL%
