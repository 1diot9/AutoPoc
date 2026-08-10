@echo off
REM AutoPoc 一键启动（Windows）
REM 示例：
REM   scripts\run\start.cmd
REM   scripts\run\start.cmd --host 0.0.0.0
setlocal EnableExtensions
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0start.ps1" %*
exit /b %ERRORLEVEL%
