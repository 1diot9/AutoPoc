@echo off
REM AutoPoc one-click stop (Windows). Self-contained: no PowerShell script needed.
REM Usage:
REM   stop.cmd
REM Kills the process trees listening on the ports recorded by start.cmd
REM in .run\ports ^(falls back to 5092 / 5091^).
REM Set AUTOPOC_NO_PAUSE=1 to skip the "press any key" prompt.
REM NOTE: keep this file ASCII-only with CRLF line endings.
setlocal EnableExtensions

set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"
set "RUN_DIR=%ROOT%\.run"
set "PORTS_FILE=%RUN_DIR%\ports"

set "API_PORT=5092"
set "UI_PORT=5091"
if exist "%PORTS_FILE%" (
    for /f "usebackq tokens=1,2 delims==" %%A in ("%PORTS_FILE%") do (
        if /i "%%A"=="api" set "API_PORT=%%B"
        if /i "%%A"=="ui" set "UI_PORT=%%B"
    )
)

set "KILLED="
call :kill_port %API_PORT%
call :kill_port %UI_PORT%

if exist "%PORTS_FILE%" del /f /q "%PORTS_FILE%" >nul 2>&1
if exist "%RUN_DIR%\backend.pid" del /f /q "%RUN_DIR%\backend.pid" >nul 2>&1
if exist "%RUN_DIR%\frontend.pid" del /f /q "%RUN_DIR%\frontend.pid" >nul 2>&1

if defined KILLED (
    echo AutoPoc stopped
) else (
    echo AutoPoc is not running ^(nothing listening on %API_PORT% / %UI_PORT%^)
)

REM Wait for a keypress so the result stays on screen. Set
REM AUTOPOC_NO_PAUSE=1 to skip the wait (scripts / CI).
if not defined AUTOPOC_NO_PAUSE (
    echo.
    pause
)
exit /b 0

:kill_port
for /f "tokens=5" %%P in ('netstat -ano ^| findstr /R /C:":%~1 .*LISTENING"') do (
    if not "%%P"=="0" (
        taskkill /PID %%P /T /F >nul 2>&1
        set "KILLED=1"
    )
)
exit /b 0
