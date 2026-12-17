@echo off
REM AutoPoc one-click start (Windows). Self-contained: no PowerShell script needed.
REM Usage:
REM   start.cmd
REM   start.cmd --host 0.0.0.0
REM   start.cmd --reload
REM   start.cmd --api-port 5192 --ui-port 5191
REM Set AUTOPOC_NO_PAUSE=1 to skip the "press any key" prompt.
REM NOTE: keep this file ASCII-only with CRLF line endings.
setlocal EnableExtensions

set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"
set "RUN_DIR=%ROOT%\.run"
set "BACKEND=%ROOT%\backend"
set "FRONTEND=%ROOT%\frontend"
set "BACKEND_LOG=%RUN_DIR%\backend.log"
set "FRONTEND_LOG=%RUN_DIR%\frontend.log"
set "PORTS_FILE=%RUN_DIR%\ports"

set "HOST=127.0.0.1"
set "API_PORT=5092"
set "UI_PORT=5091"
set "RELOAD="

:parse
if "%~1"=="" goto parsed
if /i "%~1"=="--host" goto arg_host
if /i "%~1"=="-H" goto arg_host
if /i "%~1"=="--reload" goto arg_reload
if /i "%~1"=="--api-port" goto arg_api
if /i "%~1"=="--ui-port" goto arg_ui
if /i "%~1"=="--port" goto arg_port
if /i "%~1"=="--help" goto usage
if /i "%~1"=="-h" goto usage
echo Unknown option: %~1
goto usage_err

:arg_host
if "%~2"=="" goto missing_host
set "HOST=%~2"
shift
shift
goto parse

:missing_host
echo Missing value for --host
goto usage_err

:arg_reload
set "RELOAD=1"
shift
goto parse

:arg_api
if "%~2"=="" goto missing_api
call :check_port --api-port "%~2"
if errorlevel 1 goto usage_err
set "API_PORT=%~2"
shift
shift
goto parse

:missing_api
echo Missing value for --api-port
goto usage_err

:arg_ui
if "%~2"=="" goto missing_ui
call :check_port --ui-port "%~2"
if errorlevel 1 goto usage_err
set "UI_PORT=%~2"
shift
shift
goto parse

:missing_ui
echo Missing value for --ui-port
goto usage_err

:arg_port
echo Use --api-port and --ui-port separately
goto usage_err

:parsed
if "%API_PORT%"=="%UI_PORT%" (
    echo API and UI cannot share the same port
    goto fail
)
if not exist "%RUN_DIR%" mkdir "%RUN_DIR%"

set "CONFLICT="
call :port_pids %API_PORT%
if defined PORT_PIDS (
    echo API port %API_PORT% is already in use. Use --api-port, or run stop.cmd first.
    echo   example: start.cmd --api-port 5192
    set "CONFLICT=1"
)
call :port_pids %UI_PORT%
if defined PORT_PIDS (
    echo UI port %UI_PORT% is already in use. Use --ui-port, or run stop.cmd first.
    echo   example: start.cmd --ui-port 5191
    set "CONFLICT=1"
)
if defined CONFLICT goto fail
REM ---------- backend venv ----------
set "VENV_PY=%BACKEND%\.venv\Scripts\python.exe"
set "UVICORN=%BACKEND%\.venv\Scripts\uvicorn.exe"
if not exist "%BACKEND%\requirements.txt" (
    echo requirements.txt not found: %BACKEND%\requirements.txt
    goto fail
)
if not exist "%VENV_PY%" (
    echo Creating backend virtualenv...
    pushd "%BACKEND%"
    where python >nul 2>&1
    if not errorlevel 1 (
        python -m venv .venv
    ) else (
        py -3 -m venv .venv
    )
    popd
    if not exist "%VENV_PY%" (
        echo Failed to create virtualenv. Install Python 3.11+ and retry.
        goto fail
    )
)
"%VENV_PY%" -c "import fastapi, uvicorn" >nul 2>&1
if errorlevel 1 (
    echo Installing backend dependencies...
    pushd "%BACKEND%"
    "%VENV_PY%" -m pip install -r requirements.txt
    if errorlevel 1 (
        echo Default PyPI index failed, retrying with Aliyun mirror...
        "%VENV_PY%" -m pip install -r requirements.txt -i https://mirrors.aliyun.com/pypi/simple/ --trusted-host mirrors.aliyun.com
    )
    if errorlevel 1 (
        echo Aliyun mirror failed, retrying with official PyPI...
        "%VENV_PY%" -m pip install -r requirements.txt -i https://pypi.org/simple --trusted-host pypi.org --trusted-host files.pythonhosted.org
    )
    popd
    "%VENV_PY%" -c "import fastapi, uvicorn" >nul 2>&1
    if errorlevel 1 (
        echo Failed to install backend dependencies. Check network or pip mirror.
        goto fail
    )
)
if not exist "%UVICORN%" (
    echo uvicorn not found: %UVICORN%
    goto fail
)

echo Starting AutoPoc ^(host=%HOST%, api=%API_PORT%, ui=%UI_PORT%^)...

> "%PORTS_FILE%" echo api=%API_PORT%
>> "%PORTS_FILE%" echo ui=%UI_PORT%

REM ---------- launchers ----------
REM Each service runs through a tiny launcher script that is started fully
REM hidden (no window, no taskbar button). Keeping the command inside a
REM launcher file avoids quoting/escaping problems.
set "BACKEND_LAUNCHER=%RUN_DIR%\_backend.cmd"
set "FRONTEND_LAUNCHER=%RUN_DIR%\_frontend.cmd"

REM --timeout-graceful-shutdown 0 avoids hanging on long-lived connections.
set "RELOAD_ARGS="
if defined RELOAD set "RELOAD_ARGS= --reload --reload-dir ""%BACKEND%\app"""
> "%BACKEND_LAUNCHER%" echo @echo off
>> "%BACKEND_LAUNCHER%" echo cd /d "%BACKEND%"
>> "%BACKEND_LAUNCHER%" echo "%UVICORN%" app.main:app --app-dir "%BACKEND%" --host %HOST% --port %API_PORT%%RELOAD_ARGS% --timeout-graceful-shutdown 0 ^> "%BACKEND_LOG%" 2^>^&1

REM ---------- backend ----------
call :launch_hidden "%BACKEND_LAUNCHER%"

REM ---------- frontend ----------
if not exist "%FRONTEND%\node_modules" (
    echo Installing frontend dependencies...
    pushd "%FRONTEND%"
    call npm install
    if errorlevel 1 (
        popd
        echo npm install failed
        goto fail
    )
    popd
)
> "%FRONTEND_LAUNCHER%" echo @echo off
>> "%FRONTEND_LAUNCHER%" echo cd /d "%FRONTEND%"
>> "%FRONTEND_LAUNCHER%" echo set AUTOPOC_API_PORT=%API_PORT%
>> "%FRONTEND_LAUNCHER%" echo set AUTOPOC_UI_PORT=%UI_PORT%
>> "%FRONTEND_LAUNCHER%" echo call npm run dev -- --host %HOST% --port %UI_PORT% --strictPort ^> "%FRONTEND_LOG%" 2^>^&1
call :launch_hidden "%FRONTEND_LAUNCHER%"

REM ---------- wait for readiness ----------
REM Poll the ports instead of a fixed sleep: a cold start imports the KB seed
REM zip and can take well over 3 seconds. `ping` is the delay because `timeout`
REM fails outright when stdin is redirected (scripts / CI).
echo Waiting for backend on port %API_PORT%...
call :wait_port %API_PORT% 120
if errorlevel 1 (
    echo Backend did not start within 120s. Log:
    if exist "%BACKEND_LOG%" type "%BACKEND_LOG%"
    call "%~dp0stop.cmd" >nul 2>&1
    goto fail
)
echo Waiting for frontend on port %UI_PORT%...
call :wait_port %UI_PORT% 60
if errorlevel 1 (
    echo Frontend did not start within 60s. Log:
    if exist "%FRONTEND_LOG%" type "%FRONTEND_LOG%"
    call "%~dp0stop.cmd" >nul 2>&1
    goto fail
)

set "DISPLAY_HOST=%HOST%"
if "%HOST%"=="0.0.0.0" set "DISPLAY_HOST=127.0.0.1"

echo.
echo AutoPoc started ^(bound to %HOST%^)
echo   API:  http://%DISPLAY_HOST%:%API_PORT%
echo   UI:   http://%DISPLAY_HOST%:%UI_PORT%
if "%HOST%"=="0.0.0.0" echo   Note: listening on all interfaces; reachable via LAN IP.
echo   Logs: %RUN_DIR%\*.log
echo   Stop: stop.cmd
echo.
echo The services keep running in the background after this window closes.
set "EXITCODE=0"
goto finish

:usage
echo Usage: start.cmd [--host ADDR] [--reload] [--api-port PORT] [--ui-port PORT]
echo.
echo   --host, -H ADDR   bind address ^(default 127.0.0.1; use 0.0.0.0 for LAN^)
echo   --reload          enable uvicorn auto-reload ^(off by default^)
echo   --api-port PORT   backend port ^(default 5092^)
echo   --ui-port PORT    frontend port ^(default 5091^)
echo   -h, --help        show this help
set "EXITCODE=0"
goto finish

:usage_err
echo.
echo Usage: start.cmd [--host ADDR] [--reload] [--api-port PORT] [--ui-port PORT]
set "EXITCODE=1"
goto finish

:fail
REM Error paths come here so the message stays readable.
set "EXITCODE=1"

:finish
REM Always wait for a keypress so the ports / errors stay on screen.
REM The service processes themselves are started hidden, so once this window
REM closes nothing is left in the taskbar. Set AUTOPOC_NO_PAUSE=1 to skip the
REM wait (scripts / CI).
if not defined AUTOPOC_NO_PAUSE (
    echo.
    pause
)
exit /b %EXITCODE%

REM ---------- helpers ----------
:check_port
echo %~2| findstr /R /C:"^[0-9][0-9]*$" >nul
if errorlevel 1 goto bad_port
if %~2 LSS 1 goto bad_port
if %~2 GTR 65535 goto bad_port
exit /b 0
:bad_port
echo %~1 must be an integer port between 1 and 65535
exit /b 1

:port_pids
set "PORT_PIDS="
for /f "tokens=5" %%P in ('netstat -ano ^| findstr /R /C:":%~1 .*LISTENING"') do (
    if not "%%P"=="0" set "PORT_PIDS=%%P"
)
exit /b 0

:wait_port
REM %1 = port, %2 = max seconds to wait. Returns 0 once the port is listening.
set "WAIT_PORT=%~1"
set "WAIT_MAX=%~2"
for /l %%i in (1,1,%WAIT_MAX%) do (
    call :port_pids %WAIT_PORT%
    if defined PORT_PIDS exit /b 0
    ping -n 2 127.0.0.1 >nul 2>&1
)
exit /b 1

:launch_hidden
REM %1 = launcher script path. Starts it with no window and no taskbar button.
REM Falls back to a minimized window if PowerShell is unavailable.
powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~1' -WindowStyle Hidden" >nul 2>&1
if errorlevel 1 (
    echo   ^(PowerShell unavailable, falling back to a minimized window^)
    start "" /min "%~1"
)
exit /b 0
