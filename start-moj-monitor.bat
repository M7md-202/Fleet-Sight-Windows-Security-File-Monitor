@echo off
setlocal EnableExtensions EnableDelayedExpansion

if exist "%~dp0.venv\Scripts\activate.bat" (
  set "VENVACT=%~dp0.venv\Scripts\activate.bat"
) else if exist "%~dp0backend\.venv\Scripts\activate.bat" (
  set "VENVACT=%~dp0backend\.venv\Scripts\activate.bat"
) else (
  echo No virtual environment found at .venv
  echo From the project folder run: python -m venv .venv
  echo Then: .venv\Scripts\activate
  echo   pip install -r backend\requirements.txt
  echo   pip install -r agent\requirements.txt
  pause
  exit /b 1
)

REM Port 8000 is often still held by a previous uvicorn (WinError 10048). Pick 8000-8010 unless MOJ_PORT is preset.
if defined MOJ_PORT (
  echo Using MOJ_PORT=%MOJ_PORT% ^(from environment^)
) else (
  echo Finding a free TCP port ^(8000-8010^)...
  for /f "delims=" %%p in ('powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0backend\pick-port.ps1"') do set "MOJ_PORT=%%p"
  if not defined MOJ_PORT (
    echo.
    echo ERROR: No free port between 8000 and 8010. Close old server windows or run:
    echo   netstat -ano ^| findstr :8000
    echo Then end the PID shown in the last column, or set MOJ_PORT to a free port before starting.
    echo.
    pause
    exit /b 1
  )
  if not "!MOJ_PORT!"=="8000" echo Note: Port 8000 was busy; using port !MOJ_PORT! instead.
)

set "MOJ_URL=http://127.0.0.1:%MOJ_PORT%"

echo.
echo MOJ Monitor - starting server only ^(employee VM runs the agent^)
echo Server: 0.0.0.0:%MOJ_PORT% - this PC: %MOJ_URL%/
echo Employee VM server_url: http://^<THIS-PC-LAN-IP^>:%MOJ_PORT%
echo See agent\SETUP-EMPLOYEE-VM.md
echo.

start "MOJ Monitor - server" cmd /k call "%~dp0backend\start-server.cmd" "%VENVACT%" "%MOJ_PORT%"

ping 127.0.0.1 -n 7 >nul
ping 127.0.0.1 -n 4 >nul
start "" "%MOJ_URL%/"

echo.
echo Browser opened to %MOJ_URL%/
echo Tip: allow TCP port %MOJ_PORT% on this PC so the employee VM can connect.
echo Do not run agent.py here if you only monitor the employee VM.
echo.
endlocal
exit /b 0
