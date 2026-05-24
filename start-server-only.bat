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
  pause
  exit /b 1
)

if defined MOJ_PORT (
  echo Using MOJ_PORT=%MOJ_PORT% ^(from environment^)
) else (
  echo Finding a free TCP port ^(8000-8010^)...
  for /f "delims=" %%p in ('powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0backend\pick-port.ps1"') do set "MOJ_PORT=%%p"
  if not defined MOJ_PORT (
    echo ERROR: No free port between 8000 and 8010.
    pause
    exit /b 1
  )
)

set "MOJ_URL=http://127.0.0.1:%MOJ_PORT%"

echo.
echo MOJ Monitor - server only ^(employee VM runs the agent^)
echo Server: 0.0.0.0:%MOJ_PORT% - dashboard: %MOJ_URL%/
echo Employee agent server_url should be: http://^<THIS-PC-LAN-IP^>:%MOJ_PORT%
echo.

start "MOJ Monitor - server" cmd /k call "%~dp0backend\start-server.cmd" "%VENVACT%" "%MOJ_PORT%"

ping 127.0.0.1 -n 7 >nul
ping 127.0.0.1 -n 4 >nul
start "" "%MOJ_URL%/"

echo Browser opened. Do not run agent.py on this PC if you only monitor the employee VM.
echo.
endlocal
exit /b 0
