@echo off
setlocal EnableExtensions
cd /d "%~dp0"

if not exist ".venv\Scripts\activate.bat" (
  echo Creating virtual environment...
  python -m venv .venv
  if errorlevel 1 (
    echo Failed to create .venv — install Python 3.11+ and try again.
    pause
    exit /b 1
  )
)

call .venv\Scripts\activate.bat
python -m pip install -q -r requirements.txt

if not exist "agent-config.json" (
  echo.
  echo agent-config.json not found.
  echo Copy agent-config.employee.example.json to agent-config.json
  echo Edit server_url to your admin PC IP, e.g. http://192.168.56.101:8000
  echo.
  pause
  exit /b 1
)

echo.
echo MOJ employee agent — reporting to server in agent-config.json
echo Close with Ctrl+C
echo.
python agent.py
pause
endlocal
