@echo off
setlocal EnableExtensions
cd /d "%~dp0"

if "%~1"=="" (
  echo Usage: start-server.cmd path\to\.venv\Scripts\activate.bat [port]
  echo This script is started by start-moj-monitor.bat — optional port defaults to 8000.
  pause
  exit /b 1
)

set "SRV_PORT=%~2"
if "%SRV_PORT%"=="" set "SRV_PORT=8000"

call "%~1"
if errorlevel 1 (
  echo Failed to activate virtual environment:
  echo   %~1
  pause
  exit /b 1
)

if not exist "..\frontend\templates\auth_login.html" (
  echo.
  echo ERROR: frontend UI not found at ..\frontend\templates\
  echo The server needs the full project tree: backend\ next to frontend\
  echo Fix: use the repo root folder, or copy the frontend\ folder beside backend\.
  echo.
  pause
  exit /b 1
)

echo.
echo Installing / updating backend dependencies...
python -m pip install -r requirements.txt
if errorlevel 1 (
  echo.
  echo pip install failed — see messages above. Try:
  echo   python -m pip install -r requirements.txt
  echo.
  pause
  exit /b 1
)

echo.
echo Verifying Python imports ^(FastAPI app loads^)...
python -c "import multipart; import app"
if errorlevel 1 (
  echo.
  echo Import check failed. Common fix:
  echo   python -m pip install -r requirements.txt
  echo.
  pause
  exit /b 1
)

echo.
echo MOJ server  http://127.0.0.1:%SRV_PORT%/
echo If the browser shows Internal Server Error, scroll up in THIS window for the Python traceback.
echo Stop the server with Ctrl+C.
echo.
python -m uvicorn app:app --host 0.0.0.0 --port %SRV_PORT%
echo.
pause
endlocal
