@echo off
REM Start NetSentinel. "run.bat --demo" for the simulated demo network. Set HOST / PORT to override.
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe (echo Run install.bat first & exit /b 1)
if "%1"=="--demo" (
  set NETSENTINEL_DEMO=1
  if "%NETSENTINEL_DATA%"=="" set NETSENTINEL_DATA=data-demo
)
if "%HOST%"=="" set HOST=127.0.0.1
if "%PORT%"=="" set PORT=8000
.venv\Scripts\python.exe -m uvicorn app.main:app --host %HOST% --port %PORT% --workers 1
