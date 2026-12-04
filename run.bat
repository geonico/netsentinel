@echo off
REM Start NetSentinel. Set HOST / PORT to override.
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe (echo Run install.bat first & exit /b 1)
if "%HOST%"=="" set HOST=127.0.0.1
if "%PORT%"=="" set PORT=8000
.venv\Scripts\python.exe -m uvicorn app.main:app --host %HOST% --port %PORT%
