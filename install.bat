@echo off
REM Create a private virtualenv in .venv and install dependencies.
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe (
  py -3 -m venv .venv 2>nul || python -m venv .venv
  if errorlevel 1 (echo Python 3.9+ is required: https://www.python.org/downloads/ & exit /b 1)
)
.venv\Scripts\python.exe -m pip install --upgrade pip
.venv\Scripts\python.exe -m pip install -r requirements.txt || exit /b 1
echo.
echo Installed. Start it with: run.bat   (then open http://127.0.0.1:8000)
