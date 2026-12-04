@echo off
REM Record the NetSentinel demo video. Run install.bat first.
cd /d "%~dp0.."
if not exist .venv\Scripts\python.exe (echo Run install.bat first & exit /b 1)
.venv\Scripts\python.exe -c "import playwright" 2>nul || .venv\Scripts\python.exe -m pip install -r demo\requirements-demo.txt || exit /b 1
.venv\Scripts\python.exe -m playwright install chromium || exit /b 1
.venv\Scripts\python.exe demo\record_demo.py %*
