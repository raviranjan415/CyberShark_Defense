@echo off
setlocal
cd /d "%~dp0"
if not exist "venv\Scripts\python.exe" (
  py -3.12 -m venv venv
  if errorlevel 1 goto failed
)
if not exist "venv\.cybershark-installed" (
  "venv\Scripts\python.exe" -m pip install -r requirements.txt
  if errorlevel 1 goto failed
  echo installed> "venv\.cybershark-installed"
)
"venv\Scripts\python.exe" run_local.py
if errorlevel 1 goto failed
exit /b 0
:failed
echo Startup failed. Check the error above and install Python 3.12 with the Windows Python launcher.
pause
exit /b 1
