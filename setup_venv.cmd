@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
set "VENV_DIR=%SCRIPT_DIR%.venv"
set "VENV_PY=%VENV_DIR%\Scripts\python.exe"

if not exist "%VENV_PY%" (
    python -m venv "%VENV_DIR%"
    if errorlevel 1 exit /b %errorlevel%
)

"%VENV_PY%" -m pip install --upgrade pip
if errorlevel 1 exit /b %errorlevel%

"%VENV_PY%" -m pip install -r "%SCRIPT_DIR%requirements.txt"
if errorlevel 1 exit /b %errorlevel%

echo [OK] venv ready: "%VENV_DIR%"
