@echo off
chcp 65001 >nul
set "SCRIPT_DIR=%~dp0"
set "VENV_PY=%SCRIPT_DIR%.venv\Scripts\python.exe"

if not exist "%VENV_PY%" (
    echo [!] venv not found. Run "%SCRIPT_DIR%setup_venv.cmd" first.
    exit /b 1
)

"%VENV_PY%" "%SCRIPT_DIR%johncat_cmd.py" %*
