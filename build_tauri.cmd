@echo off
chcp 65001 >nul
set "SCRIPT_DIR=%~dp0"

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%build_tauri.ps1" %*
exit /b %ERRORLEVEL%
