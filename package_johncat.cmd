@echo off
chcp 65001 >nul
setlocal

set "SCRIPT_DIR=%~dp0"
cd /d "%SCRIPT_DIR%"

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%package_johncat.ps1" %*
set "EXIT_CODE=%ERRORLEVEL%"

echo.
if "%EXIT_CODE%"=="0" (
  echo JohnCat packaging finished.
) else (
  echo JohnCat packaging failed. Exit code: %EXIT_CODE%
)
echo.
pause
exit /b %EXIT_CODE%
