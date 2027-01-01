chcp 65001 >nul
set "SCRIPT_DIR=%~dp0"
set "PY=%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
"%PY%" "%SCRIPT_DIR%johncat_cmd.py" %*
