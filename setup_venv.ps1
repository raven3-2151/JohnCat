$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvDir = Join-Path $ScriptDir ".venv"
$VenvPy = Join-Path $VenvDir "Scripts\python.exe"

if (-not (Test-Path $VenvPy)) {
    python -m venv $VenvDir
}

& $VenvPy -m pip install --upgrade pip
& $VenvPy -m pip install -r (Join-Path $ScriptDir "requirements.txt")

Write-Host "[OK] venv ready: $VenvDir"
