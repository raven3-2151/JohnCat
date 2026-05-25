param(
    [ValidateSet("none", "nsis", "msi", "all")]
    [string]$BundleTarget = "none",
    [switch]$SkipDictionary,
    [switch]$NoClean,
    [switch]$NoOpen,
    [switch]$Dev
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$BuildScript = Join-Path $ScriptDir "build_tauri.ps1"
$PortableDir = Join-Path $ScriptDir "dist\JohnCat-tauri-portable"

function Write-Step {
    param([string]$Message)
    Write-Host ""
    Write-Host "==> $Message" -ForegroundColor Cyan
}

try {
    if (-not (Test-Path $BuildScript)) {
        throw "Missing build script: $BuildScript"
    }

    Write-Host "JohnCat one-click package" -ForegroundColor Green
    Write-Host "Workspace: $ScriptDir"
    Write-Host "Bundle target: $BundleTarget"

    Write-Step "Running Tauri packaging workflow"
    & $BuildScript `
        -BundleTarget $BundleTarget `
        -SkipDictionary:$SkipDictionary.IsPresent `
        -NoClean:$NoClean.IsPresent `
        -Dev:$Dev.IsPresent
    if ($LASTEXITCODE -ne 0) {
        throw "build_tauri.ps1 failed with exit code $LASTEXITCODE."
    }

    if (-not $Dev) {
        if (-not (Test-Path $PortableDir)) {
            throw "Portable package was not created: $PortableDir"
        }

        Write-Step "Package output"
        Write-Host $PortableDir -ForegroundColor Green

        if (-not $NoOpen) {
            Start-Process explorer.exe -ArgumentList "`"$PortableDir`""
        }
    }

    Write-Host ""
    Write-Host "[OK] JohnCat package workflow finished." -ForegroundColor Green
    exit 0
} catch {
    Write-Host ""
    Write-Host "[FAILED] $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
