param(
    [switch]$SkipDictionary,
    [switch]$Dev,
    [switch]$NoClean,
    [ValidateSet("nsis", "msi", "all", "none")]
    [string]$BundleTarget = "none"
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$TauriDir = Join-Path $ScriptDir "tauri-app"
$VenvPy = Join-Path $ScriptDir ".venv\Scripts\python.exe"
$CargoBin = Join-Path $env:USERPROFILE ".cargo\bin"

if (Test-Path $CargoBin) {
    $env:Path = "$CargoBin;$env:Path"
}

function Write-Step {
    param([string]$Message)
    Write-Host ""
    Write-Host "==> $Message" -ForegroundColor Cyan
}

function Require-Command {
    param([string]$Name, [string]$Hint)
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        throw "$Name was not found. $Hint"
    }
}

function Assert-LastExitCode {
    param([string]$Action)
    if ($LASTEXITCODE -ne 0) {
        throw "$Action failed with exit code $LASTEXITCODE."
    }
}

function Copy-PortablePackage {
    param(
        [string]$ReleaseDir,
        [string]$OutputDir,
        [switch]$SkipDictionary
    )

    $distDir = Join-Path $ScriptDir "dist"
    $resolvedDist = [System.IO.Path]::GetFullPath($distDir)
    $resolvedOutput = [System.IO.Path]::GetFullPath($OutputDir)
    $distPrefix = $resolvedDist.TrimEnd('\') + '\'
    if (-not $resolvedOutput.StartsWith($distPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to clean output outside dist/: $resolvedOutput"
    }

    $appExe = Join-Path $ReleaseDir "johncat.exe"
    $sidecarExe = Join-Path $ReleaseDir "johncat-sidecar.exe"
    if (-not (Test-Path $appExe)) {
        throw "Tauri app executable was not found: $appExe"
    }
    if (-not (Test-Path $sidecarExe)) {
        throw "Tauri sidecar executable was not found: $sidecarExe"
    }

    Remove-Item -LiteralPath $OutputDir -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

    Copy-Item -LiteralPath $appExe -Destination $OutputDir -Force
    Copy-Item -LiteralPath $sidecarExe -Destination $OutputDir -Force

    foreach ($fileName in @("README.md", "LICENSE")) {
        $source = Join-Path $ScriptDir $fileName
        if (Test-Path $source) {
            Copy-Item -LiteralPath $source -Destination $OutputDir -Force
        }
    }

    $johnConvertersSource = Join-Path $ScriptDir "john_converters"
    if (Test-Path $johnConvertersSource) {
        Copy-Item -LiteralPath $johnConvertersSource -Destination (Join-Path $OutputDir "john_converters") -Recurse -Force
    }

    $assetsSource = Join-Path $ScriptDir "assets"
    if (Test-Path $assetsSource) {
        Copy-Item -LiteralPath $assetsSource -Destination (Join-Path $OutputDir "assets") -Recurse -Force
    }

    if (-not $SkipDictionary) {
        $dictionarySource = Join-Path $ScriptDir "dictionary"
        if (Test-Path $dictionarySource) {
            Copy-Item -LiteralPath $dictionarySource -Destination (Join-Path $OutputDir "dictionary") -Recurse -Force
        } else {
            Write-Warning "dictionary/ was not found; portable package will not include wordlists."
        }
    }

    $hashcatSource = Join-Path $ScriptDir "hashcat"
    if (Test-Path $hashcatSource) {
        Copy-Item -LiteralPath $hashcatSource -Destination (Join-Path $OutputDir "hashcat") -Recurse -Force
    }
}

Require-Command "node" "Install Node.js and restart the terminal."
Require-Command "npm" "Install npm and restart the terminal."
Require-Command "rustc" "Install Rust from https://rustup.rs/ and restart the terminal."
Require-Command "cargo" "Install Rust from https://rustup.rs/ and restart the terminal."

if (-not (Test-Path $VenvPy)) {
    Write-Step "Creating virtual environment"
    python -m venv (Join-Path $ScriptDir ".venv")
    Assert-LastExitCode "Creating virtual environment"
}

Write-Step "Installing Python sidecar build dependencies"
& $VenvPy -m pip install --upgrade pip
Assert-LastExitCode "Upgrading pip"
& $VenvPy -m pip install -r (Join-Path $ScriptDir "requirements.txt")
Assert-LastExitCode "Installing Python requirements"
& $VenvPy -m pip install --upgrade pyinstaller
Assert-LastExitCode "Installing PyInstaller"

$rustVerbose = & rustc -vV
$targetLine = $rustVerbose | Where-Object { $_ -like "host:*" } | Select-Object -First 1
$targetTriple = ($targetLine -replace "^host:\s*", "").Trim()
if (-not $targetTriple) {
    throw "Could not determine Rust target triple from rustc -vV."
}

$sidecarBaseName = "johncat-sidecar-$targetTriple"
$binariesDir = Join-Path $TauriDir "src-tauri\binaries"
$sidecarBuildDir = Join-Path $ScriptDir "build\tauri-sidecar"
$sidecarSpecDir = Join-Path $ScriptDir "build\tauri-sidecar-spec"
$sidecarExe = Join-Path $binariesDir "$sidecarBaseName.exe"

if (-not $NoClean) {
    Write-Step "Cleaning previous Tauri sidecar output"
    Remove-Item -LiteralPath $sidecarBuildDir -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $sidecarSpecDir -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $sidecarExe -Force -ErrorAction SilentlyContinue
}

New-Item -ItemType Directory -Force -Path $binariesDir | Out-Null

Write-Step "Building Python sidecar for $targetTriple"
$JohnConvertersSourceDir = Join-Path $ScriptDir "john_converters"
$johnConvertersSpec = "$JohnConvertersSourceDir;john_converters"
& $VenvPy -m PyInstaller `
    --noconfirm `
    --clean `
    --onefile `
    --console `
    --name $sidecarBaseName `
    --distpath $binariesDir `
    --workpath $sidecarBuildDir `
    --specpath $sidecarSpecDir `
    --hidden-import john_converters.scripts.office2john `
    --hidden-import john_converters.scripts.zip2john `
    --add-data $johnConvertersSpec `
    (Join-Path $ScriptDir "johncat_sidecar.py")
Assert-LastExitCode "Building Python sidecar"

if (-not (Test-Path $sidecarExe)) {
    throw "Sidecar was not created: $sidecarExe"
}

Write-Step "Smoke testing sidecar"
$stateJson = & $sidecarExe state "{}"
if ($LASTEXITCODE -ne 0 -or ($stateJson -notmatch '"ok"\s*:\s*true')) {
    throw "Sidecar smoke test failed: $stateJson"
}

Write-Step "Installing frontend dependencies"
Push-Location $TauriDir
try {
    npm install
    Assert-LastExitCode "Installing frontend dependencies"
    $TauriCli = Join-Path $TauriDir "node_modules\.bin\tauri.cmd"
    if (-not (Test-Path $TauriCli)) {
        throw "Tauri CLI was not found: $TauriCli"
    }

    if ($SkipDictionary) {
        Write-Warning "Tauri config currently bundles dictionary/. Remove ../../dictionary from tauri.conf.json if you want a small package."
    }

    if ($Dev) {
        Write-Step "Starting Tauri dev"
        & $TauriCli dev
        Assert-LastExitCode "Running Tauri dev"
    } else {
        Write-Step "Building Tauri package ($BundleTarget)"
        $tauriBuildArgs = @("build")
        if ($BundleTarget -eq "none") {
            $tauriBuildArgs += "--no-bundle"
        } elseif ($BundleTarget -eq "all") {
            # Use the bundle target from tauri.conf.json.
        } else {
            $tauriBuildArgs += @("--bundles", $BundleTarget)
        }
        & $TauriCli @tauriBuildArgs
        Assert-LastExitCode "Building Tauri package"

        Write-Step "Creating portable package"
        $releaseDir = Join-Path $TauriDir "src-tauri\target\release"
        $portableDir = Join-Path $ScriptDir "dist\JohnCat-tauri-portable"
        Copy-PortablePackage -ReleaseDir $releaseDir -OutputDir $portableDir -SkipDictionary:$SkipDictionary
        Write-Host "Portable package: $portableDir" -ForegroundColor Green
    }
} finally {
    Pop-Location
}

Write-Host ""
Write-Host "[OK] Tauri workflow finished." -ForegroundColor Green
