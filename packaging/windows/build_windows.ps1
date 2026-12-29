param(
    [string]$OutputRoot = (Join-Path $env:TEMP "NetSentry-Build"),
    [switch]$SkipFrontendBuild
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir "..\..")).Path
$PythonExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$SpecPath = Join-Path $ScriptDir "NetSentry.spec"

if (-not (Test-Path $PythonExe)) {
    throw "Virtual environment Python not found at $PythonExe"
}

Push-Location $RepoRoot
try {
    if (-not $SkipFrontendBuild) {
        Write-Host "Building React production frontend..."
        npm --prefix frontend ci
        if ($LASTEXITCODE -ne 0) { throw "npm ci failed" }
        npm --prefix frontend run build
        if ($LASTEXITCODE -ne 0) { throw "npm run build failed" }
    }

    if (-not (Test-Path (Join-Path $RepoRoot "frontend\dist\index.html"))) {
        throw "frontend\dist\index.html is missing. Run 'npm --prefix frontend run build' first."
    }

    $DistDir = Join-Path $OutputRoot "dist"
    $WorkDir = Join-Path $OutputRoot "work"
    New-Item -ItemType Directory -Force -Path $DistDir, $WorkDir | Out-Null

    Write-Host "Running PyInstaller --onedir build into $DistDir..."
    & $PythonExe -m PyInstaller --noconfirm --clean --distpath $DistDir --workpath $WorkDir $SpecPath
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller build failed" }

    $ExePath = Join-Path $DistDir "NetSentry\NetSentry.exe"
    if (-not (Test-Path $ExePath)) {
        throw "Expected executable not found at $ExePath"
    }
    Write-Host "Build succeeded: $ExePath"
} finally {
    Pop-Location
}
