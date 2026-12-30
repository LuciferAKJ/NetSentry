param(
    [string]$BundleDir = (Join-Path $env:TEMP "NetSentry-Build\dist\NetSentry"),
    [string]$ReleaseDir = (Join-Path $env:TEMP "NetSentry-Release"),
    [string]$Version = "1.0.0",
    [switch]$CompileInstaller,
    [string]$IsccPath = "",
    [string]$PythonExe = ""
)

$ErrorActionPreference = "Stop"

function Get-Sha256Hash([string]$Path) {
    $Stream = [System.IO.File]::OpenRead($Path)
    $Sha256 = [System.Security.Cryptography.SHA256]::Create()
    try {
        return [BitConverter]::ToString($Sha256.ComputeHash($Stream)).Replace("-", "").ToLowerInvariant()
    } finally {
        $Sha256.Dispose()
        $Stream.Dispose()
    }
}

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir "..\..")).Path

New-Item -ItemType Directory -Force -Path $ReleaseDir | Out-Null

# Remove any prior build-manifest.json before validation so any failure leaves no stale metadata.
$ManifestPath = Join-Path $ReleaseDir "build-manifest.json"
if (Test-Path $ManifestPath) { Remove-Item -Force $ManifestPath }

$ExePath = Join-Path $BundleDir "NetSentry.exe"
if (-not (Test-Path $ExePath)) {
    throw "Validated PyInstaller bundle not found at $ExePath"
}

$PyCandidate = $null
if ($PythonExe -and $PythonExe.Trim() -ne "") {
    if (-not (Test-Path $PythonExe)) {
        throw "Specified Python interpreter not found: $PythonExe"
    }
    $PyCandidate = (Resolve-Path $PythonExe).Path
} else {
    $VenvPy = Join-Path $RepoRoot ".venv\Scripts\python.exe"
    if (Test-Path $VenvPy) {
        $PyCandidate = $VenvPy
    }
}

# Stage clean portable directory outside repository
$StageDir = Join-Path $ReleaseDir "portable-stage\NetSentry-$Version-win64-portable"
if (Test-Path $StageDir) { Remove-Item -Recurse -Force $StageDir }
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

Copy-Item -Path (Join-Path $BundleDir "*") -Destination $StageDir -Recurse -Force
Copy-Item -Path (Join-Path $ScriptDir "PORTABLE_README.txt") -Destination (Join-Path $StageDir "README.txt") -Force
Copy-Item -Path (Join-Path $RepoRoot "LICENSE") -Destination (Join-Path $StageDir "LICENSE") -Force
Copy-Item -Path (Join-Path $RepoRoot "THIRD_PARTY_NOTICES.md") -Destination (Join-Path $StageDir "THIRD_PARTY_NOTICES.md") -Force

$UnslopDest = Join-Path $StageDir "third_party\unslop"
New-Item -ItemType Directory -Force -Path $UnslopDest | Out-Null
Copy-Item -Path (Join-Path $RepoRoot ".agents\skills\unslop\LICENSE") -Destination $UnslopDest -Force
Copy-Item -Path (Join-Path $RepoRoot ".agents\skills\unslop\ATTRIBUTION.md") -Destination $UnslopDest -Force

# Verify no forbidden data/model files exist in portable stage
$forbidden = @(Get-ChildItem -Path $StageDir -Recurse -File | Where-Object {
    $_.Name -match '\.(db|db-wal|db-shm|sqlite|pcap|pcapng|joblib|pkl|log)$'
})
if ($forbidden.Count -gt 0) {
    throw ("Forbidden artifacts found in portable stage: " + ($forbidden.Name -join ", "))
}

$ZipPath = Join-Path $ReleaseDir "NetSentry-$Version-win64-portable.zip"
if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
Compress-Archive -Path $StageDir -DestinationPath $ZipPath -CompressionLevel Optimal

$ZipHash = Get-Sha256Hash $ZipPath
$ZipSize = (Get-Item $ZipPath).Length
"$ZipHash  $(Split-Path -Leaf $ZipPath)" | Set-Content -Path "$ZipPath.sha256" -Encoding ascii

$InstallerPath = Join-Path $ReleaseDir "NetSentry-$Version-win64-setup.exe"
$InstallerCompiled = $false
$InstallerInfo = $null
$InnoVersion = $null

if ($CompileInstaller) {
    $ResolvedIscc = $null
    if ($IsccPath -and $IsccPath.Trim() -ne "") {
        if (-not (Test-Path $IsccPath)) {
            throw "Specified ISCC path not found: $IsccPath"
        }
        $ResolvedIscc = (Resolve-Path $IsccPath).Path
    } else {
        $IsccCmd = Get-Command ISCC.exe -ErrorAction SilentlyContinue
        if ($IsccCmd) {
            $ResolvedIscc = $IsccCmd.Source
        } elseif (Test-Path "C:\Program Files\Inno Setup 7\ISCC.exe") {
            $ResolvedIscc = "C:\Program Files\Inno Setup 7\ISCC.exe"
        } elseif (Test-Path "C:\Program Files (x86)\Inno Setup 7\ISCC.exe") {
            $ResolvedIscc = "C:\Program Files (x86)\Inno Setup 7\ISCC.exe"
        }
    }
    if (-not $ResolvedIscc) {
        throw "Inno Setup compiler (ISCC.exe) not found. Install Inno Setup 7 or compile packaging\windows\NetSentry.iss manually."
    }

    # Remove only an existing target installer for this exact version so a failed compile
    # can never be mistaken for fresh output.
    if (Test-Path $InstallerPath) { Remove-Item -Force $InstallerPath }
    if (Test-Path "$InstallerPath.sha256") { Remove-Item -Force "$InstallerPath.sha256" }

    $IssPath = Join-Path $ScriptDir "NetSentry.iss"
    try {
        $IsccOutput = & $ResolvedIscc "/DBundleDir=$BundleDir" "/DOutputDir=$ReleaseDir" "/DMyAppVersion=$Version" $IssPath 2>&1
        $IsccExit = $LASTEXITCODE
        $IsccOutput | ForEach-Object { Write-Output $_ }
        if ($IsccExit -ne 0) { throw "ISCC.exe failed with exit code $IsccExit" }
        if (-not (Test-Path $InstallerPath)) {
            throw "ISCC.exe exited 0 but expected installer was not created at $InstallerPath"
        }

        $VerMatch = ($IsccOutput | Out-String) -match 'Compiler engine version:\s*(.+)'
        if ($VerMatch) {
            $InnoVersion = $Matches[1].Trim()
        }

        $InstallerCompiled = $true
        $InstallerHash = Get-Sha256Hash $InstallerPath
        $InstallerSize = (Get-Item $InstallerPath).Length
        "$InstallerHash  $(Split-Path -Leaf $InstallerPath)" | Set-Content -Path "$InstallerPath.sha256" -Encoding ascii
        $InstallerInfo = [ordered]@{
            filename = (Split-Path -Leaf $InstallerPath)
            bytes = $InstallerSize
            sha256 = $InstallerHash
        }
    } catch {
        if (Test-Path $InstallerPath) { Remove-Item -Force $InstallerPath }
        if (Test-Path "$InstallerPath.sha256") { Remove-Item -Force "$InstallerPath.sha256" }
        throw
    }
}

$SourceCommit = $null
$GitCmd = Get-Command git -ErrorAction SilentlyContinue
if ($GitCmd) {
    try {
        $CommitOut = & $GitCmd.Source -C $RepoRoot rev-parse HEAD 2>$null
        if ($LASTEXITCODE -eq 0 -and $CommitOut) {
            $SourceCommit = ($CommitOut | Out-String).Trim()
        }
    } catch {}
}

$PythonVersion = $null
$PyInstallerVersion = $null
if ($PyCandidate) {
    try {
        $PyVerOut = & $PyCandidate --version 2>&1
        if ($LASTEXITCODE -eq 0 -and $PyVerOut) {
            $PythonVersion = ($PyVerOut | Out-String).Trim()
        }
    } catch {}
    try {
        $PyiVerOut = & $PyCandidate -m PyInstaller --version 2>$null
        if ($LASTEXITCODE -eq 0 -and $PyiVerOut) {
            $PyInstallerVersion = ($PyiVerOut | Out-String).Trim()
        }
    } catch {}
}

$Manifest = [ordered]@{
    name = "NetSentry"
    version = $Version
    platform = "win64"
    source_commit = $SourceCommit
    build_date_utc = (Get-Date).ToUniversalTime().ToString("o")
    python_version = $PythonVersion
    pyinstaller_version = $PyInstallerVersion
    inno_setup_version = $InnoVersion
    portable_zip = [ordered]@{
        filename = (Split-Path -Leaf $ZipPath)
        bytes = $ZipSize
        sha256 = $ZipHash
    }
    inno_setup_script = "packaging/windows/NetSentry.iss"
    installer_compiled = $InstallerCompiled
    installer = $InstallerInfo
    npcap_bundled = $false
    ml_model_bundled = $false
}
$ManifestJson = $Manifest | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText($ManifestPath, $ManifestJson, [System.Text.UTF8Encoding]::new($false))

Write-Output "PORTABLE_ZIP=$ZipPath"
Write-Output "PORTABLE_ZIP_BYTES=$ZipSize"
Write-Output "PORTABLE_ZIP_SHA256=$ZipHash"
Write-Output "INSTALLER_COMPILED=$InstallerCompiled"
if ($InstallerCompiled) {
    Write-Output "INSTALLER_EXE=$InstallerPath"
    Write-Output "INSTALLER_BYTES=$($InstallerInfo.bytes)"
    Write-Output "INSTALLER_SHA256=$($InstallerInfo.sha256)"
}
