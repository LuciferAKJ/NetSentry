param(
    [string]$BundleDir = (Join-Path $env:TEMP "NetSentry-Build\dist\NetSentry"),
    [string]$ReleaseDir = (Join-Path $env:TEMP "NetSentry-Release"),
    [string]$Version = "1.0.0",
    [switch]$CompileInstaller
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir "..\..")).Path
$ExePath = Join-Path $BundleDir "NetSentry.exe"

if (-not (Test-Path $ExePath)) {
    throw "Validated PyInstaller bundle not found at $ExePath"
}

New-Item -ItemType Directory -Force -Path $ReleaseDir | Out-Null

# Stage clean portable directory outside repository
$StageDir = Join-Path $ReleaseDir "portable-stage\NetSentry-$Version-win64-portable"
if (Test-Path $StageDir) { Remove-Item -Recurse -Force $StageDir }
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

Copy-Item -Path (Join-Path $BundleDir "*") -Destination $StageDir -Recurse -Force
Copy-Item -Path (Join-Path $ScriptDir "PORTABLE_README.txt") -Destination (Join-Path $StageDir "README.txt") -Force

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

$ZipHash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
$ZipSize = (Get-Item $ZipPath).Length
"$ZipHash  $(Split-Path -Leaf $ZipPath)" | Set-Content -Path "$ZipPath.sha256" -Encoding ascii

$InstallerPath = Join-Path $ReleaseDir "NetSentry-$Version-win64-setup.exe"
if ($CompileInstaller) {
    $IsccCmd = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    $IsccPath = if ($IsccCmd) { $IsccCmd.Source } elseif (Test-Path "C:\Program Files\Inno Setup 7\ISCC.exe") { "C:\Program Files\Inno Setup 7\ISCC.exe" } elseif (Test-Path "C:\Program Files (x86)\Inno Setup 7\ISCC.exe") { "C:\Program Files (x86)\Inno Setup 7\ISCC.exe" } else { $null }
    if (-not $IsccPath) {
        throw "Inno Setup compiler (ISCC.exe) not found. Install Inno Setup 7 or compile packaging\windows\NetSentry.iss manually."
    }
    $IssPath = Join-Path $ScriptDir "NetSentry.iss"
    & $IsccPath "/DBundleDir=$BundleDir" "/DOutputDir=$ReleaseDir" $IssPath
    if ($LASTEXITCODE -ne 0) { throw "ISCC.exe failed with exit code $LASTEXITCODE" }
}

$InstallerCompiled = Test-Path $InstallerPath
$InstallerInfo = $null
if ($InstallerCompiled) {
    $InstallerHash = (Get-FileHash -Path $InstallerPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $InstallerSize = (Get-Item $InstallerPath).Length
    "$InstallerHash  $(Split-Path -Leaf $InstallerPath)" | Set-Content -Path "$InstallerPath.sha256" -Encoding ascii
    $InstallerInfo = [ordered]@{
        filename = (Split-Path -Leaf $InstallerPath)
        bytes = $InstallerSize
        sha256 = $InstallerHash
    }
}

$Manifest = [ordered]@{
    name = "NetSentry"
    version = $Version
    platform = "win64"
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
$Manifest | ConvertTo-Json -Depth 4 | Set-Content -Path (Join-Path $ReleaseDir "build-manifest.json") -Encoding utf8

Write-Output "PORTABLE_ZIP=$ZipPath"
Write-Output "PORTABLE_ZIP_BYTES=$ZipSize"
Write-Output "PORTABLE_ZIP_SHA256=$ZipHash"
Write-Output "INSTALLER_COMPILED=$InstallerCompiled"
if ($InstallerCompiled) {
    Write-Output "INSTALLER_EXE=$InstallerPath"
    Write-Output "INSTALLER_BYTES=$($InstallerInfo.bytes)"
    Write-Output "INSTALLER_SHA256=$($InstallerInfo.sha256)"
}
