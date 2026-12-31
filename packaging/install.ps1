# Installer for Passdown Windows release binaries.
# Downloads the release archive and .sha256 checksum over HTTPS and verifies SHA-256 before installing.
# Note: v0.3.0 Windows binaries are unsigned; Authenticode signing is tracked in Issue #13.

param(
    [string]$Version = $(if ($env:PASSDOWN_VERSION) { $env:PASSDOWN_VERSION } else { "0.3.0" }),
    [string]$BaseUrl = $(if ($env:PASSDOWN_RELEASE_BASE_URL) { $env:PASSDOWN_RELEASE_BASE_URL } else { "https://github.com/mattpjohnston/passdown/releases/download" }),
    [string]$InstallDir = $(if ($env:PASSDOWN_INSTALL_DIR) { $env:PASSDOWN_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "Programs\passdown\bin" }),
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($Version -notmatch '^[A-Za-z0-9._-]+$') {
    throw "Invalid version string: $Version"
}

if (-not $BaseUrl.StartsWith("https://", [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Release base URL must use https://"
}
$BaseUrl = $BaseUrl.TrimEnd("/")

$arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
switch ($arch) {
    "X64"   { $target = "x86_64-pc-windows-msvc" }
    "Arm64" { $target = "aarch64-pc-windows-msvc" }
    default { throw "Unsupported Windows architecture: $arch" }
}

$archive = "passdown-v$Version-$target.zip"
$archiveUrl = "$BaseUrl/v$Version/$archive"
$checksumUrl = "$archiveUrl.sha256"
$destPath = Join-Path $InstallDir "passdown.exe"

if ($DryRun) {
    Write-Output "Dry-run install plan for Passdown ${Version}:"
    Write-Output "  archive:  $archiveUrl"
    Write-Output "  checksum: $checksumUrl"
    Write-Output "  dest:     $destPath"
    exit 0
}

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$tmpDest = $null
$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("passdown-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmpDir | Out-Null

try {
    $archivePath = Join-Path $tmpDir $archive
    $checksumPath = Join-Path $tmpDir "$archive.sha256"
    $extractDir = Join-Path $tmpDir "extract"

    Write-Output "Downloading $archiveUrl..."
    Invoke-WebRequest -Uri $archiveUrl -OutFile $archivePath -UseBasicParsing
    Invoke-WebRequest -Uri $checksumUrl -OutFile $checksumPath -UseBasicParsing

    $checksumLine = (Get-Content -Path $checksumPath -TotalCount 1).Trim()
    $expected = ($checksumLine -split '\s+')[0].ToLowerInvariant()
    if ($expected -notmatch '^[0-9a-f]{64}$') {
        throw "Invalid SHA-256 digest in $archive.sha256"
    }

    $actual = (Get-FileHash -Path $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "SHA-256 verification failed for $archive"
    }

    Expand-Archive -Path $archivePath -DestinationPath $extractDir -Force
    $binary = Get-ChildItem -Path $extractDir -Filter "passdown.exe" -Recurse | Select-Object -First 1
    if ($null -eq $binary) {
        throw "Archive did not contain passdown.exe"
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $tmpDest = Join-Path $InstallDir ".passdown.exe.tmp.$PID"
    Copy-Item -Path $binary.FullName -Destination $tmpDest -Force
    Move-Item -Path $tmpDest -Destination $destPath -Force
    $tmpDest = $null

    Write-Output "Installed passdown to $destPath"
    Write-Output "Verify with: `"$destPath`" self-test --format plain"
}
finally {
    if ($null -ne $tmpDest -and (Test-Path -Path $tmpDest)) {
        Remove-Item -Path $tmpDest -Force
    }
    if (Test-Path -Path $tmpDir) {
        Remove-Item -Path $tmpDir -Recurse -Force
    }
}
