[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$ManifestPath,
    [string]$ApplicationPath
)
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$manifestFile = (Resolve-Path -LiteralPath $ManifestPath -ErrorAction Stop).Path
$manifest = Get-Content -LiteralPath $manifestFile -Raw | ConvertFrom-Json
$required = @("product", "version", "runtime", "architecture", "selfContained", "singleFile", "application", "installer")
foreach ($name in $required) {
    if ($null -eq $manifest.PSObject.Properties[$name]) { throw "Manifest field is missing: $name" }
}
if ($manifest.product -cne "NEXUS Security" -or $manifest.version -notmatch '^\d+\.\d+\.\d+$' -or
    $manifest.runtime -cne "win-x64" -or $manifest.architecture -cne "x64" -or
    $manifest.selfContained -ne $true -or $manifest.singleFile -ne $true) {
    throw "Manifest product, version, or target settings are invalid."
}
$directory = Split-Path -Parent $manifestFile
function Assert-Artifact([object]$Record, [string]$Label) {
    foreach ($field in @("file", "sizeBytes", "sha256")) {
        if ($null -eq $Record.PSObject.Properties[$field]) { throw "$Label metadata is missing: $field" }
    }
    if ([IO.Path]::GetFileName([string]$Record.file) -cne [string]$Record.file) {
        throw "$Label file name must not contain a path."
    }
    if ([string]$Record.sha256 -notmatch '^[A-Fa-f0-9]{64}$' -or [long]$Record.sizeBytes -le 0) {
        throw "$Label size or SHA-256 metadata is invalid."
    }
    $path = Join-Path $directory ([string]$Record.file)
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "$Label artifact is missing: $path" }
    $item = Get-Item -LiteralPath $path
    if ($item.Length -ne [long]$Record.sizeBytes) { throw "$Label size mismatch." }
    $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
    if ($actual -cne [string]$Record.sha256) { throw "$Label SHA-256 mismatch." }
    return $path
}

$appPath = if ([string]::IsNullOrWhiteSpace($ApplicationPath)) {
    Assert-Artifact $manifest.application "Application"
} else {
    $resolvedApplicationPath = (Resolve-Path -LiteralPath $ApplicationPath -ErrorAction Stop).Path
    if (-not (Test-Path -LiteralPath $resolvedApplicationPath -PathType Leaf)) { throw "Application artifact is missing: $resolvedApplicationPath" }
    $applicationItem = Get-Item -LiteralPath $resolvedApplicationPath
    if ($applicationItem.Length -ne [long]$manifest.application.sizeBytes) { throw "Application size mismatch." }
    $applicationHash = (Get-FileHash -LiteralPath $resolvedApplicationPath -Algorithm SHA256).Hash
    if ($applicationHash -cne [string]$manifest.application.sha256) { throw "Application SHA-256 mismatch." }
    $resolvedApplicationPath
}
$installerPath = Assert-Artifact $manifest.installer "Installer"
if ($manifest.application.file -cne "NEXUS.Security.exe" -or
    $manifest.installer.file -cne "NEXUS-Security-Setup-$($manifest.version)-x64.exe") {
    throw "Artifact names do not match the release version."
}

$bytes = [IO.File]::ReadAllBytes($appPath)
if ($bytes.Length -lt 256 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) { throw "Application is not a valid PE file." }
$peOffset = [BitConverter]::ToInt32($bytes, 0x3C)
if ($peOffset -lt 64 -or $peOffset -gt ($bytes.Length - 6) -or
    $bytes[$peOffset] -ne 0x50 -or $bytes[$peOffset + 1] -ne 0x45 -or
    $bytes[$peOffset + 2] -ne 0 -or $bytes[$peOffset + 3] -ne 0) {
    throw "Application PE header is invalid or out of bounds."
}
$machine = [BitConverter]::ToUInt16($bytes, $peOffset + 4)
if ($machine -ne 0x8664) { throw ("Application is not x64 (machine 0x{0:X4})." -f $machine) }

$checksumName = "$([IO.Path]::GetFileName($installerPath)).sha256"
if ($null -eq $manifest.installer.PSObject.Properties["checksumFile"] -or
    [string]$manifest.installer.checksumFile -cne $checksumName) {
    throw "Installer checksum file name is invalid."
}
$checksumPath = Join-Path $directory $checksumName
if (-not (Test-Path -LiteralPath $checksumPath -PathType Leaf)) { throw "Installer checksum file is missing." }
$expectedLine = "$((Get-FileHash -LiteralPath $installerPath -Algorithm SHA256).Hash)  $([IO.Path]::GetFileName($installerPath))"
if ((Get-Content -LiteralPath $checksumPath -Raw).Trim() -cne $expectedLine) {
    throw "Installer SHA-256 sidecar does not match the installer."
}
Write-Host "Release verification passed: $($manifest.version), win-x64"
Write-Host "Application SHA-256: $($manifest.application.sha256)"
Write-Host "Installer SHA-256: $($manifest.installer.sha256)"
