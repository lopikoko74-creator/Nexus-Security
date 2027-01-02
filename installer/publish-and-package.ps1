param(
    [ValidateSet("Release", "Debug")]
    [string]$Configuration = "Release",
    [ValidatePattern('^\d+\.\d+\.\d+$')]
    [string]$Version = "0.1.0"
)
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot
$project = Join-Path $root "src\NEXUS.Security.App\NEXUS.Security.App.csproj"
$publish = Join-Path $root "artifacts\publish\win-x64"
$installerDir = Join-Path $root "artifacts\installer"
$iss = Join-Path $PSScriptRoot "NEXUS.Security.iss"

if (-not [Environment]::Is64BitOperatingSystem) { throw "NEXUS Security installer supports Windows x64 only." }
if (-not (Test-Path -LiteralPath $project -PathType Leaf)) { throw "Application project not found: $project" }
if (-not (Test-Path -LiteralPath $iss -PathType Leaf)) { throw "Inno Setup script not found: $iss" }

$dotnet = Get-Command dotnet -ErrorAction SilentlyContinue
if (-not $dotnet) { throw ".NET SDK 10 is required." }
$dotnetVersion = (& $dotnet.Source --version).Trim()
$dotnetMajor = 0
if ($LASTEXITCODE -ne 0 -or -not [int]::TryParse(($dotnetVersion -split '\.')[0], [ref]$dotnetMajor) -or $dotnetMajor -lt 10) {
    throw ".NET SDK 10 or newer is required. Detected: $dotnetVersion"
}

$iscc = Get-Command ISCC.exe -ErrorAction SilentlyContinue
if ($iscc) { $compiler = $iscc.Source }
else {
    $candidates = @(
        (Join-Path $env:ProgramFiles "Inno Setup 6\ISCC.exe"),
        (Join-Path ${env:ProgramFiles(x86)} "Inno Setup 6\ISCC.exe")
    )
    $compiler = $candidates | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -First 1
}
if (-not $compiler) { throw "Inno Setup 6 is required. Install it, then rerun this script." }

# Refuse to traverse or delete through a reparse point in any existing output-path component.
function Assert-NoReparsePath([string]$Path, [string]$Boundary) {
    $current = [IO.Path]::GetFullPath($Path)
    $rootBoundary = [IO.Path]::GetFullPath($Boundary).TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    while ($current -and ($current -eq $Boundary -or $current.StartsWith($rootBoundary, [StringComparison]::OrdinalIgnoreCase))) {
        if (Test-Path -LiteralPath $current) {
            $item = Get-Item -LiteralPath $current -Force
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Refusing to use output path containing a reparse point: $current"
            }
        }
        if ($current -eq $Boundary) { break }
        $parent = Split-Path -Parent $current
        if ([string]::IsNullOrWhiteSpace($parent) -or $parent -eq $current) { break }
        $current = $parent
    }
}

$artifactsRoot = Join-Path $root "artifacts"
foreach ($directory in @($artifactsRoot, $publish, $installerDir)) {
    Assert-NoReparsePath -Path $directory -Boundary $root
}

# Remove stale output only after checking every existing path component.
foreach ($directory in @($publish, $installerDir)) {
    if (Test-Path -LiteralPath $directory) { Remove-Item -LiteralPath $directory -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $directory | Out-Null
}

& $dotnet.Source publish $project --configuration $Configuration --runtime win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true "-p:Version=$Version" --output $publish
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed with exit code $LASTEXITCODE." }

$exe = Join-Path $publish "NEXUS.Security.exe"
if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw "Published executable is missing: $exe" }
$exeInfo = Get-Item -LiteralPath $exe
if ($exeInfo.Length -lt 100KB) { throw "Published executable is unexpectedly small ($($exeInfo.Length) bytes)." }
if (@(Get-ChildItem -LiteralPath $publish -File -Recurse).Count -lt 1) { throw "Publish output is empty." }

# Reject reparse points in the publish tree: the installer must not follow external links.
$reparseItems = @(Get-ChildItem -LiteralPath $publish -Force -Recurse | Where-Object {
    ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0
})
if ($reparseItems.Count -gt 0) {
    throw "Publish output contains reparse points; refusing to package external targets."
}

# Verify the published application is a native x64 PE before packaging.
$bytes = [IO.File]::ReadAllBytes($exe)
if ($bytes.Length -lt 256 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
    throw "Published application is not a valid Windows PE executable."
}
$peOffset = [BitConverter]::ToInt32($bytes, 0x3C)
if ($peOffset -lt 64 -or $peOffset + 6 -gt $bytes.Length -or
    $bytes[$peOffset] -ne 0x50 -or $bytes[$peOffset + 1] -ne 0x45 -or
    $bytes[$peOffset + 2] -ne 0 -or $bytes[$peOffset + 3] -ne 0) {
    throw "Published application has an invalid PE header."
}
$machine = [BitConverter]::ToUInt16($bytes, $peOffset + 4)
if ($machine -ne 0x8664) {
    throw ("Published application architecture mismatch. Expected x64 (0x8664), got 0x{0:X4}." -f $machine)
}

& $compiler $iss "/DAppVersion=$Version"
if ($LASTEXITCODE -ne 0) { throw "Inno Setup compilation failed with exit code $LASTEXITCODE." }
$installer = Join-Path $installerDir "NEXUS-Security-Setup-$Version-x64.exe"
if (-not (Test-Path -LiteralPath $installer -PathType Leaf)) { throw "Installer output is missing: $installer" }
$installerInfo = Get-Item -LiteralPath $installer
if ($installerInfo.Length -lt 100KB) { throw "Installer is unexpectedly small ($($installerInfo.Length) bytes)." }
$hash = (Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash
$hashFile = "$installer.sha256"
"$hash  $([IO.Path]::GetFileName($installer))" | Set-Content -LiteralPath $hashFile -Encoding ascii
Write-Host "Installer: $installer"
Write-Host "Size: $($installerInfo.Length) bytes"
Write-Host "SHA-256: $hash"
Write-Host "Checksum: $hashFile"

$appHash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
$manifest = [ordered]@{
    product = "NEXUS Security"
    version = $Version
    configuration = $Configuration
    runtime = "win-x64"
    architecture = "x64"
    selfContained = $true
    singleFile = $true
    builtAtUtc = [DateTime]::UtcNow.ToString("O")
    application = [ordered]@{
        file = [IO.Path]::GetFileName($exe)
        sizeBytes = $exeInfo.Length
        sha256 = $appHash
    }
    installer = [ordered]@{
        file = [IO.Path]::GetFileName($installer)
        sizeBytes = $installerInfo.Length
        sha256 = $hash
        checksumFile = [IO.Path]::GetFileName($hashFile)
    }
}
$manifestPath = Join-Path $installerDir "NEXUS-Security-Release-$Version.json"
$manifest | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $manifestPath -Encoding utf8
Write-Host "Application SHA-256: $appHash"
Write-Host "Release manifest: $manifestPath"

# Re-open the generated metadata and verify every recorded artifact before reporting success.
$verifiedManifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
if ($verifiedManifest.product -ne "NEXUS Security" -or
    $verifiedManifest.version -ne $Version -or
    $verifiedManifest.runtime -ne "win-x64" -or
    $verifiedManifest.architecture -ne "x64") {
    throw "Release manifest identity or target validation failed."
}
$verifiedAppHash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
$verifiedInstallerHash = (Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash
$checksumText = Get-Content -LiteralPath $hashFile -Raw
if ($verifiedManifest.application.sha256 -ne $verifiedAppHash -or
    $verifiedManifest.application.sizeBytes -ne (Get-Item -LiteralPath $exe).Length) {
    throw "Application metadata verification failed."
}
if ($verifiedManifest.installer.sha256 -ne $verifiedInstallerHash -or
    $verifiedManifest.installer.sizeBytes -ne (Get-Item -LiteralPath $installer).Length -or
    $checksumText.Trim() -cne "$verifiedInstallerHash  $([IO.Path]::GetFileName($installer))") {
    throw "Installer metadata or checksum verification failed."
}
Write-Host "Release metadata verification: passed"
& (Join-Path $PSScriptRoot "verify-release.ps1") -ManifestPath $manifestPath -ApplicationPath $exe
if ($LASTEXITCODE -ne 0) { throw "Independent release verification failed." }
