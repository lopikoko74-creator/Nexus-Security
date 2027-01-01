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
if ($LASTEXITCODE -ne 0 -or $dotnetVersion -notmatch "^10\.") { throw ".NET SDK 10 is required. Detected: $dotnetVersion" }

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

# Remove stale output before publishing so old binaries cannot enter a new installer.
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
