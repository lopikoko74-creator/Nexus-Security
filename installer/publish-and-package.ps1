param([string]$Configuration = "Release", [string]$Version = "0.1.0")
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$project = Join-Path $root "src\NEXUS.Security.App\NEXUS.Security.App.csproj"
$publish = Join-Path $root "artifacts\publish\win-x64"
$installerDir = Join-Path $root "artifacts\installer"
$iss = Join-Path $PSScriptRoot "NEXUS.Security.iss"

if ($Version -notmatch '^\d+\.\d+\.\d+) {
    throw "Version must be a stable three-part version, for example 1.2.3."
}
if (-not (Test-Path $project)) { throw "Application project not found: $project" }
if (-not (Test-Path $iss)) { throw "Inno Setup script not found: $iss" }
if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) { throw ".NET SDK 10 is required." }
$dotnetVersion = (& dotnet --version).Trim()
if ($LASTEXITCODE -ne 0 -or $dotnetVersion -notmatch '^10\.') {
    throw ".NET SDK 10 is required. Detected: $dotnetVersion"
}

# Remove stale publish output so the installer cannot silently include files from an older build.
if (Test-Path $publish) { Remove-Item -LiteralPath $publish -Recurse -Force }
New-Item -ItemType Directory -Force -Path $publish, $installerDir | Out-Null

& dotnet publish $project --configuration $Configuration --runtime win-x64 --self-contained true `
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true `
    -p:EnableCompressionInSingleFile=true -p:Version=$Version --output $publish
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed." }

$exe = Join-Path $publish "NEXUS.Security.exe"
if (-not (Test-Path $exe)) { throw "Published executable is missing: $exe" }
if ((Get-Item $exe).Length -lt 100KB) { throw "Published executable is unexpectedly small." }

$iscc = Get-Command ISCC.exe -ErrorAction SilentlyContinue
if ($iscc) { $compiler = $iscc.Source } else {
    $candidates = @(
        "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe"
    )
    $compiler = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $compiler) { throw "Inno Setup 6 is required. Install it, then rerun this script." }

& $compiler $iss "/DAppVersion=$Version"
if ($LASTEXITCODE -ne 0) { throw "Inno Setup compilation failed." }

$installer = Join-Path $installerDir "NEXUS-Security-Setup-$Version-x64.exe"
if (-not (Test-Path $installer)) { throw "Installer output is missing: $installer" }
$hash = (Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash
"$hash  $([IO.Path]::GetFileName($installer))" | Set-Content -LiteralPath "$installer.sha256" -Encoding ascii
Write-Host "Installer: $installer"
Write-Host "SHA-256: $hash"
) {
    throw "Version must look like 1.2.3 or 1.2.3-preview.1."
}
if (-not (Test-Path $project)) { throw "Application project not found: $project" }
if (-not (Test-Path $iss)) { throw "Inno Setup script not found: $iss" }
if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) { throw ".NET SDK 10 is required." }
$dotnetVersion = (& dotnet --version).Trim()
if ($LASTEXITCODE -ne 0 -or $dotnetVersion -notmatch '^10\.') {
    throw ".NET SDK 10 is required. Detected: $dotnetVersion"
}

# Remove stale publish output so the installer cannot silently include files from an older build.
if (Test-Path $publish) { Remove-Item -LiteralPath $publish -Recurse -Force }
New-Item -ItemType Directory -Force -Path $publish, $installerDir | Out-Null

& dotnet publish $project --configuration $Configuration --runtime win-x64 --self-contained true `
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true `
    -p:EnableCompressionInSingleFile=true -p:Version=$Version --output $publish
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed." }

$exe = Join-Path $publish "NEXUS.Security.exe"
if (-not (Test-Path $exe)) { throw "Published executable is missing: $exe" }
if ((Get-Item $exe).Length -lt 100KB) { throw "Published executable is unexpectedly small." }

$iscc = Get-Command ISCC.exe -ErrorAction SilentlyContinue
if ($iscc) { $compiler = $iscc.Source } else {
    $candidates = @(
        "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe"
    )
    $compiler = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $compiler) { throw "Inno Setup 6 is required. Install it, then rerun this script." }

& $compiler $iss "/DAppVersion=$Version"
if ($LASTEXITCODE -ne 0) { throw "Inno Setup compilation failed." }

$installer = Join-Path $installerDir "NEXUS-Security-Setup-$Version-x64.exe"
if (-not (Test-Path $installer)) { throw "Installer output is missing: $installer" }
$hash = (Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash
"$hash  $([IO.Path]::GetFileName($installer))" | Set-Content -LiteralPath "$installer.sha256" -Encoding ascii
Write-Host "Installer: $installer"
Write-Host "SHA-256: $hash"
