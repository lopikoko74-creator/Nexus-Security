param([string]$Configuration = "Release", [string]$Version = "0.1.0")
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$project = Join-Path $root "src\NEXUS.Security.App\NEXUS.Security.App.csproj"
$publish = Join-Path $root "artifacts\publish\win-x64"
$iss = Join-Path $PSScriptRoot "NEXUS.Security.iss"
if (-not (Test-Path $project)) { throw "Application project not found: $project" }
if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) { throw ".NET SDK 10 is required." }
$dotnetVersion = (& dotnet --version).Trim()
if ($LASTEXITCODE -ne 0 -or $dotnetVersion -notmatch '^10\.') { throw ".NET SDK 10 is required. Detected: $dotnetVersion" }
New-Item -ItemType Directory -Force -Path $publish | Out-Null
& dotnet publish $project --configuration $Configuration --runtime win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -p:Version=$Version --output $publish
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed." }
$exe = Join-Path $publish "NEXUS.Security.exe"
if (-not (Test-Path $exe)) { throw "Published executable is missing: $exe" }
$iscc = Get-Command ISCC.exe -ErrorAction SilentlyContinue
if ($iscc) { $compiler = $iscc.Source } else {
  $candidates = @("$env:ProgramFiles\Inno Setup 6\ISCC.exe", "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe")
  $compiler = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $compiler) { throw "Inno Setup 6 is required. Install it, then rerun this script." }
& $compiler $iss "/DAppVersion=$Version"
if ($LASTEXITCODE -ne 0) { throw "Inno Setup compilation failed." }
Write-Host "Installer output: $(Join-Path $root 'artifacts\installer')"
