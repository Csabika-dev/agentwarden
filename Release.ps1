# AgentWarden release maker (Windows), for the publisher.
# Builds the release programs, writes the signed list of files that installed copies check
# before they update, and prints the command that publishes the release.
# It does NOT publish anything: you run the printed command yourself.
#
# Usage:  powershell -ExecutionPolicy Bypass -File .\Release.ps1 -NewKey     (once: make the publisher key)
#         powershell -ExecutionPolicy Bypass -File .\Release.ps1             (for every release)
#   -NewKey          make a new publisher key pair and print the public key
#   -KeyFile FILE    where the private key is (default: %LOCALAPPDATA%\AgentWarden-Publisher\publisher.key)
#   -From DIR        use programs that are already built (a folder with wardend.exe, warden-*.exe and
#                    warden-release.exe, such as <target>\release) instead of building
#   -Out DIR         where the release files go (default: %TEMP%\agentwarden-release\<version>): a new or
#                    empty folder, or one that holds only an earlier run's release files
#   -MinVersion X    oldest installed version that may update to this release directly
#
# The private key never leaves the key file. It is stored outside this repository, encrypted
# with Windows DPAPI for your Windows account, and this script never reads or prints it.
# See docs/features/updates.md.
param([switch]$NewKey, [string]$KeyFile, [string]$From, [string]$Out, [string]$MinVersion)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$repository = 'Csabika-dev/agentwarden'   # the same constant as in crates\wardend\src\update\source.rs

if (-not $KeyFile) { $KeyFile = Join-Path $env:LOCALAPPDATA 'AgentWarden-Publisher\publisher.key' }
$KeyFile = [IO.Path]::GetFullPath($KeyFile)
if ($KeyFile.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw "The key file must be outside the repository ($root), so that it can never be committed."
}

# Runs a program and stops the script if it fails.
function Invoke-Tool([string]$exe, [string[]]$arguments) {
    & $exe @arguments
    if ($LASTEXITCODE) { throw "$(Split-Path $exe -Leaf) $($arguments[0]) failed" }
}

# The folder with the built programs: -From, or a fresh release build.
function Get-Built([string[]]$cargoArgs) {
    if ($From) {
        if (-not (Test-Path (Join-Path $From 'warden-release.exe'))) { throw "warden-release.exe is not in $From" }
        return (Resolve-Path $From).Path
    }
    $cargo = Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe'
    if (-not (Test-Path $cargo)) { throw 'Rust is not installed. Install it with: winget install Rustlang.Rustup' }
    $mingw = Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages" -Directory -Filter 'BrechtSanders.WinLibs*' -ErrorAction SilentlyContinue |
        ForEach-Object { Join-Path $_.FullName 'mingw64\bin' } | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $mingw) { throw 'MinGW-w64 is needed to build. Install it with: winget install BrechtSanders.WinLibs.POSIX.UCRT' }
    $env:Path = "$(Split-Path $cargo);$mingw;$env:Path"
    # A short target path avoids the GNU tools' long-path limits. Never the repository's bin\ folder.
    if (-not $env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR = Join-Path $env:TEMP 'agentwarden-target' }
    Push-Location $root
    try { & $cargo build --release @cargoArgs | Out-Host; if ($LASTEXITCODE) { throw 'build failed' } } finally { Pop-Location }
    return (Join-Path $env:CARGO_TARGET_DIR 'release')
}

if ($NewKey) {
    $built = Get-Built @('-p', 'wardend', '--bin', 'warden-release')
    New-Item -ItemType Directory -Force (Split-Path $KeyFile) | Out-Null
    Invoke-Tool (Join-Path $built 'warden-release.exe') @('new-key', '--key-file', $KeyFile)
    Write-Host ''
    Write-Host 'Releases signed with this key are installed only by copies that were built with its public key.'
    return
}

if (-not (Test-Path $KeyFile)) { throw "There is no publisher key at $KeyFile. Make one with: .\Release.ps1 -NewKey" }

# The version is the workspace's version: the release tag must be v<version>.
$cargoToml = Get-Content (Join-Path $root 'Cargo.toml') -Raw
if ($cargoToml -notmatch '(?ms)^\[workspace\.package\].*?^version\s*=\s*"(\d+\.\d+\.\d+)"') { throw 'Could not read the version from Cargo.toml' }
$version = $Matches[1]

$built = Get-Built @('--workspace')
$tool = Join-Path $built 'warden-release.exe'

if (-not $Out) { $Out = Join-Path $env:TEMP "agentwarden-release\$version" }
$Out = [IO.Path]::GetFullPath($Out)
if ($Out.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase)) { throw "The release folder must be outside the repository ($root)." }
if (Test-Path $Out) {
    # The folder is replaced only if it holds nothing but an earlier run's release files:
    # anything else in it would be lost.
    $ours = '^(wardend\.exe|warden-[a-z]+\.exe|agentwarden-manifest\.(json|sig)|agent\\(agent\.mjs|lab-probe\.js))$'
    $other = Get-ChildItem $Out -Recurse -File -Force | Where-Object { $_.FullName.Substring($Out.TrimEnd('\').Length + 1) -notmatch $ours } | Select-Object -First 1
    if ($other) { throw "The folder $Out already holds other files (for example $($other.Name)). Choose a new or empty folder for -Out." }
    Remove-Item $Out -Recurse -Force
}
New-Item -ItemType Directory -Force (Join-Path $Out 'agent') | Out-Null

# Laid out like an installed copy: the programs, and the two scripts of the built-in agent.
Get-ChildItem $built -Filter '*.exe' |
    Where-Object { ($_.Name -eq 'wardend.exe' -or $_.Name -like 'warden-*.exe') -and $_.Name -ne 'warden-release.exe' } |
    Copy-Item -Destination $Out
Copy-Item (Join-Path $root 'agent\agent.mjs'), (Join-Path $root 'agent\lab-probe.js') -Destination (Join-Path $Out 'agent')

$manifestArgs = @('manifest', '--dir', $Out, '--version', $version)
if ($MinVersion) { $manifestArgs += @('--min-version', $MinVersion) }
Invoke-Tool $tool $manifestArgs
$manifest = Join-Path $Out 'agentwarden-manifest.json'
$signature = Join-Path $Out 'agentwarden-manifest.sig'
Invoke-Tool $tool @('sign', '--key-file', $KeyFile, '--manifest', $manifest)

# Check the result the way an installed copy does, against the files that will be uploaded.
# (All of the output is read: cutting a program's output short can end it before it is done.)
$publicKey = "$(& $tool public-key --key-file $KeyFile)".Trim()
if ($LASTEXITCODE -or $publicKey -notmatch '^[0-9a-f]{64}$') { throw 'could not read the public key' }
Invoke-Tool $tool @('verify', '--manifest', $manifest, '--signature', $signature, '--public-key', $publicKey, '--dir', $Out)

# Only the files the signed list names are uploaded (a program the list does not know is never installed).
$listed = (Get-Content $manifest -Raw | ConvertFrom-Json).files | ForEach-Object { Join-Path $Out ($_.path -replace '/', '\') }
$assets = @($listed) + $manifest + $signature

Write-Host ''
Write-Host "Release $version is ready in $Out"
$updater = Get-Content (Join-Path $root 'crates\wardend\src\update\mod.rs') -Raw
if ($updater -notmatch [regex]::Escape($publicKey)) {
    Write-Warning "The public key $publicKey is not in PUBLISHER_KEYS (crates\wardend\src\update\mod.rs). Installed copies will refuse this release until a version built with that key is installed."
}
Write-Host ''
Write-Host 'Nothing was published. To publish it, run:'
Write-Host ''
Write-Host ("gh release create v$version --repo $repository --title `"AgentWarden $version`" --generate-notes " + (($assets | ForEach-Object { "`"$_`"" }) -join ' '))
