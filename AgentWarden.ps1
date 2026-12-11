# AgentWarden one-click launcher (Windows).
# Builds on first run if needed, starts the daemon + independent analyzer, opens the dashboard.
# Usage: right-click > Run with PowerShell, or:  powershell -ExecutionPolicy Bypass -File .\AgentWarden.ps1
param([int]$Port = 7878, [switch]$Rebuild, [switch]$BuildOnly)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$bin = Join-Path $root 'bin'
$daemon = Join-Path $bin 'wardend.exe'

if ($Rebuild -or -not (Test-Path $daemon)) {
    $cargo = Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe'
    if (-not (Test-Path $cargo)) { throw 'Rust is not installed. Install it with: winget install Rustlang.Rustup' }
    $mingw = Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages" -Directory -Filter 'BrechtSanders.WinLibs*' -ErrorAction SilentlyContinue |
        ForEach-Object { Join-Path $_.FullName 'mingw64\bin' } | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $mingw) { throw 'MinGW-w64 is needed to build. Install it with: winget install BrechtSanders.WinLibs.POSIX.UCRT' }
    $env:Path = "$(Split-Path $cargo);$mingw;$env:Path"
    # A short target path avoids the GNU tools' long-path limits.
    $env:CARGO_TARGET_DIR = Join-Path $env:TEMP 'agentwarden-target'
    Push-Location $root
    try { & $cargo build --release -p wardend -p warden-analyzer; if ($LASTEXITCODE) { throw 'build failed' } } finally { Pop-Location }
    New-Item -ItemType Directory -Force $bin | Out-Null
    # wardend, the analyzer, and helper programs that run inside sandboxes (warden-bridge, warden-mcp, ...).
    Get-ChildItem (Join-Path $env:CARGO_TARGET_DIR 'release') -Filter '*.exe' | Where-Object { $_.Name -eq 'wardend.exe' -or $_.Name -like 'warden-*.exe' } | Copy-Item -Destination $bin -Force
}

$agentDir = Join-Path $root 'agent'
if (-not (Test-Path (Join-Path $agentDir 'node_modules'))) {
    if (Get-Command npm -ErrorAction SilentlyContinue) { Push-Location $agentDir; npm install --no-fund --no-audit; Pop-Location }
    else { Write-Warning 'Node.js not found: the built-in reference agent needs it (winget install OpenJS.NodeJS.LTS).' }
}

if ($BuildOnly) { return }
$data = Join-Path $root 'warden-data'
Write-Host "Starting AgentWarden on http://127.0.0.1:$Port  (data: $data)"
& $daemon --data $data --agent-dir $agentDir --port $Port --open
