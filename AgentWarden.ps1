# AgentWarden one-click launcher (Windows).
# Builds on first run if needed, starts the daemon + independent analyzer in the background
# (no console window; output goes to wardend.log in the data folder), opens the dashboard.
# Usage: right-click > Run with PowerShell, or:  powershell -ExecutionPolicy Bypass -File .\AgentWarden.ps1
#        Stop it with:                          powershell -ExecutionPolicy Bypass -File .\AgentWarden.ps1 -Stop
#   -Data DIR     data folder (default: warden-data next to this script)
#   -NoBrowser    do not open the dashboard
#   -PassThru     return the daemon's process object (used by Demo.ps1)
#   -Bin DIR      where the built programs go (default: bin next to this script; Setup.ps1 uses its own)
param([int]$Port = 7878, [switch]$Rebuild, [switch]$BuildOnly, [switch]$Stop, [string]$Data, [switch]$NoBrowser, [switch]$PassThru, [string]$Bin)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$bin = if ($Bin) { $Bin } else { Join-Path $root 'bin' }
$daemon = Join-Path $bin 'wardend.exe'

if (-not $Stop -and ($Rebuild -or -not (Test-Path -LiteralPath $daemon))) {
    $cargo = Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe'
    if (-not (Test-Path $cargo)) { throw 'Rust is not installed. Install it with: winget install Rustlang.Rustup' }
    $mingw = Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages" -Directory -Filter 'BrechtSanders.WinLibs*' -ErrorAction SilentlyContinue |
        ForEach-Object { Join-Path $_.FullName 'mingw64\bin' } | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $mingw) { throw 'MinGW-w64 is needed to build. Install it with: winget install BrechtSanders.WinLibs.POSIX.UCRT' }
    $env:Path = "$(Split-Path $cargo);$mingw;$env:Path"
    # A short target path avoids the GNU tools' long-path limits.
    $env:CARGO_TARGET_DIR = Join-Path $env:TEMP 'agentwarden-target'
    Push-Location -LiteralPath $root
    try { & $cargo build --release -p wardend -p warden-analyzer -p warden-tray; if ($LASTEXITCODE) { throw 'build failed' } } finally { Pop-Location }
    [void][IO.Directory]::CreateDirectory($bin)
    # wardend, the analyzer, the tray, and helper programs that run inside sandboxes (warden-bridge, warden-mcp, ...).
    Get-ChildItem -LiteralPath (Join-Path $env:CARGO_TARGET_DIR 'release') -Filter '*.exe' | Where-Object { $_.Name -eq 'wardend.exe' -or $_.Name -like 'warden-*.exe' } |
        ForEach-Object { [IO.File]::Copy($_.FullName, (Join-Path $bin $_.Name), $true) }
}

$agentDir = Join-Path $root 'agent'
if (-not $Stop -and -not (Test-Path -LiteralPath (Join-Path $agentDir 'node_modules'))) {
    if (Get-Command npm -ErrorAction SilentlyContinue) { Push-Location -LiteralPath $agentDir; npm install --no-fund --no-audit; Pop-Location }
    else { Write-Warning 'Node.js not found: the built-in reference agent needs it (winget install OpenJS.NodeJS.LTS).' }
}

if ($BuildOnly) { return }
if (-not $Data) { $Data = Join-Path $root 'warden-data' }
New-Item -ItemType Directory -Force $Data | Out-Null
$Data = (Resolve-Path $Data).Path
$runFile = Join-Path $Data 'wardend.run.json'   # pid and port of the daemon this script started
$log = Join-Path $Data 'wardend.log'

# The daemon this script started for this data folder, if it is still running.
function Get-Daemon {
    if (-not (Test-Path $runFile)) { return $null }
    try { $run = Get-Content $runFile -Raw | ConvertFrom-Json } catch { return $null }
    $p = Get-Process -Id ([int]$run.pid) -ErrorAction SilentlyContinue
    if ($p -and $p.ProcessName -eq 'wardend' -and $p.Path -eq $daemon) { return @{ Process = $p; Port = [int]$run.port } }
    return $null
}

function Open-Dashboard([int]$port) {
    $tokenFile = Join-Path $Data 'secrets\api.token'
    if (Test-Path $tokenFile) { Start-Process "http://127.0.0.1:$port/auth?t=$((Get-Content $tokenFile -Raw).Trim())" }
}

if ($Stop) {
    $d = Get-Daemon
    if (-not $d) { Write-Host "AgentWarden is not running for $Data."; return }
    Stop-Process -Id $d.Process.Id
    Remove-Item $runFile -ErrorAction SilentlyContinue
    Write-Host "Stopped AgentWarden (pid $($d.Process.Id))."
    return
}

$d = Get-Daemon
if ($d) {
    Write-Host "AgentWarden is already running on http://127.0.0.1:$($d.Port) (pid $($d.Process.Id), data: $Data)."
    if (-not $NoBrowser) { Open-Dashboard $d.Port }
    if ($PassThru) { return $d.Process }
    return
}

Write-Host "Starting AgentWarden on http://127.0.0.1:$Port  (data: $Data)"
# cmd.exe runs hidden, so its console has no window. The daemon and the programs it starts
# (the analyzer, the browser launcher) share that hidden console instead of opening their own.
# Their output goes to wardend.log in the data folder.
$open = if ($NoBrowser) { '' } else { ' --open' }
$line = '"{0}" --data "{1}" --agent-dir "{2}" --port {3}{4} > "{5}" 2>&1' -f $daemon, $Data, $agentDir, $Port, $open, $log
$tokenFile = Join-Path $Data 'secrets\api.token'
$started = Get-Date
$shell = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\cmd.exe') -ArgumentList "/d /s /c `"$line`"" -WorkingDirectory $root -WindowStyle Hidden -PassThru

# Find the daemon (the child of that cmd.exe). It is ready when it has written this run's
# token file, which it does only after it holds the data folder and the port.
$proc = $null; $ready = $false
for ($i = 0; $i -lt 120 -and -not $ready; $i++) {
    if (-not $proc) {
        $child = Get-CimInstance Win32_Process -Filter "ParentProcessId=$($shell.Id) AND Name='wardend.exe'" -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($child) { $proc = Get-Process -Id $child.ProcessId -ErrorAction SilentlyContinue }
    }
    if ($shell.HasExited -or ($proc -and $proc.HasExited)) { break }
    $ready = $proc -and (Test-Path $tokenFile) -and (Get-Item $tokenFile).LastWriteTime -ge $started.AddSeconds(-2)
    if (-not $ready) { Start-Sleep -Milliseconds 250 }
}
if (-not $ready -or $proc.HasExited) {
    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -ErrorAction SilentlyContinue }   # started but never became ready
    $tail = if (Test-Path $log) { (Get-Content $log -Tail 15) -join "`n" } else { '(no output)' }
    $msg = "AgentWarden did not start. Its output ($log):`n$tail"
    if ($PassThru) { throw $msg }
    Write-Host $msg -ForegroundColor Red
    [void](Read-Host 'Press Enter to close')
    exit 1
}
@{ pid = $proc.Id; port = $Port } | ConvertTo-Json | Set-Content -Encoding ASCII $runFile
Write-Host "AgentWarden is running in the background (pid $($proc.Id)). Log: $log"
if (-not $NoBrowser) { Write-Host 'The dashboard opens in your browser. Its link (with the per-run token) is also in the log.' }
$stopCmd = 'powershell -ExecutionPolicy Bypass -File "{0}" -Stop' -f $PSCommandPath
if ($PSBoundParameters.ContainsKey('Data')) { $stopCmd += ' -Data "{0}"' -f $Data }
Write-Host "Stop it with: $stopCmd"
if ($PassThru) { return $proc }
