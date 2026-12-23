# AgentWarden setup for this Windows user. No administrator rights needed.
#
#   Double-click Setup.cmd, or:  powershell -ExecutionPolicy Bypass -File .\Setup.ps1
#   Remove AgentWarden:          Start menu > AgentWarden > Uninstall AgentWarden, or Setup.ps1 -Uninstall
#
# Installing copies the programs to %LOCALAPPDATA%\Programs\AgentWarden (building them first when
# this is the source code and bin\ is missing or incomplete), adds AgentWarden to the Start menu,
# starts the tray icon and opens AgentWarden. Run it again to update or repair: an older version
# that is running is stopped first and started again afterwards.
#
# Uninstalling first takes AgentWarden's protection out of every AI tool (each tool would otherwise
# try to run a program that no longer exists), then stops AgentWarden and removes the program, the
# Start menu entry and "start with Windows". The data folder (activity log, sandboxes, backups of
# changed files) is kept unless you choose to delete it (-RemoveData, or answer yes when asked).
#
#   -Uninstall     remove AgentWarden
#   -RemoveData    with -Uninstall: also delete the data folder
#   -Force         with -Uninstall: remove AgentWarden even if an AI tool could not be cleaned up
#   -Rebuild       build the programs again from the source code
#   -NoBrowser     do not open AgentWarden at the end
#   -Pause         wait for Enter before closing (Setup.cmd and the Start menu entry use it)
#   -Quiet         for tests: the tray shows no notifications, message boxes or browser windows
#
# The places it writes to are parameters, so tests can use temporary ones. The defaults are the real places:
#   -InstallDir    %LOCALAPPDATA%\Programs\AgentWarden
#   -DataDir       %LOCALAPPDATA%\AgentWarden
#   -StartMenuDir  the "AgentWarden" folder in your Start menu
#   -RunKey        Software\Microsoft\Windows\CurrentVersion\Run (under HKEY_CURRENT_USER), used by
#                  the tray's "Start with Windows"
#   -Port          7878, or the next free port if another program uses it
param(
    [switch]$Uninstall,
    [switch]$RemoveData,
    [switch]$Force,
    [switch]$Rebuild,
    [switch]$NoBrowser,
    [switch]$Pause,
    [switch]$Quiet,
    [string]$InstallDir,
    [string]$DataDir,
    [string]$StartMenuDir,
    [string]$RunKey,
    [int]$Port = 0
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2

function Say([string]$msg) { Write-Host $msg }
function Step([string]$msg) { Write-Host "- $msg" -ForegroundColor Cyan }
function Warn([string]$msg) { Write-Host $msg -ForegroundColor Yellow }
function Fail([string]$msg) { Write-Host $msg -ForegroundColor Red }

function Exit-Setup([int]$code) {
    if ($Pause) { [void](Read-Host 'Press Enter to close') }
    exit $code
}
# Any other error: say so and keep the window open (-Pause) instead of closing it at once.
trap { Fail "Setup stopped because of an error: $($_.Exception.Message)"; Exit-Setup 1 }

# ---- places

$here = $PSScriptRoot
$localApp = [Environment]::GetFolderPath('LocalApplicationData')

# install.json marks a folder as AgentWarden's. Another program's install.json does not count:
# setup never writes into, or deletes, a folder that is not AgentWarden's.
function Read-Marker([string]$file) {
    if (-not (Test-Path -LiteralPath $file)) { return $null }
    try { $m = [IO.File]::ReadAllText($file) | ConvertFrom-Json } catch { return $null }
    if ($m -and ($m.PSObject.Properties.Name -contains 'product') -and $m.product -eq 'AgentWarden') { return $m }
    return $null
}

# Run from the installed copy (the Start menu's "Uninstall"): that copy is the installation.
if (-not $InstallDir) {
    $InstallDir = if (Read-Marker (Join-Path $here 'install.json')) { $here } else { Join-Path $localApp 'Programs\AgentWarden' }
}
$InstallDir = [IO.Path]::GetFullPath($InstallDir).TrimEnd('\')
$marker = Join-Path $InstallDir 'install.json'

# The places of an existing installation win over the defaults (not over what is given here).
$old = Read-Marker $marker
function Pick([string]$given, [string]$name, [string]$default) {
    if ($given) { return $given }
    if ($old -and ($old.PSObject.Properties.Name -contains $name) -and $old.$name) { return [string]$old.$name }
    return $default
}
$DataDir = [IO.Path]::GetFullPath((Pick $DataDir 'data' (Join-Path $localApp 'AgentWarden'))).TrimEnd('\')
$StartMenuDir = Pick $StartMenuDir 'start_menu' (Join-Path ([Environment]::GetFolderPath('Programs')) 'AgentWarden')
$RunKey = Pick $RunKey 'run_key' 'Software\Microsoft\Windows\CurrentVersion\Run'
if (-not $Port -and $old -and ($old.PSObject.Properties.Name -contains 'port')) { $Port = [int]$old.port }
$version = Pick '' 'version' 'unknown'

$tray = Join-Path $InstallDir 'warden-tray.exe'
# Only the first setup turns "Start with Windows" on: after that it is the person's choice.
$firstInstall = -not $old -or (Pick '' 'first_install' '') -eq 'True'

# ---- helpers

# Starts a program without a window. Not Start-Process: it reads [ and ] in paths as wildcards.
# Through the shell, so the program does not inherit this window's output handles (whoever
# reads setup's output would otherwise wait for the tray to exit).
function Start-Program([string]$file, [string]$arguments) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $file
    $psi.Arguments = $arguments
    $psi.UseShellExecute = $true
    $psi.WindowStyle = 'Hidden'
    $psi.WorkingDirectory = Split-Path -Parent $file
    return [Diagnostics.Process]::Start($psi)
}

function Get-Token {
    $f = Join-Path $DataDir 'secrets\api.token'
    if (-not (Test-Path -LiteralPath $f)) { return $null }
    return [IO.File]::ReadAllText($f).Trim()
}

# Calls AgentWarden's API. Returns @{ ok; status; body; error }.
function Invoke-Api([string]$method, [string]$path, $body) {
    $token = Get-Token
    if (-not $token) { return @{ ok = $false; status = 0; body = $null; error = 'AgentWarden has not started yet' } }
    $p = @{ Method = $method; Uri = "http://127.0.0.1:$Port$path"; Headers = @{ Authorization = "Bearer $token"; 'X-Warden' = '1' }; ContentType = 'application/json'; TimeoutSec = 60; UseBasicParsing = $true }
    if ($null -ne $body) { $p.Body = [Text.Encoding]::UTF8.GetBytes(($body | ConvertTo-Json -Depth 6 -Compress)) }
    try {
        $r = Invoke-WebRequest @p
        $json = if ($r.Content) { $r.Content | ConvertFrom-Json } else { $null }
        return @{ ok = $true; status = [int]$r.StatusCode; body = $json; error = $null }
    } catch [System.Net.WebException] {
        $resp = $_.Exception.Response
        if (-not $resp) { return @{ ok = $false; status = 0; body = $null; error = 'AgentWarden is not answering' } }
        $msg = ''
        try {
            $text = (New-Object IO.StreamReader($resp.GetResponseStream())).ReadToEnd()
            $msg = ($text | ConvertFrom-Json).error
        } catch { $msg = '' }
        if (-not $msg) { $msg = "it answered $([int]$resp.StatusCode)" }
        return @{ ok = $false; status = [int]$resp.StatusCode; body = $null; error = $msg }
    }
}

function Test-Running { return (Invoke-Api 'GET' '/api/status' $null).ok }

function Wait-Running([int]$seconds) {
    $until = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $until) {
        if (Test-Running) { return $true }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

function Test-PortFree([int]$p) {
    $l = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, $p)
    try { $l.Start(); return $true } catch { return $false } finally { try { $l.Stop() } catch { } }
}

# Programs of this installation that are still running (by their path, never by name).
function Get-OwnProcesses {
    $prefix = $InstallDir + '\'
    @(Get-Process -ErrorAction SilentlyContinue | Where-Object {
        $path = $null
        try { $path = $_.Path } catch { }
        $path -and $path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) -and (Split-Path -Leaf $path) -ne 'warden-guard.exe'
    })
}

# Asks the tray to quit (it stops the daemon it started), then ends what is left of this
# installation's programs. warden-guard.exe runs for a moment inside an AI tool: it is left alone.
function Stop-AgentWarden {
    if (Test-Path -LiteralPath $tray) {
        $p = Start-Program $tray '--quit'
        if (-not $p.WaitForExit(40000)) { Warn 'The tray did not quit in time.' }
    }
    foreach ($p in Get-OwnProcesses) {
        Warn "Ending $($p.ProcessName) (pid $($p.Id)), which did not stop by itself."
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        $p.WaitForExit(5000) | Out-Null
    }
}

function Start-Tray([switch]$Background) {
    $flags = @()
    if ($Background -or $NoBrowser -or $Quiet) { $flags += '--background' }
    if ($Quiet) { $flags += '--quiet' }
    [void](Start-Program $tray ($flags -join ' '))
}

# Deletes a folder, also paths longer than 260 characters (Remove-Item in PowerShell 5.1 cannot).
function Remove-Folder([string]$dir) {
    if (-not (Test-Path -LiteralPath $dir)) { return $true }
    $env:AW_SETUP_DELETE = '\\?\' + $dir
    cmd.exe /d /c 'rd /s /q "%AW_SETUP_DELETE%" >nul 2>nul'
    $env:AW_SETUP_DELETE = $null
    return -not (Test-Path -LiteralPath $dir)
}

# Removes the decoy key files Guard mode put in the home folder, from AgentWarden's own list
# (<data>\decoy\guard.json), for when AgentWarden could not do it itself (it was not running).
# Only a plain file that is still exactly what AgentWarden wrote (the same SHA-256) is deleted,
# and a folder only if AgentWarden made it and it is empty then. The list is then written back.
function Remove-GuardDecoys([string]$data) {
    $file = Join-Path $data 'decoy\guard.json'
    if (-not (Test-Path -LiteralPath $file)) { return }
    try { $g = [IO.File]::ReadAllText($file) | ConvertFrom-Json -ErrorAction Stop }
    catch {
        Warn "  The list of decoy key files ($file) could not be read. If you turned decoy keys on, delete the folders .aws-backup, .ssh-backup and .secrets-backup in your home folder by hand."
        return
    }
    if (-not $g.on) { return }
    $link = [IO.FileAttributes]::ReparsePoint
    $removed = 0
    $left = New-Object System.Collections.ArrayList
    foreach ($f in @($g.files)) {
        $p = [string]$f.path
        if (-not $p) { continue }
        $item = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
        if (-not $item) { continue }
        if ($item.PSIsContainer -or ($item.Attributes -band $link) -or $item.Length -gt 65536) { [void]$left.Add($p); continue }
        $hash = (Get-FileHash -LiteralPath $p -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
        if ($hash -and $hash.ToLowerInvariant() -eq ([string]$f.sha256).ToLowerInvariant()) {
            Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $p) { [void]$left.Add($p) } else { $removed++ }
        } else { [void]$left.Add($p) }
    }
    $dirs = @(foreach ($f in @($g.files)) { foreach ($d in @($f.made_dirs)) { if ($d) { [string]$d } } })
    [array]::Reverse($dirs)
    foreach ($d in $dirs) {
        $item = Get-Item -LiteralPath $d -Force -ErrorAction SilentlyContinue
        if (-not $item -or -not $item.PSIsContainer -or ($item.Attributes -band $link)) { continue }
        if (-not @(Get-ChildItem -LiteralPath $d -Force -ErrorAction SilentlyContinue)) { Remove-Item -LiteralPath $d -Force -ErrorAction SilentlyContinue }
        if ((Test-Path -LiteralPath $d) -and -not @($left | Where-Object { $_.StartsWith($d + '\') })) { [void]$left.Add($d) }
    }
    $state = [ordered]@{ on = $false; since = ''; home = ''; files = @(); skipped = @(); left = @($left) }
    try { [IO.File]::WriteAllText($file, (ConvertTo-Json $state -Depth 4), (New-Object Text.UTF8Encoding $false)) } catch {}
    if ($removed) { Say "  The decoy key files in your home folder were removed ($removed)." }
    foreach ($l in $left) { Warn "  Left in place because it was changed: $l" }
}

# Copies a folder with robocopy (long paths, keeps going over files it can retry).
function Copy-Folder([string]$from, [string]$to) {
    robocopy $from $to /E /R:2 /W:1 /NFL /NDL /NJH /NJS /NP | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "Could not copy $from to $to (robocopy error $LASTEXITCODE)." }
}

function Write-Marker([string]$state) {
    $m = [ordered]@{ product = 'AgentWarden'; state = $state; version = $version; data = $DataDir; port = $Port; start_menu = $StartMenuDir; run_key = $RunKey; installed = (Get-Date).ToString('o') }
    # A first setup that is interrupted is still the first one when it is run again.
    if ($state -eq 'installing' -and $firstInstall) { $m.first_install = $true }
    # A new file first, then swapped in: an interruption never leaves a half-written marker.
    $tmp = "$marker.tmp"
    [IO.File]::WriteAllText($tmp, ($m | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
    if (Test-Path -LiteralPath $marker) { [IO.File]::Replace($tmp, $marker, [NullString]::Value) } else { [IO.File]::Move($tmp, $marker) }
}

function Remove-Shortcuts {
    foreach ($name in 'AgentWarden.lnk', 'Uninstall AgentWarden.lnk') {
        $f = Join-Path $StartMenuDir $name
        if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force }
    }
    if ((Test-Path -LiteralPath $StartMenuDir) -and -not (Get-ChildItem -LiteralPath $StartMenuDir -Force)) { Remove-Item -LiteralPath $StartMenuDir -Force }
}

# What the tray writes when "Start with Windows" is turned on in its menu.
function Add-RunValue {
    $key = "HKCU:\$RunKey"
    if (-not (Test-Path -LiteralPath $key)) { [void](New-Item -Path $key -Force) }
    Set-ItemProperty -LiteralPath $key -Name 'AgentWarden' -Value ('"{0}" --background' -f $tray)
}

function Remove-RunValue {
    $key = "HKCU:\$RunKey"
    if ((Test-Path -LiteralPath $key) -and (Get-ItemProperty -LiteralPath $key -Name 'AgentWarden' -ErrorAction SilentlyContinue)) {
        Remove-ItemProperty -LiteralPath $key -Name 'AgentWarden'
    }
}

# ======================================================================== uninstall

if ($Uninstall) {
    Say 'Removing AgentWarden'
    if (-not $old) {
        Fail "AgentWarden is not installed in $InstallDir (it has no AgentWarden install.json), so nothing was removed."
        Exit-Setup 1
    }
    Set-Location -LiteralPath $env:TEMP   # not inside the folder that is about to be deleted

    # 1. Take the protection out of every AI tool, while AgentWarden still runs.
    Step 'Taking AgentWarden out of your AI tools'
    $problems = @()
    $files = @()
    $running = Test-Running
    if (-not $running -and (Test-Path -LiteralPath $tray)) {
        Start-Tray -Background
        $running = Wait-Running 90
    }
    if (-not $running) {
        # An uninstall that was interrupted after this step may have removed the programs already.
        if ((Pick '' 'state' '') -eq 'removing') { Say '  Already done by the uninstall that was interrupted.' }
        else { $problems += 'AgentWarden could not be started to check your AI tools.' }
    } else {
        $list = Invoke-Api 'GET' '/api/integrations' $null
        if (-not $list.ok -and $list.status -ne 404) { $problems += "The list of AI tools could not be read: $($list.error)." }
        $tools = @(if ($list.ok) { $list.body })
        foreach ($t in $tools) {
            $skill =($t.PSObject.Properties.Name -contains 'skill') -and $t.skill
            if ($t.status -notin 'protected', 'needs_attention' -and -not $skill) { continue }
            $r = Invoke-Api 'POST' "/api/integrations/$([Uri]::EscapeDataString($t.id))/unprotect" @{ skill = $true }
            if ($r.ok) { Say "  $($t.name): protection removed." }
            else { $problems += "$($t.name): $($r.error)"; $files += @($t.files) }
        }
        # Check again: only a tool that no longer has AgentWarden's hook is safe.
        if ($tools.Count) {
            $again = Invoke-Api 'GET' '/api/integrations' $null
            if (-not $again.ok) { $problems += "Could not check the AI tools again: $($again.error)." }
            else {
                foreach ($t in @($again.body)) {
                    if ($t.status -in 'protected', 'needs_attention' -and -not ($problems -match [regex]::Escape($t.name))) {
                        $problems += "$($t.name): AgentWarden is still set up in it."
                        $files += @($t.files)
                    }
                }
            }
        }
        if (-not $problems -and -not $tools.Count) { Say '  No AI tool was protected.' }
    }
    if ($problems) {
        Fail 'AgentWarden could not be taken out of every AI tool:'
        foreach ($p in $problems) { Fail "  $p" }
        $fileList = @($files | Where-Object { $_ } | Select-Object -Unique)
        if (-not $Force) {
            Fail ''
            Fail 'AgentWarden was NOT removed. If it were, these AI tools would try to run a program that'
            Fail 'no longer exists before each action, and could stop working.'
            Say 'What to do: open AgentWarden, turn protection off for these tools on the Protection page,'
            Say 'then run the uninstall again. To remove AgentWarden anyway, run Setup.ps1 -Uninstall -Force'
            Say 'and then delete the AgentWarden entries (warden-guard) from the tool settings by hand.'
            if ($fileList) { Say 'The settings files are:'; foreach ($f in $fileList) { Say "  $f" } }
            Exit-Setup 1
        }
        Warn 'Going on because of -Force. Remove the AgentWarden entries (warden-guard) from these tools by hand,'
        Warn 'or they will try to run a program that no longer exists.'
        if ($fileList) { Warn 'The settings files are:'; foreach ($f in $fileList) { Warn "  $f" } }
    }
    Write-Marker 'removing'   # the AI tools are done: a later run may finish without AgentWarden

    # Lockdown refuses removing a sandbox, so it is ended while AgentWarden still runs. The file
    # is deleted again after the stop below, for an AgentWarden that does not answer.
    $lockdownEnded = $false
    if (Test-Running) {
        $ld = Invoke-Api 'GET' '/api/lockdown' $null
        if ($ld.ok -and $ld.body.on) {
            $r = Invoke-Api 'POST' '/api/lockdown/end' @{ by = 'setup' }
            if ($r.ok -and -not $r.body.on) { Say '  Lockdown was on; it is ended.'; $lockdownEnded = $true }
            else { Warn "  Lockdown could not be ended: $($r.error)" }
        }
        # Decoy keys that Guard mode put in the home folder (only files AgentWarden made and that are unchanged).
        $dk = Invoke-Api 'GET' '/api/decoy' $null
        if ($dk.ok -and $dk.body.guard.on) {
            $r = Invoke-Api 'PUT' '/api/decoy/guard' @{ on = $false }
            if ($r.ok -and -not $r.body.guard.on) { Say '  The decoy key files in your home folder were removed.' }
            else { Warn "  The decoy key files could not be removed: $($r.error). They are in the folders .aws-backup, .ssh-backup and .secrets-backup of your home folder; delete those folders by hand." }
            foreach ($l in @($r.body.guard.left)) { if ($l) { Warn "  Left in place because it was changed: $l" } }
        }
    }

    # 2. Optionally the data, starting with the sandboxes: their Windows sandbox identities and the
    #    folder permissions they were given are removed by AgentWarden itself.
    $deleteData = $RemoveData
    if (-not $deleteData -and $Pause -and (Test-Path -LiteralPath $DataDir)) {
        $answer = Read-Host "Also delete AgentWarden's data (activity log, sandboxes, backups of changed files) in ${DataDir}? Type yes to delete it"
        $deleteData = $answer -eq 'yes'
    }
    if ($deleteData -and (Test-Running)) {
        $sbs = Invoke-Api 'GET' '/api/sandboxes' $null
        if ($sbs.ok) {
            foreach ($sb in @($sbs.body)) {
                $r = Invoke-Api 'DELETE' "/api/sandboxes/$([Uri]::EscapeDataString($sb.id))" $null
                if ($r.ok) { Say "  Removed the sandbox '$($sb.name)'." } else { Warn "  The sandbox '$($sb.name)' could not be removed: $($r.error)" }
            }
        }
    }

    # 3. Stop it and remove the program, the Start menu entry and "start with Windows".
    Step 'Stopping AgentWarden'
    Stop-AgentWarden
    # Guard mode's decoy files, when AgentWarden was not running to remove them (before the data
    # folder, which holds their list, can be deleted).
    Remove-GuardDecoys $DataDir
    # The hook program obeys this file even without AgentWarden: a kept data folder must not hold it.
    $lockFile = Join-Path $DataDir 'lockdown.json'
    if (Test-Path -LiteralPath $lockFile) {
        Remove-Item -LiteralPath $lockFile -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $lockFile) { Warn "  Could not delete $lockFile. Delete it by hand: while it is there, protected AI tools that still run AgentWarden's check are refused." }
        elseif (-not $lockdownEnded) { Say '  Lockdown was on; it is ended.' }
    }
    Step 'Removing the program'
    Remove-RunValue
    Remove-Shortcuts
    foreach ($item in Get-ChildItem -LiteralPath $InstallDir -Force | Where-Object { $_.Name -ne 'install.json' }) {
        if ($item.PSIsContainer) { [void](Remove-Folder $item.FullName) } else { Remove-Item -LiteralPath $item.FullName -Force -ErrorAction SilentlyContinue }
    }
    $left = @(Get-ChildItem -LiteralPath $InstallDir -Force | Where-Object { $_.Name -ne 'install.json' })
    if ($left) {
        Fail "Some files could not be deleted, for example $($left[0].FullName). Is a program still using it?"
        Fail 'Close it and run the uninstall again.'
        Exit-Setup 1
    }
    Remove-Item -LiteralPath $marker -Force   # last: an interrupted uninstall can be run again
    Remove-Item -LiteralPath $InstallDir -Force -ErrorAction SilentlyContinue

    if ($deleteData) {
        # Only a folder AgentWarden used (it holds the daemon's lock file).
        if (Test-Path -LiteralPath (Join-Path $DataDir 'secrets\wardend.lock')) {
            if (Remove-Folder $DataDir) { Say "Deleted the data folder $DataDir." } else { Warn "Could not delete all of $DataDir." }
        }
    } elseif (Test-Path -LiteralPath $DataDir) {
        Say "Your AgentWarden data is kept in $DataDir. Delete that folder if you do not need it."
    }
    Say 'AgentWarden has been removed.'
    Exit-Setup 0
}

# ======================================================================== install

Say 'Installing AgentWarden'
if ($here -eq $InstallDir) {
    Fail 'This is the installed copy of setup. To update or repair AgentWarden, run Setup from the AgentWarden folder you downloaded.'
    Exit-Setup 1
}
if ($old -and ($old.PSObject.Properties.Name -contains 'state') -and $old.state -eq 'installing') { Say '(The last setup did not finish; it is completed now.)' }

# The install folder must be AgentWarden's own: never write into (or later delete) another folder.
if ((Test-Path -LiteralPath $InstallDir) -and -not $old -and (Get-ChildItem -LiteralPath $InstallDir -Force | Select-Object -First 1)) {
    Fail "$InstallDir already exists and was not made by AgentWarden's setup. Choose another folder with -InstallDir."
    Exit-Setup 1
}
[void][IO.Directory]::CreateDirectory($InstallDir)

# Port: keep the one of an earlier installation (the AI tools' hooks use it), else 7878 or the next free one.
if (-not $Port) {
    $Port = 7878
    while (-not (Test-PortFree $Port) -and $Port -lt 7900) { $Port++ }
    if ($Port -ne 7878) { Say "Port 7878 is used by another program; AgentWarden uses port $Port." }
}
# Written first: it marks the folder as AgentWarden's, also when this run is interrupted.
$version = 'unknown'
Write-Marker 'installing'

$stage = Join-Path $InstallDir '.new'
$trash = Join-Path $InstallDir '.old'
foreach ($d in $stage, $trash) { if (-not (Remove-Folder $d)) { Warn "Could not clean up $d; it is retried next time." } }
[void][IO.Directory]::CreateDirectory($stage)

# The programs: bin\ next to this script, built from the source when they are missing.
$bin = Join-Path $here 'bin'
$required = @('wardend.exe', 'warden-analyzer.exe', 'warden-tray.exe', 'warden-guard.exe', 'warden-bridge.exe', 'warden-mcp.exe', 'warden-verify.exe')
$binSrc = Join-Path $here 'crates\wardend\src\bin'
if (Test-Path -LiteralPath $binSrc) { $required += @(Get-ChildItem -LiteralPath $binSrc -Filter '*.rs' | ForEach-Object { $_.BaseName + '.exe' } | Where-Object { $_ -notin $required }) }
$missing = @($required | Where-Object { -not (Test-Path -LiteralPath (Join-Path $bin $_)) })
$isSource = Test-Path -LiteralPath (Join-Path $here 'Cargo.toml')
if ($Rebuild -or $missing) {
    if (-not $isSource) {
        if ($missing) {
            Fail "This copy of AgentWarden is incomplete: $($missing -join ', ') missing in $bin."
            Fail 'Unpack the whole zip again. If it happens again, look whether your antivirus program removed the file.'
        } else { Fail 'This is the ready-made package: it has no source code to build from. Run Setup without -Rebuild.' }
        Exit-Setup 1
    }
    Step 'Building AgentWarden (the first time takes a few minutes)'
    & (Join-Path $here 'AgentWarden.ps1') -BuildOnly -Bin $stage
    $bin = $stage
    $missing = @($required | Where-Object { -not (Test-Path -LiteralPath (Join-Path $bin $_)) })
    if ($missing) { Fail "The build did not produce $($missing -join ', ')."; Exit-Setup 1 }
}

# Version from the program itself (its file version).
$version = (Get-Item -LiteralPath (Join-Path $bin 'warden-tray.exe')).VersionInfo.ProductVersion
if (-not $version) { $version = 'unknown' }

Write-Marker 'installing'

Step "Copying the programs to $InstallDir"
if ($bin -ne $stage) {
    Get-ChildItem -LiteralPath $bin -Filter '*.exe' | Where-Object { $_.Name -eq 'wardend.exe' -or $_.Name -like 'warden-*.exe' } |
        ForEach-Object { [IO.File]::Copy($_.FullName, (Join-Path $stage $_.Name), $true) }
}
foreach ($f in 'Setup.ps1', 'Setup.cmd') {
    $src = Join-Path $here $f
    if ((Test-Path -LiteralPath $src) -and $here -ne $InstallDir) { [IO.File]::Copy($src, (Join-Path $stage $f), $true) }
}
foreach ($d in 'agent', 'skills') {
    $src = Join-Path $here $d
    if ((Test-Path -LiteralPath $src) -and $here -ne $InstallDir) { Copy-Folder $src (Join-Path $stage $d) }
}
# Windows marks files from the internet, and copying keeps the mark. The user already answered
# Windows' question about it by starting Setup, so only these copies lose it: with it, Windows
# would ask again at every start, about a program that is started without a window.
Get-ChildItem -LiteralPath $stage -Recurse -File -Force | Unblock-File

$restart = $false
try {
    # Stop the version that runs now, if any. From here on, if anything fails, AgentWarden is
    # started again (old or new), so protection does not stay off.
    if ((Test-Path -LiteralPath $tray) -or (Get-OwnProcesses)) {
        Step 'Stopping the AgentWarden that is running now'
        $restart = $true
        Stop-AgentWarden
    }

    # Swap the files in. ReplaceFile keeps a file in place at every moment, so an AI tool that
    # calls warden-guard.exe at this time never finds it missing; it also works on a running program.
    [void][IO.Directory]::CreateDirectory($trash)
    $n = 0
    foreach ($item in Get-ChildItem -LiteralPath $stage -Force) {
        $target = Join-Path $InstallDir $item.Name
        $n++
        if ($item.PSIsContainer) {
            if (Test-Path -LiteralPath $target) { [IO.Directory]::Move($target, (Join-Path $trash "$($item.Name)-$n")) }
            [IO.Directory]::Move($item.FullName, $target)
        } elseif (Test-Path -LiteralPath $target) {
            [IO.File]::Replace($item.FullName, $target, (Join-Path $trash "$($item.Name)-$n"))
        } else {
            [IO.File]::Move($item.FullName, $target)
        }
    }
    [void](Remove-Folder $stage)
    Write-Marker 'installed'

    Step 'Adding AgentWarden to the Start menu'
    [void][IO.Directory]::CreateDirectory($StartMenuDir)
    $shell = New-Object -ComObject WScript.Shell
    $lnk = $shell.CreateShortcut((Join-Path $StartMenuDir 'AgentWarden.lnk'))
    $lnk.TargetPath = $tray
    $lnk.WorkingDirectory = $InstallDir
    $lnk.IconLocation = "$tray,0"
    $lnk.Description = 'Protection for the AI tools on this PC'
    $lnk.Save()
    $lnk = $shell.CreateShortcut((Join-Path $StartMenuDir 'Uninstall AgentWarden.lnk'))
    $lnk.TargetPath = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $lnk.Arguments = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -Uninstall -Pause' -f (Join-Path $InstallDir 'Setup.ps1')
    $lnk.WorkingDirectory = $env:TEMP
    $lnk.IconLocation = "$tray,0"
    $lnk.Description = 'Remove AgentWarden from this PC'
    $lnk.Save()

    # While AgentWarden is off, nothing an AI tool does is checked, so it starts with Windows.
    $startsWithWindows = $false
    if ($firstInstall) {
        try { Add-RunValue; $startsWithWindows = $true } catch { Warn "AgentWarden could not be set to start with Windows: $($_.Exception.Message)" }
    }

    Step 'Starting AgentWarden'
    Start-Tray
    $restart = $false
    if (-not (Wait-Running 90)) {
        Fail "AgentWarden was installed but did not start. Its log: $(Join-Path $DataDir 'wardend.log')"
        Exit-Setup 1
    }
} finally {
    if ($restart -and (Test-Path -LiteralPath $tray)) {
        Warn 'Setup did not finish; starting AgentWarden again as it was.'
        Start-Tray -Background
    }
}

if (-not (Remove-Folder $trash)) { Warn "Old files in $trash are still in use; they are removed the next time setup runs." }
Say ''
Say "AgentWarden $version is installed and running (port $Port). Its icon is next to the clock (maybe behind the small arrow ^)."
if ($startsWithWindows) { Say 'AgentWarden starts with Windows. Turn that off in the menu of its icon.' }
if (-not $NoBrowser -and -not $Quiet) { Say 'AgentWarden opens in your browser: choose which AI tools to protect on the Protection page.' }
Say 'To remove it: Start menu > AgentWarden > Uninstall AgentWarden.'
Exit-Setup 0
