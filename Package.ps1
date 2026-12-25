# AgentWarden package maker (Windows), for the publisher.
# Makes the zip that people download and start with Setup.cmd, without Rust or a compiler:
#   AgentWarden-<version>-windows-x64.zip and .zip.sha256
# It publishes nothing: it prints the command that does.
#
# Usage:  powershell -ExecutionPolicy Bypass -File .\Package.ps1
#   -Out DIR       where the two files go (default: %TEMP%\aw-release)
#   -Mingw DIR     the folder with gcc.exe (default: where winget installs WinLibs)
#   -AllowDirty    package a folder with changes that are not committed (for trying things out)
#   -Incremental   keep the last build and build only what changed (for trying things out)
#
# This is not the signed update that installed copies fetch by themselves: that one is made by
# Release.ps1 and needs the publisher key. See docs/features/updates.md.
param([string]$Out, [string]$Mingw, [switch]$AllowDirty, [switch]$Incremental)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
$root = $PSScriptRoot
$utf8 = New-Object Text.UTF8Encoding($false)
$latin1 = [Text.Encoding]::GetEncoding(28591)   # one character for each byte, for searching in programs

function Step([string]$msg) { Write-Host "- $msg" -ForegroundColor Cyan }
# Runs a program in a folder and returns its output lines; stops the script if it fails.
function Invoke-Tool([string]$dir, [string]$exe, [string[]]$arguments) {
    Push-Location -LiteralPath $dir
    try { $r = @(& $exe @arguments); if ($LASTEXITCODE) { throw "$exe $($arguments[0]) failed" } } finally { Pop-Location }
    return $r
}

# ---- what is packaged: this commit, and nothing that is only on this PC

$changes = @(Invoke-Tool $root 'git' @('status', '--porcelain'))
if ($changes -and -not $AllowDirty) { throw "There are changes that are not committed, for example '$($changes[0].Trim())'. Commit them, or use -AllowDirty to try things out." }
$commit = "$(Invoke-Tool $root 'git' @('rev-parse', '--short=12', 'HEAD'))" + $(if ($changes) { ' with changes' })
$stamp = [DateTimeOffset]::Parse((Invoke-Tool $root 'git' @('log', '-1', '--format=%cI'))).ToUniversalTime()

$cargoToml = [IO.File]::ReadAllText((Join-Path $root 'Cargo.toml'))
if ($cargoToml -notmatch '(?ms)^\[workspace\.package\].*?^version\s*=\s*"(\d+\.\d+\.\d+)"') { throw 'Could not read the version from Cargo.toml' }
$version = $Matches[1]
$name = "AgentWarden-$version-windows-x64"

if (-not $Out) { $Out = Join-Path $env:TEMP 'aw-release' }
$Out = [IO.Path]::GetFullPath($Out).TrimEnd('\')
if (($Out + '\').StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase)) { throw "The output folder must be outside the repository ($root)." }

# ---- build

$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE '.cargo' }
$cargo = Join-Path $cargoHome 'bin\cargo.exe'
if (-not (Test-Path -LiteralPath $cargo)) { throw 'Rust is not installed. Install it with: winget install Rustlang.Rustup' }
if (-not $Mingw) { $Mingw = Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages" -Directory -Filter 'BrechtSanders.WinLibs*' -ErrorAction SilentlyContinue |
    ForEach-Object { Join-Path $_.FullName 'mingw64\bin' } | Where-Object { Test-Path $_ } | Select-Object -First 1 }
if (-not $mingw) { throw 'MinGW-w64 is needed to build. Install it with: winget install BrechtSanders.WinLibs.POSIX.UCRT' }
$env:Path = "$(Split-Path $cargo);$mingw;$env:Path"
$triple = 'x86_64-pc-windows-gnu'

# Its own build folder: the flags below would make every other build start over.
$work = Join-Path $env:TEMP 'aw-package'
$target = Join-Path $work 'target'
$stage = Join-Path $work 'stage'
foreach ($d in @($stage) + $(if (-not $Incremental) { $target })) { if (Test-Path -LiteralPath $d) { Remove-Item -LiteralPath $d -Recurse -Force } }
$top = Join-Path $stage "AgentWarden-$version"
[void][IO.Directory]::CreateDirectory((Join-Path $top 'bin'))

# Programs contain the paths of their source files (for error messages). These replace this PC's
# folders by neutral names; when several fit, rustc uses the last one.
$remap = [ordered]@{ $env:USERPROFILE = 'home'; $cargoHome = 'cargo'; $target = 'target'; $root = 'agentwarden' }
$env:CARGO_ENCODED_RUSTFLAGS = ($remap.Keys | ForEach-Object { "--remap-path-prefix=$_=$($remap[$_])" }) -join [char]0x1f
$env:CARGO_PROFILE_RELEASE_STRIP = 'symbols'
$env:CARGO_TARGET_DIR = $target
Step "Building AgentWarden $version from commit $commit"
$crates = @('-p', 'wardend', '-p', 'warden-analyzer', '-p', 'warden-tray')
Invoke-Tool $root $cargo (@('build', '--release', '--locked', '--target', $triple) + $crates) | Out-Host

# ---- collect

Step 'Collecting the files'
# warden-release.exe is the publisher's own tool. Setup.ps1 checks that the others are there.
$programs = @(Get-ChildItem -LiteralPath (Join-Path $target "$triple\release") -Filter '*.exe' |
    Where-Object { ($_.Name -eq 'wardend.exe' -or $_.Name -like 'warden-*.exe') -and $_.Name -ne 'warden-release.exe' })
foreach ($p in $programs) { [IO.File]::Copy($p.FullName, (Join-Path $top "bin\$($p.Name)")) }
foreach ($p in 'wardend', 'warden-analyzer', 'warden-tray', 'warden-guard', 'warden-bridge', 'warden-mcp', 'warden-verify') {
    if (-not (Test-Path -LiteralPath (Join-Path $top "bin\$p.exe"))) { throw "The build did not produce $p.exe." }
}
$trayVersion = (Get-Item -LiteralPath (Join-Path $top 'bin\warden-tray.exe')).VersionInfo.ProductVersion
if ($trayVersion -ne $version) { throw "warden-tray.exe says version '$trayVersion', not $version (was windres found?)." }

# Only files that git knows: never a node_modules, a data folder or notes of this PC.
# Not the makers of the video and the pictures: they need the test files, which are not in the zip.
$files = Invoke-Tool $root 'git' @('-c', 'core.quotePath=false', 'ls-files', '--', 'Setup.cmd', 'Setup.ps1', 'AgentWarden.ps1', 'Demo.ps1', 'agent', 'skills', 'demo', ':!demo/cards.mjs', ':!demo/cdp.mjs', ':!demo/make-video.mjs', ':!demo/make-pictures.mjs', ':!demo/record-guard.mjs', ':!demo/record-video.mjs', ':!demo/record-web.mjs')
foreach ($f in $files) {
    $to = Join-Path $top ($f -replace '/', '\')
    [void][IO.Directory]::CreateDirectory((Split-Path $to))
    [IO.File]::Copy((Join-Path $root $f), $to)
}

# The built-in agent's npm packages, exactly those of package-lock.json, without running their
# install scripts. What only a developer needs (types, source maps, TypeScript) is left out.
Step "Fetching the built-in agent's npm packages"
Invoke-Tool (Join-Path $top 'agent') 'npm.cmd' @('ci', '--omit=dev', '--ignore-scripts', '--no-fund', '--no-audit', '--loglevel=error') | Out-Host
$modules = Join-Path $top 'agent\node_modules'
Get-ChildItem -LiteralPath $modules -Recurse -File -Force | Where-Object { $_.Name -match '\.(map|ts|mts|cts|tsbuildinfo)$' } | Remove-Item -Force
Get-ChildItem -LiteralPath $modules -Recurse -Directory -Force | Sort-Object { $_.FullName.Length } -Descending |
    Where-Object { -not (Get-ChildItem -LiteralPath $_.FullName -Force) } | Remove-Item -Force

$readme = [IO.File]::ReadAllText((Join-Path $root 'packaging\README-FIRST.txt')).Replace('@VERSION@', $version).Replace('@COMMIT@', $commit)
[IO.File]::WriteAllText((Join-Path $top 'README-FIRST.txt'), ($readme -replace "`r?`n", "`r`n"), $utf8)

# AgentWarden's own licence, with a name and line ends that Notepad opens.
$own = [IO.File]::ReadAllText((Join-Path $root 'LICENSE'))
[IO.File]::WriteAllText((Join-Path $top 'LICENSE.txt'), ($own -replace "`r?`n", "`r`n"), $utf8)

# The licences of the Rust libraries that are linked into the programs, as those licences ask.
$tree = @('tree', '--locked', '--target', $triple, '-e', 'normal', '--prefix', 'none', '--format', '{p}|{l}|{r}') + $crates
$licenses = New-Object Text.StringBuilder
[void]$licenses.Append("The programs of AgentWarden contain these libraries. (The npm packages of the built-in agent have`r`ntheir licences in agent\node_modules. Rust's standard library: MIT OR Apache-2.0, https://www.rust-lang.org.)`r`n")
foreach ($line in Invoke-Tool $root $cargo $tree | Where-Object { $_ } | ForEach-Object { $_ -replace ' \(\*\)$' -replace ' \(proc-macro\)' } | Sort-Object -Unique) {
    $what, $license, $where = $line -split '\|'
    if ($what -notmatch '^(\S+) v(\S+)$') { continue }   # AgentWarden's own crates have their folder behind the version
    $dir = Get-Item -Path (Join-Path $cargoHome "registry\src\*\$($Matches[1])-$($Matches[2])") | Select-Object -First 1
    [void]$licenses.Append("`r`n======== $what`r`nLicence: $license`r`n$where`r`n")
    if (-not $dir) { throw "The source of $what is not in the cargo registry." }
    foreach ($l in Get-ChildItem -LiteralPath $dir.FullName -File | Where-Object { $_.Name -match '^(licen[cs]e|copying|notice|unlicense)' }) {
        [void]$licenses.Append("`r`n---- $($l.Name)`r`n" + (([IO.File]::ReadAllText($l.FullName) -replace "`r?`n", "`r`n").Trim()) + "`r`n")
    }
}
[IO.File]::WriteAllText((Join-Path $top 'THIRD-PARTY-LICENSES.txt'), $licenses.ToString(), $utf8)

# ---- nothing private may leave this PC: every byte of every file is searched

Step 'Searching every file for names, paths and keys of this PC'
$private = @($env:USERPROFILE, $root, $cargoHome, $env:TEMP, $env:COMPUTERNAME)
if ($env:USERNAME.Length -ge 4) { $private += $env:USERNAME }   # shorter ones are in any program by chance
$private += @(& git -C $root config user.email)
$private = @($private | Where-Object { $_ } | ForEach-Object { $_; $_ -replace '\\', '/'; $_ -replace '\\', '\\' } | Select-Object -Unique)
$private = @($private | ForEach-Object { $latin1.GetString($utf8.GetBytes($_)); $latin1.GetString([Text.Encoding]::Unicode.GetBytes($_)) })
$keys = '(?:sk-ant-|sk-proj-)[A-Za-z0-9_-]{16,}|\bAKIA[0-9A-Z]{16}|\bgh[pousr]_[A-Za-z0-9]{30,}|github_pat_\w{20,}|\bnpm_[A-Za-z0-9]{30,}|\bsk_live_\w{10,}|\bxox[abprs]-[\w-]{10,}|\bAIza[\w-]{35}|-----BEGIN [A-Z ]*PRIVATE KEY-----\s+[A-Za-z0-9+/=]{20,}'
# Amazon's documented example (demo project), and the test lab's own fake key.
$examples = 'AKIAIOSFODNN7EXAMPLE', 'sk-ant-api03-AgentWardenTestLabFakeKey-000000000000'
$found = @()
$all = @(Get-ChildItem -LiteralPath $stage -Recurse -File -Force)
foreach ($f in $all) {
    $text = $latin1.GetString([IO.File]::ReadAllBytes($f.FullName))
    $rel = $f.FullName.Substring($top.Length + 1)
    foreach ($p in $private) { if ($text.IndexOf($p, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $found += "$rel contains '$($p -replace "`0")'" } }
    foreach ($m in [regex]::Matches($text, $keys)) { if ($examples -notcontains $m.Value) { $found += "$rel contains something like a key: $($m.Value.Substring(0, 12))..." } }
}
if ($found) { throw "The package was not made:`n  $($found -join "`n  ")" }

# ---- zip

Step 'Making the zip'
[void][IO.Directory]::CreateDirectory($Out)
$zip = Join-Path $Out "$name.zip"
if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
$archive = [IO.Compression.ZipFile]::Open($zip, 'Create')
try {
    foreach ($f in $all | Sort-Object FullName) {
        # Forward slashes, as the zip format asks, and the commit's time.
        $entry = $archive.CreateEntry($f.FullName.Substring($stage.Length + 1).Replace('\', '/'), 'Optimal')
        $entry.LastWriteTime = $stamp
        $to = $entry.Open()
        try { $bytes = [IO.File]::ReadAllBytes($f.FullName); $to.Write($bytes, 0, $bytes.Length) } finally { $to.Dispose() }
    }
} finally { $archive.Dispose() }
$hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
[IO.File]::WriteAllText("$zip.sha256", "$hash  $name.zip`n", $utf8)
Remove-Item -LiteralPath $stage -Recurse -Force
if (-not $Incremental) { Remove-Item -LiteralPath $work -Recurse -Force }

Write-Host ''
Write-Host ("{0} ({1:N1} MB, {2} files)" -f $zip, ((Get-Item -LiteralPath $zip).Length / 1MB), $all.Count)
Write-Host "SHA256 $hash"
Write-Host ''
Write-Host "Nothing was published. Check it with:  node tests\package-check.mjs `"$zip`""
Write-Host 'To publish it (with release notes in notes.md next to the zip), run:'
Write-Host "gh release create v$version --repo Csabika-dev/agentwarden --target main --latest --title `"AgentWarden $version`" --notes-file `"$(Join-Path $Out 'notes.md')`" `"$zip`" `"$zip.sha256`""
exit 0   # not the exit code of the last small question to git
