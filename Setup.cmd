@echo off
rem Double-click to install AgentWarden for this Windows user (or to update or repair it).
rem To remove it: Start menu > AgentWarden > Uninstall AgentWarden, or: Setup.cmd -Uninstall
if not exist "%~dp0Setup.ps1" (
  echo Setup.ps1 is not next to this file. Unpack the whole zip first
  echo ^(right-click it, then Extract All^), and start Setup.cmd in the unpacked folder.
  pause
  exit /b 1
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Setup.ps1" -Pause %*
