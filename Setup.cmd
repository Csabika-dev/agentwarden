@echo off
rem Double-click to install AgentWarden for this Windows user (or to update or repair it).
rem To remove it: Start menu > AgentWarden > Uninstall AgentWarden, or: Setup.cmd -Uninstall
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Setup.ps1" -Pause %*
