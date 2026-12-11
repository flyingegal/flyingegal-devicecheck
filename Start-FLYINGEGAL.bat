@echo off
echo Launching FLYINGEGAL Read-Only Audit Collector...
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0FLYINGEGAL-Audit.ps1"
pause