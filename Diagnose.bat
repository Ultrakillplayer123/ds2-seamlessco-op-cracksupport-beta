@echo off
setlocal
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Diagnose.ps1"
echo.
echo Saved to diagnose.txt
pause
