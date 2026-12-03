@echo off
setlocal
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Verify Install.ps1" > "%~dp0verify-install.txt" 2>&1
type "%~dp0verify-install.txt"
echo.
echo Saved to verify-install.txt
pause
