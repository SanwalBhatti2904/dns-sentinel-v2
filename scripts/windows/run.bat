@echo off
rem DNS Sentinel - start the dashboard (double-click or run from cmd / PowerShell).
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0run.ps1" -Open %*
set RC=%ERRORLEVEL%
if not "%RC%"=="0" pause
exit /b %RC%
