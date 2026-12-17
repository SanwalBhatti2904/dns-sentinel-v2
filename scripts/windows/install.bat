@echo off
rem DNS Sentinel - Windows installer (double-click or run from cmd / PowerShell).
rem Passes through to install.ps1 with the execution policy relaxed for this one script only.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" %*
set RC=%ERRORLEVEL%
echo.
if not "%RC%"=="0" echo Installation did not finish. Read the messages above.
pause
exit /b %RC%
