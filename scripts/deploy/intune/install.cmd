@echo off
REM Intune Win32 app install command. Runs as SYSTEM via the Intune
REM Management Extension. All logic lives in install.ps1 (a -File call, not an
REM inline -Command one-liner): cmd.exe caret escaping and PowerShell quoting
REM do not compose cleanly.
REM
REM enrol.token ships INSIDE the .intunewin package (see package.ps1). Intune
REM extracts Win32 app content to a SYSTEM-only, auto-cleaned folder under
REM ProgramData; install.ps1 passes the file's PATH to the MSI, never the token.
REM See detect.ps1 for the paired detection rule.

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1"
exit /b %ERRORLEVEL%
