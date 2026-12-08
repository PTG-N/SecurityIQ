@echo off
REM Intune Win32 app install command — native SecurityIQ agent AND Wazuh
REM agent, one Win32 app, one assignment. Runs as SYSTEM via the Intune
REM Management Extension, so both installers' elevation checks pass without
REM prompting. All real logic lives in install.ps1 (a -File call, not an
REM inline -Command one-liner) — cmd.exe's caret escaping and PowerShell's own
REM quoting do not compose cleanly for anything past a trivial command.
REM
REM enrol.secret and wazuh.secret both ship INSIDE the .intunewin package
REM (see package.ps1) — Intune extracts Win32 app content to a SYSTEM-only,
REM auto-cleaned path under ProgramData, a reasonable interim answer, not a
REM strong one (see scripts/deploy/README.md).
REM See detect.ps1 for the paired detection rule — it checks BOTH services.

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1"
