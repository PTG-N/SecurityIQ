<#
.SYNOPSIS
  Builds the SecurityIQ agent MSI with WiX v4 (dotnet tool `wix`).

.EXAMPLE
  dotnet tool install --global wix --version 4.0.5
  .\packaging\windows\build-msi.ps1 -Version 1.2.3 -Arch x64 `
      -Binary dist\agent\securityiq-agent-windows-amd64.exe -OutDir dist\packages

.NOTES
  PowerShell 5.1 compatible. Signing the MSI (signtool) is a separate CI step
  gated on the signing secret being present.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$Version,
  [ValidateSet('x64', 'arm64')][string]$Arch = 'x64',
  [Parameter(Mandatory = $true)][string]$Binary,
  [Parameter(Mandatory = $true)][string]$OutDir
)
$ErrorActionPreference = 'Stop'

if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw "MSI versions are numeric x.y.z: $Version" }
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Binary = (Resolve-Path $Binary).Path
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$Out = Join-Path (Resolve-Path $OutDir).Path "securityiq-agent-$Version-$Arch.msi"

$wix = Get-Command wix -ErrorAction SilentlyContinue
if (-not $wix) { throw 'wix not found: dotnet tool install --global wix --version 4.0.5' }

$wixArgs = @(
  'build', '-arch', $Arch,
  '-d', "Version=$Version",
  '-d', "AgentExe=$Binary",
  '-d', "ApplyUpdatePs1=$(Join-Path $Root 'packaging\windows\apply-update.ps1')",
  '-d', "InstallPs1=$(Join-Path $Root 'scripts\install-agent.ps1')",
  '-d', "Rules=$(Join-Path $Root 'agent\securityiq-agent\rules\baseline.json')",
  '-o', $Out,
  (Join-Path $Root 'packaging\windows\securityiq-agent.wxs')
)
& $wix.Source @wixArgs
if ($LASTEXITCODE -ne 0) { throw "wix build failed with exit code $LASTEXITCODE" }
Write-Host "built $Out"
