<#
.SYNOPSIS
  Applies an agent binary the SecurityIQ agent has downloaded, verified and
  staged. Run by the "\SecurityIQ\Agent Update" scheduled task as SYSTEM
  (registered by scripts/install-agent.ps1), every 30 minutes and at start-up.

.DESCRIPTION
  The work (verify the Ed25519 signature again with the stored command key,
  stop the service, swap keeping .previous, start, wait for health, roll
  back) is done by `securityiq-agent.exe apply-update`, proposed in
  docs/agent/proposals/release-apply-update.md. This wrapper adds one
  Windows check first: when the installed binary is Authenticode-signed, the
  staged binary must carry a valid signature from the same certificate.

  An installed agent without `apply-update` leaves the staged binary in place
  and this exits 0; the next MSI upgrade installs the new version instead.
  PowerShell 5.1 compatible.
#>
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$InstallDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ExePath    = Join-Path $InstallDir 'securityiq-agent.exe'
$StateDir   = Join-Path $env:ProgramData 'SecurityIQ'
$ConfigPath = Join-Path $StateDir 'config.json'
$Staged     = Join-Path $StateDir 'artifacts\ARTIFACT_KIND_AGENT_BINARY\current'
$LogDir     = Join-Path $StateDir 'logs'
$Log        = Join-Path $LogDir 'apply-update.log'

function Write-Log([string]$Message) {
  New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
  Add-Content -LiteralPath $Log -Value ("{0:u} {1}" -f (Get-Date).ToUniversalTime(), $Message)
}

if (-not (Test-Path -LiteralPath $Staged -PathType Leaf)) { exit 0 }

# Authenticode continuity: a signed installation only accepts a staged binary
# signed with the same certificate. (Authenticode checks the PE regardless
# of the file name.)
$installedSig = Get-AuthenticodeSignature -LiteralPath $ExePath
if ($installedSig.Status -eq 'Valid') {
  $stagedSig = Get-AuthenticodeSignature -LiteralPath $Staged
  if ($stagedSig.Status -ne 'Valid' -or
      $stagedSig.SignerCertificate.Thumbprint -ne $installedSig.SignerCertificate.Thumbprint) {
    Write-Log "refused: staged binary signature is $($stagedSig.Status), not the installed signer"
    exit 1
  }
}

# Does the installed agent have the apply-update command? (usage text, exit 2)
$usageFile = Join-Path $env:TEMP "securityiq-usage-$PID.txt"
Start-Process -FilePath $ExePath -Wait -NoNewWindow -RedirectStandardOutput $usageFile | Out-Null
$usage = Get-Content -LiteralPath $usageFile -Raw -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $usageFile -ErrorAction SilentlyContinue
if ($usage -notmatch '(?m)^\s+apply-update\s') {
  Write-Log 'installed agent has no apply-update command; staged binary left in place'
  exit 0
}

$out = Join-Path $LogDir "apply-update-$PID.out"
$p = Start-Process -FilePath $ExePath -ArgumentList @('apply-update', '--config', "`"$ConfigPath`"") `
  -Wait -PassThru -NoNewWindow -RedirectStandardOutput $out -RedirectStandardError "$out.err"
foreach ($f in @($out, "$out.err")) {
  if (Test-Path -LiteralPath $f) {
    Get-Content -LiteralPath $f | ForEach-Object { Write-Log $_ }
    Remove-Item -LiteralPath $f -ErrorAction SilentlyContinue
  }
}
exit $p.ExitCode
