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

  Fail closed (security review SR-06): the state directory and every folder
  on the way to the staged binary must be owned by SYSTEM or Administrators,
  must not be reparse points, and must not let anyone else write; otherwise
  nothing is applied. No temp files: child output is read from pipes in
  memory (SR-13).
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

$TrustedOwners  = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
$TrustedWriters = $TrustedOwners + @('S-1-3-0')
$WriteMask = 0x500D0156   # write/append/EA/attributes/delete/WRITE_DAC/WRITE_OWNER/GENERIC_ALL/GENERIC_WRITE

# $null if $Path is owned by SYSTEM/Administrators, is no reparse point, and
# grants write access to nobody else; otherwise the reason.
function Get-UntrustedReason([string]$Path) {
  try {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    $acl  = Get-Acl -LiteralPath $Path
  } catch { return "cannot read $Path" }
  if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return "$Path is a reparse point" }
  $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
  if ($TrustedOwners -notcontains $owner) { return "$Path is owned by $owner" }
  foreach ($r in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
    if ($r.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }
    if ($TrustedWriters -contains $r.IdentityReference.Value) { continue }
    if ((([int]$r.FileSystemRights) -band $WriteMask) -ne 0) { return "$Path is writable by $($r.IdentityReference.Value)" }
  }
  return $null
}

# Runs the agent with fixed arguments; returns exit code and output, read
# from the pipes (stderr asynchronously, so neither pipe can fill and block).
function Invoke-AgentCapture([string[]]$Arguments, [int]$TimeoutMs) {
  $psi = New-Object Diagnostics.ProcessStartInfo
  $psi.FileName = $ExePath
  $psi.Arguments = ($Arguments | ForEach-Object { '"' + $_ + '"' }) -join ' '
  $psi.UseShellExecute = $false
  $psi.CreateNoWindow = $true
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  $p = [Diagnostics.Process]::Start($psi)
  $errTask = $p.StandardError.ReadToEndAsync()
  $out = $p.StandardOutput.ReadToEnd()
  if (-not $p.WaitForExit($TimeoutMs)) { $p.Kill(); $p.WaitForExit() }
  return @{ ExitCode = $p.ExitCode; Output = $out + $errTask.Result }
}

function Write-Log([string]$Message) {
  New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
  Add-Content -LiteralPath $Log -Value ("{0:u} {1}" -f (Get-Date).ToUniversalTime(), $Message)
}

if (-not (Test-Path -LiteralPath $Staged -PathType Leaf)) { exit 0 }

# Every folder from the state root down to the staged file, and the file.
$chain = @($StateDir, (Join-Path $StateDir 'artifacts'), (Split-Path -Parent $Staged), $Staged)
foreach ($p in $chain) {
  $why = Get-UntrustedReason $p
  if ($why) {
    # Not via Write-Log: the log lives in the directory we do not trust.
    Write-Error "refused: $why; reinstall the agent (the installer takes the state directory over)"
    exit 1
  }
}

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
$usage = (Invoke-AgentCapture -Arguments @() -TimeoutMs 30000).Output
if ($usage -notmatch '(?m)^\s+apply-update\s') {
  Write-Log 'installed agent has no apply-update command; staged binary left in place'
  exit 0
}

# The task's 20-minute limit bounds the whole run; leave the agent 15.
$r = Invoke-AgentCapture -Arguments @('apply-update', '--config', $ConfigPath) -TimeoutMs 900000
($r.Output -split "`r?`n") | Where-Object { $_ } | ForEach-Object { Write-Log $_ }
exit $r.ExitCode
