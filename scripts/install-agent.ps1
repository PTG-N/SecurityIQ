<#
.SYNOPSIS
  SecurityIQ endpoint agent installer for Windows (PowerShell 5.1 or later).

.DESCRIPTION
  Installs the agent to "C:\Program Files\SecurityIQ", keeps its state in
  "C:\ProgramData\SecurityIQ" (ACL: SYSTEM and Administrators only),
  enrols the device once with a one-time token, registers the
  SecurityIQAgent service with sc.exe (fixed arguments, restart on failure)
  and a SYSTEM scheduled task that applies staged agent updates.

  The MSI (packaging/windows/agent.wxs) installs the files and the
  service itself and then runs this script with -SkipInstall for the
  configuration, ACL, enrolment and start steps, so both paths share one
  implementation.

  The token is read from -TokenFile, from $env:SECURITYIQ_ENROLMENT_SECRET,
  or from -Token. It is handed to `securityiq-agent.exe join` in that child
  process's environment only, never written to disk. With decision 9 it is a
  fleet token (expiring, device cap, revocable), so one value serves a whole
  Intune assignment or GPO.

  -Token exists for the MSI (ENROLMENT_TOKEN property, which is Hidden and
  whose action hides its command line in the MSI log) and for in-process
  calls (`& .\install-agent.ps1 -Token $t`). By hand prefer -TokenFile or the
  environment variable: a powershell.exe command line is visible to process
  listings while it runs. The agent itself redacts *TOKEN*= / -Token values
  from every command line it records.

.EXAMPLE
  .\install-agent.ps1 -Server https://securityiq.corp.example -TokenFile C:\Windows\Temp\siq.token

.EXAMPLE
  # Test install without an MSI, from a release folder holding the binary:
  .\install-agent.ps1 -Server https://securityiq.corp.example -Binary .\securityiq-agent-windows-amd64.exe -TokenFile .\siq.token

.EXAMPLE
  .\install-agent.ps1 -Uninstall              # keeps C:\ProgramData\SecurityIQ
  .\install-agent.ps1 -Uninstall -PurgeState  # also deletes identity and spool

.NOTES
  Run elevated (or as SYSTEM from GPO/Intune). Exit codes: 0 installed (and
  enrolled, or installed-not-enrolled when no token was given), non-zero on
  any failure.
#>
[CmdletBinding()]
param(
  [string]$Server,
  [string]$TokenFile,
  [string]$Token,
  [string]$CaFile,
  [string]$Binary,
  [string]$ExpectedSigner,
  [switch]$RequireSignature,
  [switch]$AllowInsecureHttp,
  [switch]$SkipInstall,
  [switch]$Uninstall,
  [switch]$PurgeState,
  [int]$EnrolTimeoutSeconds = 120
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$ServiceName = 'SecurityIQAgent'
$TaskPath    = '\SecurityIQ\'
$TaskName    = 'Agent Update'
$InstallDir  = Join-Path $env:ProgramFiles 'SecurityIQ'
$StateDir    = Join-Path $env:ProgramData 'SecurityIQ'
$ExePath     = Join-Path $InstallDir 'securityiq-agent.exe'
$ConfigPath  = Join-Path $StateDir 'config.json'
$CaPath      = Join-Path $StateDir 'ca.pem'
$RulesPath   = Join-Path $InstallDir 'rules\baseline.json'
$CredsPath   = Join-Path $StateDir 'controlplane.json'
$ScExe       = Join-Path $env:SystemRoot 'System32\sc.exe'

function Assert-Admin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  $p  = New-Object Security.Principal.WindowsPrincipal($id)
  if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an elevated PowerShell prompt (or as SYSTEM).'
  }
}

# sc.exe with an argument string built only from fixed text and our own
# validated paths. Start-Process passes the string verbatim, which avoids
# PowerShell 5.1's native-argument quoting bugs with embedded quotes.
function Invoke-Sc([string]$Arguments) {
  $p = Start-Process -FilePath $ScExe -ArgumentList $Arguments -Wait -PassThru -NoNewWindow
  if ($p.ExitCode -ne 0) {
    throw "sc.exe $($Arguments.Split(' ')[0]) failed with exit code $($p.ExitCode)"
  }
}

function Set-RestrictedAcl([string]$Path, [bool]$UsersRead) {
  $acl = New-Object Security.AccessControl.DirectorySecurity
  $acl.SetAccessRuleProtection($true, $false)   # no inherited entries
  $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
  $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
  $none    = [Security.AccessControl.PropagationFlags]::None
  $allow   = [Security.AccessControl.AccessControlType]::Allow
  $sids = @(
    @('S-1-5-18',     'FullControl'),   # SYSTEM
    @('S-1-5-32-544', 'FullControl')    # BUILTIN\Administrators
  )
  if ($UsersRead) { $sids += ,@('S-1-5-32-545', 'ReadAndExecute') }  # BUILTIN\Users
  foreach ($s in $sids) {
    $sid = New-Object Security.Principal.SecurityIdentifier($s[0])
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid, $s[1], $inherit, $none, $allow)))
  }
  Set-Acl -Path $Path -AclObject $acl
}

function Test-AgentSupports([string]$Command) {
  # The agent prints its usage (exit 2) when run without arguments.
  $out = Join-Path $env:TEMP "securityiq-usage-$PID.txt"
  Start-Process -FilePath $ExePath -Wait -NoNewWindow -RedirectStandardOutput $out | Out-Null
  $usage = Get-Content -LiteralPath $out -Raw -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath $out -ErrorAction SilentlyContinue
  return ($usage -match "(?m)^\s+$([regex]::Escape($Command))\s")
}

# Runs the agent with fixed arguments, output to the enrol log. Start-Process
# avoids PowerShell 5.1 turning native stderr into terminating errors.
function Invoke-Agent([string[]]$Arguments, [string]$Log) {
  $quoted = $Arguments | ForEach-Object { "`"$_`"" }
  return Start-Process -FilePath $ExePath -ArgumentList $quoted -PassThru -NoNewWindow `
    -RedirectStandardOutput $Log -RedirectStandardError "$Log.err"
}

function Get-EnrolmentToken {
  if ($TokenFile) {
    if (-not (Test-Path -LiteralPath $TokenFile -PathType Leaf)) { throw "Token file not found: $TokenFile" }
    if ((Get-Item -LiteralPath $TokenFile).Length -gt 4096) { throw 'Token file is too large.' }
    return (Get-Content -LiteralPath $TokenFile -Raw).Trim()
  }
  if ($Token) { return $Token.Trim() }
  if ($env:SECURITYIQ_ENROLMENT_SECRET) { return $env:SECURITYIQ_ENROLMENT_SECRET.Trim() }
  return ''
}

function Assert-Signature([string]$Path) {
  $sig = Get-AuthenticodeSignature -LiteralPath $Path
  if ($sig.Status -eq 'NotSigned') {
    if ($RequireSignature -or $ExpectedSigner) { throw "$Path is not Authenticode-signed." }
    Write-Warning "$Path is not Authenticode-signed (allowed for pilot builds; use -RequireSignature for production)."
    return
  }
  if ($sig.Status -ne 'Valid') {
    throw "Authenticode signature of $Path is $($sig.Status): $($sig.StatusMessage)"
  }
  $subject = $sig.SignerCertificate.Subject
  $thumb   = $sig.SignerCertificate.Thumbprint
  if ($ExpectedSigner -and ($thumb -ne $ExpectedSigner) -and ($subject -notlike "*$ExpectedSigner*")) {
    throw "$Path is signed by '$subject' ($thumb), not by '$ExpectedSigner'."
  }
  Write-Host "  signature  valid: $subject"
}

function Unregister-UpdateTask {
  $t = Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue
  if ($t) { Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Confirm:$false }
}

Assert-Admin

# ── Uninstall ────────────────────────────────────────────────────────────────
if ($Uninstall) {
  Unregister-UpdateTask
  if (-not $SkipInstall) {
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($svc) {
      if ($svc.Status -ne 'Stopped') { Stop-Service -Name $ServiceName -Force }
      Invoke-Sc "delete $ServiceName"
    }
    if (Test-Path -LiteralPath $InstallDir) { Remove-Item -LiteralPath $InstallDir -Recurse -Force }
  }
  if ($PurgeState -and (Test-Path -LiteralPath $StateDir)) {
    Remove-Item -LiteralPath $StateDir -Recurse -Force
  }
  Write-Host 'SecurityIQ agent removed.'
  exit 0
}

# ── Validate inputs before touching the machine ─────────────────────────────
if ($Server) {
  if ($Server -notmatch '^https://[A-Za-z0-9.:/_~%-]+$') {
    if (-not ($AllowInsecureHttp -and $Server -match '^http://[A-Za-z0-9.:/_~%-]+$')) {
      throw "Server URL must be https:// and contain only URL characters: $Server"
    }
  }
}
if ($CaFile) {
  if (-not (Test-Path -LiteralPath $CaFile -PathType Leaf)) { throw "CA file not found: $CaFile" }
  if ((Get-Content -LiteralPath $CaFile -Raw) -notmatch '-----BEGIN CERTIFICATE-----') { throw "No PEM certificate in $CaFile" }
}

Write-Host 'SecurityIQ agent installer'
Write-Host "  install to $ExePath"
Write-Host "  state in   $StateDir"

# ── Files and service (skipped when the MSI already did this) ───────────────
if (-not $SkipInstall) {
  if (-not $Binary) {
    $arch = 'amd64'
    if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { $arch = 'arm64' }
    $Binary = Join-Path $PSScriptRoot "..\dist\agent\securityiq-agent-windows-$arch.exe"
  }
  if (-not (Test-Path -LiteralPath $Binary -PathType Leaf)) { throw "Binary not found at $Binary" }
  Assert-Signature $Binary

  $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
  if ($svc -and $svc.Status -ne 'Stopped') {
    Stop-Service -Name $ServiceName -Force
    $svc.WaitForStatus('Stopped', (New-TimeSpan -Seconds 60))
  }

  New-Item -ItemType Directory -Force -Path $InstallDir, (Split-Path $RulesPath) | Out-Null
  Set-RestrictedAcl -Path $InstallDir -UsersRead $true
  Copy-Item -LiteralPath $Binary -Destination $ExePath -Force
  $applyScript = Join-Path $PSScriptRoot '..\packaging\windows\apply-update.ps1'
  if (-not (Test-Path -LiteralPath $applyScript)) { $applyScript = Join-Path $PSScriptRoot 'apply-update.ps1' }
  if (Test-Path -LiteralPath $applyScript) { Copy-Item -LiteralPath $applyScript -Destination (Join-Path $InstallDir 'apply-update.ps1') -Force }
  $rulesSrc = Join-Path $PSScriptRoot '..\agent\securityiq-agent\rules\baseline.json'
  if (-not (Test-Path -LiteralPath $rulesSrc)) { $rulesSrc = Join-Path $PSScriptRoot 'baseline.json' }
  if (Test-Path -LiteralPath $rulesSrc) { Copy-Item -LiteralPath $rulesSrc -Destination $RulesPath -Force }
}
if (-not (Test-Path -LiteralPath $ExePath)) { throw "Agent binary missing at $ExePath" }

# ── State directory: SYSTEM and Administrators only ─────────────────────────
New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
Set-RestrictedAcl -Path $StateDir -UsersRead $false

if ($CaFile) { Copy-Item -LiteralPath $CaFile -Destination $CaPath -Force }
if ($Server -or -not (Test-Path -LiteralPath $ConfigPath)) {
  if (-not $Server) { throw 'First install needs -Server https://...' }
  $cfg = [ordered]@{
    server_url           = $Server
    state_dir            = $StateDir
    rule_bundle_path     = $RulesPath
    insecure_skip_verify = $false
  }
  # UTF-8 without BOM: Go's JSON decoder rejects a BOM.
  [IO.File]::WriteAllText($ConfigPath, ($cfg | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
}

$agentArgs = @('--config', $ConfigPath)
if (Test-Path -LiteralPath $CaPath) { $agentArgs += @('--ca', $CaPath) }

# Service registration. The MSI creates the service itself; here it only gets
# its arguments refreshed (e.g. a CA pin added) and its recovery settings.
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($SkipInstall -and -not $existing) { throw "Service $ServiceName is missing; repair the MSI." }
# Fixed arguments; the only variable parts are our own install paths.
$binPath = "\`"$ExePath\`" serve --config \`"$ConfigPath\`""
if (Test-Path -LiteralPath $CaPath) { $binPath += " --ca \`"$CaPath\`"" }
if ($existing) {
  Invoke-Sc "config $ServiceName binPath= `"$binPath`" start= auto obj= LocalSystem"
} else {
  Invoke-Sc "create $ServiceName binPath= `"$binPath`" start= auto obj= LocalSystem DisplayName= `"SecurityIQ Endpoint Agent`""
}
Invoke-Sc "description $ServiceName `"SecurityIQ endpoint agent: posture, telemetry, response and patching under signed commands.`""
# Restart after 10 s, 30 s, then every 60 s; reset the count after a day.
Invoke-Sc "failure $ServiceName reset= 86400 actions= restart/10000/restart/30000/restart/60000"
# Also apply those actions when the agent exits with an error (not only on crashes).
Invoke-Sc "failureflag $ServiceName 1"

# ── Update task: applies a staged, verified binary (apply-update.ps1) ───────
$applyPs1 = Join-Path $InstallDir 'apply-update.ps1'
if (Test-Path -LiteralPath $applyPs1) {
  Unregister-UpdateTask
  $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
  $action    = New-ScheduledTaskAction -Execute $ps -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$applyPs1`""
  $triggers  = @(
    (New-ScheduledTaskTrigger -AtStartup),
    (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) -RepetitionInterval (New-TimeSpan -Minutes 30) -RepetitionDuration (New-TimeSpan -Days 3650))
  )
  $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
  $settings  = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 20) -MultipleInstances IgnoreNew -StartWhenAvailable
  Register-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Action $action -Trigger $triggers -Principal $principal -Settings $settings | Out-Null
}

# ── Enrol once ───────────────────────────────────────────────────────────────
if (-not (Test-Path -LiteralPath $CredsPath)) {
  $secret = Get-EnrolmentToken
  $Token = $null
  if (-not $secret) {
    Write-Warning 'Installed but NOT enrolled (no token given). The service stays stopped; re-run with -TokenFile.'
    exit 0
  }
  $log = Join-Path $StateDir 'enrol.log'
  $env:SECURITYIQ_ENROLMENT_SECRET = $secret
  try {
    if (Test-AgentSupports 'join') {
      $p = Invoke-Agent -Arguments (@('join') + $agentArgs) -Log $log
      $p.WaitForExit()
      if ($p.ExitCode -ne 0) { throw "enrolment failed (exit $($p.ExitCode)); see $log and $log.err" }
    } else {
      # Interim for agents without `join`: `serve` enrols first; wait for the
      # credentials it writes, then stop it.
      $p = Invoke-Agent -Arguments (@('serve') + $agentArgs) -Log $log
      $deadline = (Get-Date).AddSeconds($EnrolTimeoutSeconds)
      while ((Get-Date) -lt $deadline -and -not (Test-Path -LiteralPath $CredsPath) -and -not $p.HasExited) {
        Start-Sleep -Seconds 1
      }
      if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force; $p.WaitForExit() }
      if (-not (Test-Path -LiteralPath $CredsPath)) { throw "enrolment did not complete within $EnrolTimeoutSeconds s; see $log" }
    }
  } finally {
    Remove-Item Env:\SECURITYIQ_ENROLMENT_SECRET -ErrorAction SilentlyContinue
    $secret = $null
  }
  Write-Host 'device enrolled'
}

# ── Start ────────────────────────────────────────────────────────────────────
try {
  Start-Service -Name $ServiceName
  (Get-Service -Name $ServiceName).WaitForStatus('Running', (New-TimeSpan -Seconds 30))
} catch {
  throw ("The SecurityIQAgent service did not start: $($_.Exception.Message). " +
         'Agent builds without the Windows service entry point (docs/agent/proposals/release-windows-service.md) cannot run as a service.')
}
Write-Host ''
Write-Host 'SecurityIQ agent installed, enrolled and running.'
