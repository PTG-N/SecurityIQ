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
  service itself and then runs this script twice: -PrepareStateOnly right
  after the files are copied (state directory take-over, before the MSI
  stages anything in it), and -SkipInstall for the configuration, ACL,
  enrolment and start steps, so both paths share one implementation.

  State directory (security review SR-06): C:\ProgramData lets any user
  create folders, so a user can create SecurityIQ\ before the agent is
  installed. Before anything is written into it, the directory is kept only
  if every entry in its tree is owned by SYSTEM, Administrators or
  TrustedInstaller, none is a reparse point (link, junction), and no access
  entry lets anyone else write. Otherwise it is renamed aside to
  SecurityIQ.untrusted-<UTC timestamp> (never deleted) and created again.
  The result: owner Administrators, a protected DACL with SYSTEM and
  Administrators full control only (well-known SIDs, never localised
  names), reset on every child.

  CA pin (SR-05): REQUIRED. The agent refuses to start without the control
  plane's CA and never uses the Windows certificate store, so the service
  always runs `serve --config ... --ca C:\ProgramData\SecurityIQ\ca.pem`.
  The CA comes from -CaFile (MSI: CA_FILE), else ca.pem next to the MSI
  (-PackagePath, which the MSI passes) or next to this script or -Binary,
  else the ca.pem a previous install left. With none of these the install
  stops before anything is changed, with a message saying so.

  The token never appears on a command line (SR-10). It is read from
  -TokenFile, from the file the MSI stages in the SYSTEM-only state
  directory (from its Hidden ENROLMENT_TOKEN property), or from
  $env:SECURITYIQ_ENROLMENT_SECRET, and handed to `securityiq-agent.exe join`
  in that child process's environment only (join reads it from nowhere
  else). The staged file is always deleted; a local -TokenFile is deleted
  after a successful enrolment. A local -TokenFile must be owned by SYSTEM
  or Administrators and writable by nobody else. With decision 9 it is a
  fleet token (expiring, device cap, revocable).

.EXAMPLE
  .\install-agent.ps1 -Server https://securityiq.corp.example -CaFile .\securityiq-ca.pem -TokenFile C:\secure\siq.token

.EXAMPLE
  # Test install without an MSI, from a release folder holding the binary:
  .\install-agent.ps1 -Server https://securityiq.corp.example -Binary .\securityiq-agent-windows-amd64.exe -CaFile .\ca.pem -TokenFile .\siq.token

.EXAMPLE
  # In-process from another script, without a file:
  $env:SECURITYIQ_ENROLMENT_SECRET = $t; & .\install-agent.ps1 -Server https://... -CaFile .\ca.pem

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
  [string]$CaFile,
  [string]$Binary,
  [string]$ExpectedSigner,
  [switch]$RequireSignature,
  # The MSI passes [OriginalDatabase]: a ca.pem next to the .msi is used
  # when CA_FILE is empty.
  [string]$PackagePath,
  [switch]$SkipInstall,
  [switch]$Uninstall,
  # Lane agentctl: an uninstall token file or offline code for -Uninstall
  # (not with -SkipInstall: the MSI checks it itself).
  [string]$UninstallTokenFile = '',
  [string]$UninstallCode = '',
  [switch]$PurgeState,
  [switch]$PrepareStateOnly,
  [switch]$RemoveStagedTokenOnly,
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
$IcaclsExe   = Join-Path $env:SystemRoot 'System32\icacls.exe'
# Written by the MSI's StageEnrolmentToken action (Hidden ENROLMENT_TOKEN
# property) into the SYSTEM-only state directory; deleted after use.
$StagedTokenPath = Join-Path $StateDir 'enrol.token'

# Well-known SIDs: never localised account names.
$SidSystem         = 'S-1-5-18'
$SidAdministrators = 'S-1-5-32-544'
$SidTrustedInstaller = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$SidCreatorOwner   = 'S-1-3-0'
$TrustedOwners  = @($SidSystem, $SidAdministrators, $SidTrustedInstaller)
$TrustedWriters = $TrustedOwners + @($SidCreatorOwner)
# Rights that let a principal change an entry: WriteData/AddFile 0x2,
# AppendData/AddSubdirectory 0x4, WriteEA 0x10, DeleteChild 0x40,
# WriteAttributes 0x100, DELETE 0x10000, WRITE_DAC 0x40000,
# WRITE_OWNER 0x80000, GENERIC_ALL 0x10000000, GENERIC_WRITE 0x40000000.
$WriteMask = 0x500D0156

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
  # The agent prints its usage (exit 2) when run without arguments. Read it
  # from the pipe in memory: no temp file a user could pre-create (SR-13).
  $psi = New-Object Diagnostics.ProcessStartInfo
  $psi.FileName = $ExePath
  $psi.UseShellExecute = $false
  $psi.CreateNoWindow = $true
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  $p = [Diagnostics.Process]::Start($psi)
  $errTask = $p.StandardError.ReadToEndAsync()
  $usage = $p.StandardOutput.ReadToEnd()
  if (-not $p.WaitForExit(30000)) { $p.Kill(); throw "$ExePath did not print its usage within 30 s" }
  $usage += $errTask.Result
  return ($usage -match "(?m)^\s+$([regex]::Escape($Command))\s")
}

# ── State directory take-over (SR-06) ───────────────────────────────────────
# Attributes of the entry itself (GetFileAttributes never follows a link or
# junction), or $null if there is no entry. Test-Path would follow a
# junction and call a dangling one "absent".
function Get-EntryAttributes([string]$Path) {
  try { return [IO.File]::GetAttributes($Path) }
  catch [IO.FileNotFoundException] { return $null }
  catch [IO.DirectoryNotFoundException] { return $null }
}

function Get-OwnerSid($Acl) {
  return $Acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
}

# Returns why the tree at $Path cannot be trusted, or $null if it can. Walks
# the tree without following reparse points (any reparse point is itself a
# reason). Quarantined samples (modules\respond\quarantine\q*.bin) keep the
# owner and ACL the agent gave them, so they are exempt.
function Get-UntrustedReason([string]$Path) {
  $attrs = Get-EntryAttributes $Path
  if ($null -eq $attrs) { return 'it vanished while being checked' }
  if ($attrs -band [IO.FileAttributes]::ReparsePoint) { return 'it is a reparse point (symbolic link, junction or mount point)' }
  if (-not ($attrs -band [IO.FileAttributes]::Directory)) { return 'it is not a directory' }
  try { $top = Get-Item -LiteralPath $Path -Force -ErrorAction Stop } catch { return "cannot read it" }
  if (-not $top.PSIsContainer) { return 'it is not a directory' }
  $stack = New-Object Collections.Stack
  $stack.Push($top)
  $count = 0
  while ($stack.Count -gt 0) {
    $item = $stack.Pop()
    $count++
    if ($count -gt 500000) { return 'it holds too many entries to check' }
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
      return "$($item.FullName) is a reparse point (symbolic link, junction or mount point)"
    }
    $rel = $item.FullName.Substring($top.FullName.Length).TrimStart('\')
    $sample = (-not $item.PSIsContainer) -and ($rel -match '^modules\\respond\\quarantine\\q[0-9A-Za-z]+\.bin$')
    if (-not $sample) {
      try { $acl = Get-Acl -LiteralPath $item.FullName } catch { return "cannot read the security descriptor of $($item.FullName)" }
      $owner = Get-OwnerSid $acl
      if ($TrustedOwners -notcontains $owner) { return "$($item.FullName) is owned by $owner" }
      foreach ($r in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($r.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }
        if ($TrustedWriters -contains $r.IdentityReference.Value) { continue }
        if ((([int]$r.FileSystemRights) -band $WriteMask) -ne 0) {
          return "$($item.FullName) grants write access to $($r.IdentityReference.Value)"
        }
      }
    }
    if ($item.PSIsContainer) {
      try { $children = @(Get-ChildItem -LiteralPath $item.FullName -Force -ErrorAction Stop) }
      catch { return "cannot list $($item.FullName)" }
      foreach ($child in $children) { $stack.Push($child) }
    }
  }
  return $null
}

function New-StateDirSecurity {
  $sec = New-Object Security.AccessControl.DirectorySecurity
  $sec.SetAccessRuleProtection($true, $false)
  $sec.SetOwner((New-Object Security.Principal.SecurityIdentifier($SidAdministrators)))
  $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
  foreach ($sid in @($SidSystem, $SidAdministrators)) {
    $id = New-Object Security.Principal.SecurityIdentifier($sid)
    $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($id, 'FullControl', $inherit,
      [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow)))
  }
  return $sec
}

function Invoke-Icacls([string[]]$Arguments) {
  & $IcaclsExe @Arguments | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "icacls $($Arguments -join ' ') failed with exit code $LASTEXITCODE" }
}

# Creates $StateDir, or takes it over: SYSTEM + Administrators only, owner
# Administrators, protected DACL, on every entry. An untrusted directory is
# renamed aside (the user's data stays there for review) and created again.
function Initialize-StateDir {
  for ($attempt = 1; $attempt -le 3; $attempt++) {
    $attrs = Get-EntryAttributes $StateDir
    if ($null -ne $attrs) {
      $reason = Get-UntrustedReason $StateDir
      if ($reason) {
        $aside = '{0}.untrusted-{1:yyyyMMddTHHmmssZ}' -f $StateDir, (Get-Date).ToUniversalTime()
        if ($null -ne (Get-EntryAttributes $aside)) { $aside = "$aside-$PID" }
        # Rename the entry itself: a junction is moved, never followed. Only
        # SYSTEM and Administrators may delete children of ProgramData.
        if ($attrs -band [IO.FileAttributes]::Directory) { [IO.Directory]::Move($StateDir, $aside) } else { [IO.File]::Move($StateDir, $aside) }
        Write-Warning "$StateDir was untrusted ($reason); moved it aside to $aside"
      }
    }
    if ($null -eq (Get-EntryAttributes $StateDir)) {
      # Created with its final DACL and owner in one call where .NET allows
      # it (Windows PowerShell 5.1), so it is never briefly open to Users.
      $create = [IO.Directory].GetMethod('CreateDirectory', [type[]]@([string], [Security.AccessControl.DirectorySecurity]))
      if ($create) {
        [void][IO.Directory]::CreateDirectory($StateDir, (New-StateDirSecurity))
      } else {
        New-Item -ItemType Directory -Path $StateDir | Out-Null
        Set-Acl -LiteralPath $StateDir -AclObject (New-StateDirSecurity)
      }
    }
    # A user may have won a race to re-create it: check again, retry.
    if (-not (Get-UntrustedReason $StateDir)) { break }
    if ($attempt -eq 3) { throw "cannot take over $StateDir; a non-admin keeps re-creating it" }
  }
  Set-StateDirAcl
}

# The state the agent's own start-up check (config.SecureStateDir) accepts:
# the folder and every direct child owned by SYSTEM or Administrators (set to
# Administrators here), and a protected DACL granting write to SYSTEM and
# Administrators only. Run again after this script and `join` have written
# into the folder, because a file an elevated admin creates may be owned by
# that admin's own account, which the agent running as SYSTEM refuses.
function Set-StateDirAcl {
  # Exactly SYSTEM + Administrators on the top folder, protected; then every
  # child back to inherited-only ACLs and owner Administrators. /L: act on
  # links themselves (there are none: checked above).
  Set-Acl -LiteralPath $StateDir -AclObject (New-StateDirSecurity)
  Invoke-Icacls @($StateDir, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', '/Q')
  if (Get-ChildItem -LiteralPath $StateDir -Force | Select-Object -First 1) {
    Invoke-Icacls @((Join-Path $StateDir '*'), '/reset', '/T', '/C', '/L', '/Q')
  }
  Invoke-Icacls @($StateDir, '/setowner', '*S-1-5-32-544', '/T', '/C', '/L', '/Q')

  # Verify rather than trust the commands above.
  $acl = Get-Acl -LiteralPath $StateDir
  $who = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) |
           ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
  if (-not $acl.AreAccessRulesProtected -or (Compare-Object $who @($SidSystem, $SidAdministrators))) {
    throw "state directory ACL is not SYSTEM + Administrators only: $($who -join ', ')"
  }
  $reason = Get-UntrustedReason $StateDir
  if ($reason) { throw "state directory still untrusted after the take-over: $reason" }
}

# Returns the CA PEM to install, '' to keep the installed one, or throws.
function Resolve-CaSource {
  $candidates = @()
  if ($CaFile) {
    $candidates += $CaFile
  } else {
    if ($PackagePath) { $candidates += (Join-Path (Split-Path -Parent $PackagePath) 'ca.pem') }
    if (-not $SkipInstall) {
      $candidates += (Join-Path $PSScriptRoot 'ca.pem')
      if ($Binary) { $candidates += (Join-Path (Split-Path -Parent $Binary) 'ca.pem') }
    }
  }
  foreach ($c in $candidates) {
    if (-not (Test-Path -LiteralPath $c -PathType Leaf)) {
      if ($CaFile) { throw "CA file not found: $CaFile" }
      continue
    }
    if ((Get-Content -LiteralPath $c -Raw) -notmatch '-----BEGIN CERTIFICATE-----') { throw "No PEM certificate in $c" }
    return (Resolve-Path -LiteralPath $c).Path
  }
  if ((Test-Path -LiteralPath $CaPath -PathType Leaf) -and
      ((Get-Content -LiteralPath $CaPath -Raw) -match '-----BEGIN CERTIFICATE-----')) {
    return ''
  }
  throw ('No CA pin: the agent refuses to start without the control plane''s CA certificate (review SR-05), ' +
         'so nothing was changed. Pass -CaFile (MSI: CA_FILE=C:\path\ca.pem), or put ca.pem in the same folder as the MSI.')
}

function Remove-StagedToken {
  if (Test-Path -LiteralPath $StagedTokenPath) {
    Remove-Item -LiteralPath $StagedTokenPath -Force -ErrorAction SilentlyContinue
  }
}

# A local token file must be owned by SYSTEM/Administrators and writable by
# nobody else (it could be swapped); readable by others is a leak: warn.
function Assert-TokenFileAcl([string]$Path) {
  $acl = Get-Acl -LiteralPath $Path
  $owner = Get-OwnerSid $acl
  if ($TrustedOwners -notcontains $owner) { throw "Token file $Path is owned by $owner, not SYSTEM or Administrators." }
  foreach ($r in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
    if ($r.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }
    if ($TrustedWriters -contains $r.IdentityReference.Value) { continue }
    if ((([int]$r.FileSystemRights) -band $WriteMask) -ne 0) {
      throw "Token file $Path is writable by $($r.IdentityReference.Value); give it a SYSTEM/Administrators-only ACL."
    }
    Write-Warning "Token file $Path is readable by $($r.IdentityReference.Value); treat the token as exposed."
  }
}

# Runs the agent with fixed arguments, output to the enrol log. Start-Process
# avoids PowerShell 5.1 turning native stderr into terminating errors.
function Invoke-Agent([string[]]$Arguments, [string]$Log) {
  $quoted = $Arguments | ForEach-Object { "`"$_`"" }
  return Start-Process -FilePath $ExePath -ArgumentList $quoted -PassThru -NoNewWindow `
    -RedirectStandardOutput $Log -RedirectStandardError "$Log.err"
}

function Test-LocalPath([string]$Path) {
  # A drive-letter path on this machine; UNC paths (e.g. a GPO token on
  # SYSVOL) are read but never deleted and their ACL is the share's business.
  return ($Path -match '^[A-Za-z]:\\') -and -not ($Path -match '^\\\\')
}

function Read-TokenFile([string]$Path) {
  $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
  if (-not $item -or $item.PSIsContainer) { throw "Token file not found: $Path" }
  if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Token file $Path is a link; refusing it." }
  if ($item.Length -gt 4096) { throw 'Token file is too large.' }
  return (Get-Content -LiteralPath $Path -Raw).Trim()
}

# Returns @{ Token; File; DeleteAfter } and never puts the token anywhere
# but this process's memory.
function Get-EnrolmentToken {
  if ($TokenFile) {
    $local = Test-LocalPath $TokenFile
    if ($local) { Assert-TokenFileAcl $TokenFile }
    return @{ Token = (Read-TokenFile $TokenFile); File = $TokenFile; DeleteAfter = $local }
  }
  if (Test-Path -LiteralPath $StagedTokenPath -PathType Leaf) {
    return @{ Token = (Read-TokenFile $StagedTokenPath); File = $StagedTokenPath; DeleteAfter = $true }
  }
  if ($env:SECURITYIQ_ENROLMENT_SECRET) {
    return @{ Token = $env:SECURITYIQ_ENROLMENT_SECRET.Trim(); File = $null; DeleteAfter = $false }
  }
  return @{ Token = ''; File = $null; DeleteAfter = $false }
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

# Uninstall never releases a network isolation (DEPLOY-INTERNAL.md section
# 14): a contained device stays contained until the console releases it or
# IT runs scripts\windows\release-isolation-breakglass.ps1. This only warns
# (console, C:\Windows\Logs\SecurityIQ\uninstall.log, Application log event
# 9110) and, when the state folder is purged, keeps the isolation records the
# break-glass script needs to restore the firewall profiles.
$IsolationRecords = @('isolation-intent.json', 'isolation-wfp.json', 'isolation.json')
$SiqLogDir = Join-Path $env:SystemRoot 'Logs\SecurityIQ'

function Get-IsolationEvidence {
  $found = @()
  foreach ($n in $IsolationRecords) {
    $p = Join-Path $StateDir $n
    if (Test-Path -LiteralPath $p -PathType Leaf) { $found += $p }
  }
  $rules = @(Get-NetFirewallRule -DisplayName 'SecurityIQ-Isolation' -ErrorAction SilentlyContinue)
  if ($rules.Count -gt 0) { $found += "$($rules.Count) firewall rule(s) 'SecurityIQ-Isolation'" }
  return ,$found
}

function Write-IsolationWarning([string[]]$Evidence, [string]$Retained) {
  $msg = "SecurityIQ agent removed from $env:COMPUTERNAME while the device is NETWORK-ISOLATED " +
    "($($Evidence -join '; ')). The isolation is left in place on purpose: the persistent WFP filters " +
    "of provider {5E1A3C2B-7D4F-4B8E-9A61-0C2D3E4F5A6B} survive uninstall and reboot. Release it from the " +
    "SecurityIQ console (reinstall the agent keeping state first), or run the break-glass procedure as " +
    "Administrator: release-isolation-breakglass.ps1 -Reason '<ticket> <why>' (DEPLOY-INTERNAL.md section 14)."
  if ($Retained) { $msg += " Isolation records kept in $Retained for that script." }
  Write-Warning $msg
  try {
    if (-not (Test-Path -LiteralPath $SiqLogDir)) {
      New-Item -ItemType Directory -Force -Path $SiqLogDir | Out-Null
      & $IcaclsExe $SiqLogDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    }
    Add-Content -LiteralPath (Join-Path $SiqLogDir 'uninstall.log') -Value ("{0:u} WARNING {1}" -f (Get-Date).ToUniversalTime(), $msg)
  } catch { }
  try {
    $src = 'SecurityIQ Agent Setup'
    if (-not [Diagnostics.EventLog]::SourceExists($src)) { New-EventLog -LogName Application -Source $src }
    Write-EventLog -LogName Application -Source $src -EventId 9110 -EntryType Warning -Message $msg
  } catch { }
}

# Purge: copy the records out of the state folder before it is deleted.
function Save-IsolationRecords {
  $dest = Join-Path $SiqLogDir 'retained-isolation'
  $copied = $false
  foreach ($n in $IsolationRecords) {
    $p = Join-Path $StateDir $n
    if (Test-Path -LiteralPath $p -PathType Leaf) {
      if (-not $copied) {
        New-Item -ItemType Directory -Force -Path $dest | Out-Null
        & $IcaclsExe $SiqLogDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /T | Out-Null
        $copied = $true
      }
      Copy-Item -LiteralPath $p -Destination (Join-Path $dest $n) -Force
    }
  }
  if ($copied) { return $dest }
  return ''
}

Assert-Admin

# ── MSI rollback: drop a staged token ───────────────────────────────────────
if ($RemoveStagedTokenOnly) {
  Remove-StagedToken
  exit 0
}

# ── MSI, right after the files are copied: secure the state directory ───────
if ($PrepareStateOnly) {
  Initialize-StateDir
  Write-Host "state directory $StateDir secured"
  exit 0
}

# ── Uninstall ────────────────────────────────────────────────────────────────
if ($Uninstall) {
  if (-not $SkipInstall) {
    $exe = Join-Path $InstallDir 'securityiq-agent.exe'
    if (Test-Path -LiteralPath $exe) {
      $authArgs = @('authorize-uninstall', '--state', $StateDir)
      if ($UninstallTokenFile) { $authArgs += @('--token-file', $UninstallTokenFile) }
      if ($UninstallCode) { $authArgs += @('--offline-code', $UninstallCode) }
      & $exe @authArgs
      if ($LASTEXITCODE -ne 0) {
        throw 'Uninstall refused: uninstall protection is on. Pass -UninstallTokenFile (a token for this device from the SecurityIQ console) or -UninstallCode (the offline code).'
      }
    }
    $dog = Get-Service -Name 'SecurityIQWatchdog' -ErrorAction SilentlyContinue
    if ($dog) {
      if ($dog.Status -ne 'Stopped') { Stop-Service -Name 'SecurityIQWatchdog' -Force }
      Invoke-Sc 'delete SecurityIQWatchdog'
    }
  }
  Remove-StagedToken
  Unregister-UpdateTask
  if (-not $SkipInstall) {
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($svc) {
      if ($svc.Status -ne 'Stopped') { Stop-Service -Name $ServiceName -Force }
      Invoke-Sc "delete $ServiceName"
    }
    if (Test-Path -LiteralPath $InstallDir) { Remove-Item -LiteralPath $InstallDir -Recurse -Force }
  }
  $attrs = Get-EntryAttributes $StateDir
  $isolation = @()
  if ($null -ne $attrs -and -not ($attrs -band [IO.FileAttributes]::ReparsePoint)) {
    try { $isolation = Get-IsolationEvidence } catch { $isolation = @() }
  }
  if ($isolation.Count -gt 0) {
    $retained = ''
    if ($PurgeState) { try { $retained = Save-IsolationRecords } catch { $retained = '' } }
    Write-IsolationWarning $isolation $retained
  }
  if ($PurgeState -and $null -ne $attrs) {
    if ($attrs -band [IO.FileAttributes]::ReparsePoint) {
      # Delete the link only; Windows PowerShell 5.1's Remove-Item -Recurse
      # would follow a junction and delete its target's contents.
      [IO.Directory]::Delete($StateDir, $false)
    } else {
      Remove-Item -LiteralPath $StateDir -Recurse -Force
    }
  }
  Write-Host 'SecurityIQ agent removed.'
  exit 0
}

# ── Validate inputs before touching the machine ─────────────────────────────
if ($Server) {
  if ($Server -notmatch '^https://[A-Za-z0-9.:/_~%-]+$') {
    throw "Server URL must be https:// (the agent refuses anything else) and contain only URL characters: $Server"
  }
}
# The CA pin is required (SR-05): resolved before anything is changed.
$CaSource = Resolve-CaSource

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

# ── State directory: SYSTEM and Administrators only (SR-06) ─────────────────
# Before anything below writes into it (config.json keeps an existing file's
# ACL, so the take-over has to come first).
Initialize-StateDir

if ($CaSource -and ($CaSource -ne $CaPath)) {
  Copy-Item -LiteralPath $CaSource -Destination $CaPath -Force
  Write-Host "  CA pin     $CaSource"
}
# The take-over may have moved an untrusted folder (and its ca.pem) aside.
if (-not (Test-Path -LiteralPath $CaPath -PathType Leaf)) {
  throw "No CA pin at $CaPath after the state folder take-over; pass -CaFile (MSI: CA_FILE)."
}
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

# The same arguments as the service: the CA pin is always passed.
$agentArgs = @('--config', $ConfigPath, '--ca', $CaPath)

# Service registration. The MSI creates the service itself; here it only gets
# its arguments refreshed (e.g. a CA pin added) and its recovery settings.
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($SkipInstall -and -not $existing) { throw "Service $ServiceName is missing; repair the MSI." }
# Fixed arguments; the only variable parts are our own install paths. The
# same command line as the MSI's ServiceInstall.
$binPath = "\`"$ExePath\`" serve --config \`"$ConfigPath\`" --ca \`"$CaPath\`""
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
if (Test-Path -LiteralPath $CredsPath) {
  Remove-StagedToken
} else {
  try { $tok = Get-EnrolmentToken } catch { Remove-StagedToken; throw }
  $secret = $tok.Token
  if (-not $secret) {
    Remove-StagedToken
    Set-StateDirAcl
    Write-Warning 'Installed but NOT enrolled (no token given). The service stays stopped; re-run with -TokenFile.'
    exit 0
  }
  $log = Join-Path $StateDir 'enrol.log'
  $hasJoin = Test-AgentSupports 'join'
  # Only the enrolment child inherits it; nothing else sees it.
  $env:SECURITYIQ_ENROLMENT_SECRET = $secret
  $enrolled = $false
  try {
    if ($hasJoin) {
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
    $enrolled = $true
  } finally {
    Remove-Item Env:\SECURITYIQ_ENROLMENT_SECRET -ErrorAction SilentlyContinue
    $secret = $null
    $tok.Token = $null
    # The MSI-staged copy never outlives this run; a caller's local file goes
    # once the token is burned (kept after a failure, for a retry).
    Remove-StagedToken
    if ($enrolled -and $tok.DeleteAfter -and $tok.File -and (Test-Path -LiteralPath $tok.File)) {
      Remove-Item -LiteralPath $tok.File -Force -ErrorAction SilentlyContinue
      Write-Host "removed the token file $($tok.File)"
    }
  }
  Write-Host 'device enrolled'
}

# ── Owner and DACL once more, after config.json, ca.pem and `join` wrote ────
# into the folder, so the service (SYSTEM) passes the agent's start-up check.
Set-StateDirAcl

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
