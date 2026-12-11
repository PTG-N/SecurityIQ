<#
.SYNOPSIS
  CI test for the signer-continuity rule in packaging\windows\apply-update.ps1
  (Windows runner, elevated; the runner is thrown away afterwards).

.DESCRIPTION
  Creates two throwaway CAs, trusts them on the runner, issues code-signing
  leaves and signs copies of a small executable:
    installed  leaf A  CN=SecurityIQ CI Publisher, CA 1
    renewed    leaf B  same subject, CA 1                  -> accepted
    same       leaf A                                       -> accepted
    other subj leaf C  CN=Someone Else, CA 1               -> refused
    other CA   leaf D  same subject, CA 2                  -> refused,
                       then accepted once CA 2 is in the AllowedUpdateIssuers policy value
    unsigned                                                -> refused
  The functions are loaded from apply-update.ps1 itself (AST), so the test
  checks the shipped code. Everything it added is removed at the end.
#>
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$applyUpdate = Join-Path $PSScriptRoot '..\..\packaging\windows\apply-update.ps1'
$tokens = $null; $errs = $null
$ast = [Management.Automation.Language.Parser]::ParseFile((Resolve-Path $applyUpdate).Path, [ref]$tokens, [ref]$errs)
if ($errs) { throw "apply-update.ps1 does not parse: $($errs[0].Message)" }
$CodeSigningEku = '1.3.6.1.5.5.7.3.3'
$PolicyKey = 'HKLM:\SOFTWARE\Policies\SecurityIQ\Agent'
foreach ($name in @('Get-IssuerThumbprint', 'Get-AllowedIssuers', 'Test-SignerContinuity')) {
  $fn = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
  if (-not $fn) { throw "apply-update.ps1 has no function $name" }
  . ([ScriptBlock]::Create($fn.Extent.Text))
}

$work = Join-Path $env:RUNNER_TEMP ('signer-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$added = New-Object System.Collections.ArrayList
$policyCreated = $false

# The CA's EKU must allow code signing, or Windows rejects the leaf's chain
# for this usage (New-SelfSignedCertificate's default is client+server auth).
function New-Ca([string]$Cn) {
  $c = New-SelfSignedCertificate -Subject "CN=$Cn" -CertStoreLocation Cert:\CurrentUser\My -KeyUsage CertSign, CRLSign, DigitalSignature `
    -Type Custom `
    -TextExtension @('2.5.29.19={critical}{text}ca=1&pathlength=0', '2.5.29.37={text}1.3.6.1.5.5.7.3.3') -NotAfter (Get-Date).AddDays(2)
  [void]$added.Add("Cert:\CurrentUser\My\$($c.Thumbprint)")
  $root = New-Object Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine')
  $root.Open('ReadWrite'); $root.Add($c); $root.Close()
  [void]$added.Add("Cert:\LocalMachine\Root\$($c.Thumbprint)")
  return $c
}
function New-Leaf($Ca, [string]$Cn) {
  $c = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=$Cn" -Signer $Ca -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddDays(1)
  [void]$added.Add("Cert:\CurrentUser\My\$($c.Thumbprint)")
  return $c
}
$script:BaseExe = Join-Path $work 'base.exe'
Add-Type -TypeDefinition 'public static class SiqSignerTest { public static void Main() { } }' -OutputAssembly $script:BaseExe -OutputType ConsoleApplication

function New-Signed([string]$Name, $Leaf) {
  $f = Join-Path $work "$Name.exe"
  # A tiny exe of our own: a copy of a Windows binary would still verify
  # through its Microsoft catalog signature, whatever we embed.
  Copy-Item $script:BaseExe $f
  if ($null -ne $Leaf) {
    $r = Set-AuthenticodeSignature -FilePath $f -Certificate $Leaf -HashAlgorithm SHA256
    if ($r.Status -ne 'Valid') { throw "signing $Name failed: $($r.Status) $($r.StatusMessage)" }
  }
  $sig = Get-AuthenticodeSignature -LiteralPath $f
  $who = if ($sig.SignerCertificate) { "$($sig.SignerCertificate.Subject) $($sig.SignerCertificate.Thumbprint)" } else { '-' }
  Write-Host "      $Name.exe: $($sig.Status), signer $who"
  return $sig
}
function Assert([bool]$Cond, [string]$What) {
  if (-not $Cond) { throw "FAIL: $What" }
  Write-Host "ok    $What"
}

try {
  $ca1 = New-Ca 'SecurityIQ CI Issuing CA 1'
  $ca2 = New-Ca 'SecurityIQ CI Issuing CA 2'
  $a = New-Leaf $ca1 'SecurityIQ CI Publisher'
  $b = New-Leaf $ca1 'SecurityIQ CI Publisher'
  $c = New-Leaf $ca1 'Someone Else'
  $d = New-Leaf $ca2 'SecurityIQ CI Publisher'
  $installed = New-Signed 'installed' $a
  Assert ($installed.Status -eq 'Valid') 'installed binary signature is Valid'

  Assert ($null -eq (Test-SignerContinuity $installed (New-Signed 'same' $a))) 'same certificate: accepted'
  Assert ($null -eq (Test-SignerContinuity $installed (New-Signed 'renewed' $b))) 'renewed leaf, same subject and issuing CA: accepted'
  $why = Test-SignerContinuity $installed (New-Signed 'othersubject' $c)
  Assert ($null -ne $why) "other subject, same CA: refused ($why)"
  $otherCa = New-Signed 'otherca' $d
  $why = Test-SignerContinuity $installed $otherCa
  Assert ($null -ne $why) "same subject, other issuing CA: refused ($why)"
  $unsigned = New-Signed 'unsigned' $null
  Assert ($unsigned.Status -eq 'NotSigned') "test file is unsigned ($($unsigned.Status))"
  $why = Test-SignerContinuity $installed $unsigned
  Assert ($null -ne $why) "unsigned staged binary: refused ($why)"

  if (-not (Test-Path $PolicyKey)) { New-Item -Path $PolicyKey -Force | Out-Null; $policyCreated = $true }
  New-ItemProperty -Path $PolicyKey -Name 'AllowedUpdateIssuers' -PropertyType MultiString -Value @($ca2.Thumbprint.ToLowerInvariant()) -Force | Out-Null
  Assert ($null -eq (Test-SignerContinuity $installed $otherCa)) 'same subject, issuing CA listed in AllowedUpdateIssuers: accepted'
  Write-Host 'signer continuity tests passed'
} catch {
  Write-Host "ERROR: $($_.Exception.Message)"
  Write-Host $_.ScriptStackTrace
  throw
} finally {
  if (Test-Path $PolicyKey) {
    Remove-ItemProperty -Path $PolicyKey -Name 'AllowedUpdateIssuers' -ErrorAction SilentlyContinue
    if ($policyCreated) { Remove-Item -Path $PolicyKey -Recurse -Force -ErrorAction SilentlyContinue }
  }
  foreach ($p in $added) {
    # Root-store copies have no key: -DeleteKey throws there, so fall back.
    try { Remove-Item -LiteralPath $p -DeleteKey -ErrorAction Stop } catch { try { Remove-Item -LiteralPath $p -ErrorAction Stop } catch { } }
  }
  Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
