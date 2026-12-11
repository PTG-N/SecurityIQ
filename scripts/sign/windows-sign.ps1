<#
.SYNOPSIS
  Authenticode signing for the SecurityIQ agent on a Windows CI runner, with a
  code-signing certificate from the company's internal CA (AD CS).

.DESCRIPTION
  Four actions, one per CI step, so the removal can run with `if: always()`:

    -Action Import   import the PFX from the environment into the runner's
                     CurrentUser\My store (key NOT exportable), plus its CA
                     chain into LocalMachine\Root / LocalMachine\CA so that
                     `signtool verify /pa` can build the chain on the runner.
                     Writes SIGN_THUMBPRINT to $env:GITHUB_ENV and records
                     everything it added in $env:RUNNER_TEMP\siq-sign-state.json.
    -Action Sign     signtool sign /sha1 <thumbprint> /s My /fd SHA256
                     /tr <TimestampUrl> /td SHA256, then verify (below).
                     Timestamping is retried: public TSAs are flaky.
    -Action Verify   signtool verify /pa /v, plus: status Valid, signer is the
                     imported certificate, an RFC 3161 timestamp is present.
    -Action Remove   delete the certificate AND its private key, and every
                     chain certificate Import added. Safe to run when Import
                     never ran or failed halfway.

  Environment (GitHub secrets/variables; never commit them):
    WINDOWS_SIGNING_CERT           base64 of the .pfx (secret)
    WINDOWS_SIGNING_CERT_PASSWORD  its password (secret)
    WINDOWS_SIGNING_CA_CHAIN       optional: PEM bundle of the issuing and
                                   root CA certificates (public; a variable),
                                   for a PFX exported without its chain
    WINDOWS_SIGNING_THUMBPRINT     optional pin: SHA-1 thumbprint(s) the
                                   certificate in the PFX must have; a comma-
                                   separated list is allowed (old + renewed)

  Fail closed: a missing secret, a PFX with no or several private keys, a
  certificate without the Code Signing EKU (1.3.6.1.5.5.7.3.3), an expired
  certificate, a thumbprint that does not match the pin, a chain that does
  not build or a missing timestamp all stop the job. Deciding to SKIP signing
  when the secrets are absent is the workflow's job, not this script's.

  Uses only signtool (Windows SDK on the runner image) and .NET: no
  third-party action or tool (supply-chain approval, CLAUDE.md).

.EXAMPLE
  .\scripts\sign\windows-sign.ps1 -Action Import
  .\scripts\sign\windows-sign.ps1 -Action Sign -Path bin\securityiq-agent-windows-amd64.exe
  .\scripts\sign\windows-sign.ps1 -Action Remove
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][ValidateSet('Import', 'Sign', 'Verify', 'Remove')][string]$Action,
  [string[]]$Path = @(),
  [string]$TimestampUrl = 'http://timestamp.digicert.com',
  [string]$Description = 'SecurityIQ Endpoint Agent'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

$CodeSigningEku = '1.3.6.1.5.5.7.3.3'
$StateFile = Join-Path $(if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { $env:TEMP }) 'siq-sign-state.json'

function Get-SignTool {
  $kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
  $c = Get-ChildItem -Path $kits -Directory -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match '^\d+(\.\d+){3}$' -and (Test-Path (Join-Path $_.FullName 'x64\signtool.exe')) } |
    Sort-Object { [version]$_.Name } | Select-Object -Last 1
  if (-not $c) { throw 'signtool.exe not found (Windows 10/11 SDK)' }
  return (Join-Path $c.FullName 'x64\signtool.exe')
}

function Get-Thumbprint {
  if ($env:SIGN_THUMBPRINT) { return $env:SIGN_THUMBPRINT }
  if (Test-Path -LiteralPath $StateFile) { return (Get-Content -Raw -LiteralPath $StateFile | ConvertFrom-Json).Leaf }
  throw 'no signing certificate imported (run -Action Import first)'
}

function Save-State($state) {
  $state | ConvertTo-Json -Depth 4 | Set-Content -Encoding ascii -LiteralPath $StateFile
}

function Add-ToStore($cert, [string]$name, [string]$location, $state) {
  $store = New-Object Security.Cryptography.X509Certificates.X509Store($name, $location)
  $store.Open('ReadWrite')
  try {
    if (-not $store.Certificates.Find('FindByThumbprint', $cert.Thumbprint, $false).Count) {
      $store.Add($cert)
      $state.Added += @(@{ Store = "$location\$name"; Thumbprint = $cert.Thumbprint })
      Save-State $state
    }
  } finally { $store.Close() }
}

function Import-SigningCert {
  if (-not $env:WINDOWS_SIGNING_CERT) { throw 'WINDOWS_SIGNING_CERT is not set: refusing to sign' }
  if (-not $env:WINDOWS_SIGNING_CERT_PASSWORD) { throw 'WINDOWS_SIGNING_CERT_PASSWORD is not set: refusing to sign' }
  $state = @{ Leaf = $null; Added = @() }
  Save-State $state

  $bytes = [Convert]::FromBase64String(($env:WINDOWS_SIGNING_CERT -replace '\s', ''))
  # UserKeySet + PersistKeySet: the key goes to the runner user's profile,
  # where signtool finds it through CurrentUser\My. No Exportable flag: the
  # persisted key cannot be exported again.
  $flags = [Security.Cryptography.X509Certificates.X509KeyStorageFlags]'UserKeySet, PersistKeySet'
  $all = New-Object Security.Cryptography.X509Certificates.X509Certificate2Collection
  $all.Import($bytes, $env:WINDOWS_SIGNING_CERT_PASSWORD, $flags)
  [Array]::Clear($bytes, 0, $bytes.Length)

  $leaves = @($all | Where-Object { $_.HasPrivateKey })
  if ($leaves.Count -ne 1) { throw "the PFX must hold exactly one private key; it holds $($leaves.Count)" }
  $leaf = $leaves[0]
  # Record it before any check can fail, so Remove deletes the persisted key.
  $state.Leaf = $leaf.Thumbprint
  Save-State $state
  Add-ToStore $leaf 'My' 'CurrentUser' $state

  $ekus = @($leaf.Extensions | Where-Object { $_ -is [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension] } |
    ForEach-Object { $_.EnhancedKeyUsages } | ForEach-Object { $_.Value })
  if ($ekus -notcontains $CodeSigningEku) { throw "certificate $($leaf.Thumbprint) has no Code Signing EKU ($CodeSigningEku)" }
  $now = Get-Date
  if ($leaf.NotBefore -gt $now -or $leaf.NotAfter -lt $now) { throw "certificate $($leaf.Thumbprint) is not valid now ($($leaf.NotBefore) - $($leaf.NotAfter))" }
  if ($env:WINDOWS_SIGNING_THUMBPRINT) {
    # A comma- or semicolon-separated list, so the variable can hold the old
    # and the renewed certificate during a renewal.
    $pins = @(($env:WINDOWS_SIGNING_THUMBPRINT -split '[,;]') | ForEach-Object { ($_ -replace '[\s:]', '').ToUpperInvariant() } | Where-Object { $_ })
    if ($pins -notcontains $leaf.Thumbprint) { throw "certificate thumbprint $($leaf.Thumbprint) is not in WINDOWS_SIGNING_THUMBPRINT" }
  }
  if ($leaf.NotAfter -lt $now.AddDays(30)) {
    Write-Host "::warning::code-signing certificate expires $($leaf.NotAfter.ToString('u')): renew it (see docs/agent/DEPLOY-INTERNAL.md)"
  }

  # Chain: from the PFX, plus WINDOWS_SIGNING_CA_CHAIN (PEM bundle).
  $chain = @($all | Where-Object { -not $_.HasPrivateKey })
  if ($env:WINDOWS_SIGNING_CA_CHAIN) {
    foreach ($m in [regex]::Matches($env:WINDOWS_SIGNING_CA_CHAIN, '-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----')) {
      $chain += New-Object Security.Cryptography.X509Certificates.X509Certificate2(,[Convert]::FromBase64String(($m.Groups[1].Value -replace '\s', '')))
    }
  }
  foreach ($c in $chain) {
    # Machine stores: adding to CurrentUser\Root would pop a confirmation
    # dialog that a headless runner cannot answer.
    if ($c.Subject -eq $c.Issuer) { Add-ToStore $c 'Root' 'LocalMachine' $state }
    else { Add-ToStore $c 'CA' 'LocalMachine' $state }
  }

  $ch = New-Object Security.Cryptography.X509Certificates.X509Chain
  $ch.ChainPolicy.RevocationMode = 'NoCheck'   # the internal CA's CRL is not reachable from GitHub
  $ch.ChainPolicy.ApplicationPolicy.Add((New-Object Security.Cryptography.Oid($CodeSigningEku))) | Out-Null
  if (-not $ch.Build($leaf)) {
    $why = ($ch.ChainStatus | ForEach-Object { $_.StatusInformation.Trim() }) -join '; '
    throw "the code-signing chain does not build on the runner ($why). Export the PFX with 'Include all certificates in the certification path', or set WINDOWS_SIGNING_CA_CHAIN to the issuing + root CA PEMs."
  }

  Write-Host "imported code-signing certificate $($leaf.Subject), thumbprint $($leaf.Thumbprint), valid to $($leaf.NotAfter.ToString('u'))"
  if ($env:GITHUB_ENV) { "SIGN_THUMBPRINT=$($leaf.Thumbprint)" | Out-File -Append -Encoding utf8 $env:GITHUB_ENV }
}

function Test-Signed([string]$file, [string]$thumb, [string]$signtool) {
  & $signtool verify /pa /v $file
  if ($LASTEXITCODE -ne 0) { throw "signtool verify /pa failed for $file" }
  $sig = Get-AuthenticodeSignature -LiteralPath $file
  if ($sig.Status -ne 'Valid') { throw "$file signature status is $($sig.Status)" }
  if ($sig.SignerCertificate.Thumbprint -ne $thumb) { throw "$file is signed by $($sig.SignerCertificate.Thumbprint), not $thumb" }
  if (-not $sig.TimeStamperCertificate) { throw "$file has no timestamp" }
  Write-Host "verified $file (signer $thumb, timestamp by $($sig.TimeStamperCertificate.Subject))"
}

function Invoke-Sign {
  if (-not $Path) { throw '-Path is required' }
  if ($TimestampUrl -notmatch '^https?://[A-Za-z0-9.-]+(:\d+)?(/[A-Za-z0-9._~/-]*)?$') { throw "bad timestamp URL: $TimestampUrl" }
  $signtool = Get-SignTool
  $thumb = Get-Thumbprint
  foreach ($p in $Path) {
    foreach ($f in @(Get-Item -Path $p)) {
      $ok = $false
      for ($i = 1; $i -le 3 -and -not $ok; $i++) {
        & $signtool sign /sha1 $thumb /s My /fd SHA256 /tr $TimestampUrl /td SHA256 /d $Description $f.FullName
        if ($LASTEXITCODE -eq 0) { $ok = $true } else { Write-Host "signtool sign attempt $i failed for $($f.Name)"; Start-Sleep -Seconds (10 * $i) }
      }
      if (-not $ok) { throw "signtool sign failed for $($f.FullName) (timestamp server $TimestampUrl)" }
      Test-Signed $f.FullName $thumb $signtool
    }
  }
}

function Invoke-Verify {
  if (-not $Path) { throw '-Path is required' }
  $signtool = Get-SignTool
  $thumb = Get-Thumbprint
  foreach ($p in $Path) { foreach ($f in @(Get-Item -Path $p)) { Test-Signed $f.FullName $thumb $signtool } }
}

function Remove-SigningCert {
  if (-not (Test-Path -LiteralPath $StateFile)) { Write-Host 'nothing to remove'; return }
  $state = Get-Content -Raw -LiteralPath $StateFile | ConvertFrom-Json
  $failed = $false
  if ($state.Leaf) {
    $item = "Cert:\CurrentUser\My\$($state.Leaf)"
    try {
      if (Test-Path $item) { Remove-Item $item -DeleteKey }
      Write-Host "removed signing certificate and key $($state.Leaf)"
    } catch { Write-Host "::error::could not remove signing certificate $($state.Leaf): $_"; $failed = $true }
  }
  foreach ($a in @($state.Added)) {
    if (-not $a -or $a.Store -eq 'CurrentUser\My') { continue }
    $item = "Cert:\$($a.Store)\$($a.Thumbprint)"
    try { if (Test-Path $item) { Remove-Item $item } } catch { Write-Host "::warning::could not remove $item : $_" }
  }
  Remove-Item -LiteralPath $StateFile -Force
  if ($failed) { throw 'signing key removal failed' }
}

switch ($Action) {
  'Import' { Import-SigningCert }
  'Sign'   { Invoke-Sign }
  'Verify' { Invoke-Verify }
  'Remove' { Remove-SigningCert }
}
