# SecurityIQ bitlocker helper (docs/agent/BITLOCKER-RANSOMWARE.md 2.1).
# Embedded in the agent binary, written to the module's state folder and
# kept write-locked while it runs. It takes a mode from a closed set, a
# drive letter and a protector id, each checked by the agent and again
# here; it runs no command it is given. Output: one JSON object. Recovery
# passwords appear only in the output of read-recovery and are never
# written anywhere else.
param(
  [Parameter(Mandatory = $true, Position = 0)][ValidateSet('status', 'read-recovery', 'add-recovery', 'add-tpm', 'delete-protector', 'encrypt')][string]$Mode,
  [Parameter(Position = 1)][ValidatePattern('^[A-Z]:$')][string]$Volume,
  [Parameter(Position = 2)][ValidatePattern('^\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}$')][string]$Protector
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$ns = 'root\CIMV2\Security\MicrosoftVolumeEncryption'
function Get-Vol([string]$letter) {
  $v = Get-CimInstance -Namespace $ns -ClassName Win32_EncryptableVolume -Filter ("DriveLetter='" + $letter + "'")
  if ($null -eq $v) { throw ('no encryptable volume ' + $letter) }
  $v
}
function Assert-Ok($r, [string]$what) {
  if ([uint32]$r.ReturnValue -ne 0) { throw ($what + ' returned 0x' + ('{0:X8}' -f [uint32]$r.ReturnValue)) }
  $r
}
try {
  switch ($Mode) {
    'status' {
      $tpm = $null
      try { $tpm = Get-CimInstance -Namespace 'root\CIMV2\Security\MicrosoftTpm' -ClassName Win32_Tpm -ErrorAction Stop } catch { }
      $t = @{ present = ($null -ne $tpm); ready = $false }
      if ($null -ne $tpm) {
        try {
          $a = (Invoke-CimMethod -InputObject $tpm -MethodName IsActivated).IsActivated
          $e = (Invoke-CimMethod -InputObject $tpm -MethodName IsEnabled).IsEnabled
          $o = (Invoke-CimMethod -InputObject $tpm -MethodName IsOwned).IsOwned
          $t.ready = [bool]($a -and $e -and $o)
        } catch { }
      }
      $vols = @()
      foreach ($v in @(Get-CimInstance -Namespace $ns -ClassName Win32_EncryptableVolume)) {
        if ([string]::IsNullOrEmpty($v.DriveLetter)) { continue }
        $ps = Invoke-CimMethod -InputObject $v -MethodName GetProtectionStatus
        $cs = Invoke-CimMethod -InputObject $v -MethodName GetConversionStatus
        $em = Invoke-CimMethod -InputObject $v -MethodName GetEncryptionMethod
        $kp = Invoke-CimMethod -InputObject $v -MethodName GetKeyProtectors -Arguments @{ KeyProtectorType = [uint32]0 }
        $prots = @()
        foreach ($id in @($kp.VolumeKeyProtectorID)) {
          if ($id) {
            $kt = Invoke-CimMethod -InputObject $v -MethodName GetKeyProtectorType -Arguments @{ VolumeKeyProtectorID = $id }
            $prots += @{ id = [string]$id; type = [int]$kt.KeyProtectorType }
          }
        }
        $vols += @{ letter = [string]$v.DriveLetter; volume_type = [int]$v.VolumeType; protection = [int]$ps.ProtectionStatus;
          conversion = [int]$cs.ConversionStatus; percentage = [int]$cs.EncryptionPercentage; method = [int]$em.EncryptionMethod; protectors = $prots }
      }
      @{ ok = $true; tpm = $t; volumes = $vols } | ConvertTo-Json -Compress -Depth 6
    }
    'read-recovery' {
      $v = Get-Vol $Volume
      $kp = Invoke-CimMethod -InputObject $v -MethodName GetKeyProtectors -Arguments @{ KeyProtectorType = [uint32]3 }
      $out = @()
      foreach ($id in @($kp.VolumeKeyProtectorID)) {
        if ($id) {
          $p = Assert-Ok (Invoke-CimMethod -InputObject $v -MethodName GetKeyProtectorNumericalPassword -Arguments @{ VolumeKeyProtectorID = $id }) 'GetKeyProtectorNumericalPassword'
          $out += @{ id = [string]$id; password = [string]$p.NumericalPassword }
        }
      }
      @{ ok = $true; recovery = $out } | ConvertTo-Json -Compress -Depth 4
    }
    'add-recovery' {
      $v = Get-Vol $Volume
      $r = Assert-Ok (Invoke-CimMethod -InputObject $v -MethodName ProtectKeyWithNumericalPassword) 'ProtectKeyWithNumericalPassword'
      @{ ok = $true; id = [string]$r.VolumeKeyProtectorID } | ConvertTo-Json -Compress
    }
    'add-tpm' {
      $v = Get-Vol $Volume
      $r = Assert-Ok (Invoke-CimMethod -InputObject $v -MethodName ProtectKeyWithTPM) 'ProtectKeyWithTPM'
      @{ ok = $true; id = [string]$r.VolumeKeyProtectorID } | ConvertTo-Json -Compress
    }
    'delete-protector' {
      if ([string]::IsNullOrEmpty($Protector)) { throw 'protector id required' }
      $v = Get-Vol $Volume
      [void](Assert-Ok (Invoke-CimMethod -InputObject $v -MethodName DeleteKeyProtector -Arguments @{ VolumeKeyProtectorID = $Protector }) 'DeleteKeyProtector')
      @{ ok = $true } | ConvertTo-Json -Compress
    }
    'encrypt' {
      $v = Get-Vol $Volume
      [void](Assert-Ok (Invoke-CimMethod -InputObject $v -MethodName Encrypt -Arguments @{ EncryptionMethod = [uint32]7; EncryptionFlags = [uint32]1 }) 'Encrypt')
      @{ ok = $true } | ConvertTo-Json -Compress
    }
  }
  exit 0
} catch {
  @{ error = $_.Exception.Message } | ConvertTo-Json -Compress
  exit 1
}
