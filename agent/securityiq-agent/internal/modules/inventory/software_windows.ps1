# SecurityIQ agent - software inventory for CVE matching (read-only).
#
# FIXED SCRIPT, embedded in the agent binary (inventory module) and passed to
# powershell.exe as -EncodedCommand. It takes no input. It reads:
#   - HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion: product, build, UBR
#   - the Uninstall keys (64-bit, WOW6432Node, every loaded user hive), with
#     the key name (the MSI ProductCode for Windows Installer products)
#   - Win32_QuickFixEngineering (installed KBs)
# and prints one line of JSON on stdout.

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$cv = Get-ItemProperty -Path 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$os = [ordered]@{
    product_name      = [string]$cv.ProductName
    display_version   = [string]$cv.DisplayVersion
    release_id        = [string]$cv.ReleaseId
    build             = [string]$cv.CurrentBuildNumber
    ubr               = [int]$cv.UBR
    edition           = [string]$cv.EditionID
    installation_type = [string]$cv.InstallationType
    arch              = [string]$env:PROCESSOR_ARCHITECTURE
}

$roots = @(
    @{ Path = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'; Scope = 'machine'; Arch = 'x64' },
    @{ Path = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'; Scope = 'machine'; Arch = 'x86' }
)
foreach ($hive in (Get-ChildItem -Path 'Registry::HKEY_USERS' | Where-Object { $_.PSChildName -match '^S-1-5-21-[0-9-]+$' })) {
    $roots += @{ Path = 'Registry::HKEY_USERS\' + $hive.PSChildName + '\Software\Microsoft\Windows\CurrentVersion\Uninstall'; Scope = 'user'; Arch = '' }
}

$apps = @()
foreach ($r in $roots) {
    foreach ($key in (Get-ChildItem -Path $r.Path)) {
        $k = Get-ItemProperty -Path $key.PSPath
        if (-not $k.DisplayName) { continue }
        if ($k.ParentKeyName) { continue }
        if ($k.ReleaseType -in @('Update', 'Hotfix', 'Security Update')) { continue }
        $apps += [ordered]@{
            name         = [string]$k.DisplayName
            version      = [string]$k.DisplayVersion
            publisher    = [string]$k.Publisher
            key          = [string]$key.PSChildName
            msi          = [int]$k.WindowsInstaller
            install_date = [string]$k.InstallDate
            scope        = $r.Scope
            arch         = $r.Arch
        }
    }
}

$kbs = @()
foreach ($h in (Get-CimInstance -ClassName Win32_QuickFixEngineering)) {
    $on = ''
    if ($h.InstalledOn) { try { $on = ([datetime]$h.InstalledOn).ToString('yyyy-MM-dd') } catch { $on = '' } }
    $kbs += [ordered]@{ id = [string]$h.HotFixID; installed_on = $on }
}

[Console]::Out.Write((ConvertTo-Json -InputObject ([ordered]@{ os = $os; apps = $apps; kbs = $kbs }) -Depth 4 -Compress))
