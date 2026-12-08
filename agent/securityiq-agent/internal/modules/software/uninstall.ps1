# SecurityIQ agent - installed software inventory (read-only).
#
# FIXED SCRIPT, embedded in the agent binary and passed to powershell.exe as
# -EncodedCommand. It takes no input. It reads the Uninstall registry keys
# (64-bit, 32-bit/WOW6432Node, and every loaded user hive) and prints one
# line of JSON on stdout.

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$roots = @(
    @{ Path = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'; Scope = 'machine'; Arch = 'x64' },
    @{ Path = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'; Scope = 'machine'; Arch = 'x86' }
)
foreach ($hive in (Get-ChildItem -Path 'Registry::HKEY_USERS' | Where-Object { $_.PSChildName -match '^S-1-5-21-[0-9-]+$' })) {
    $roots += @{ Path = 'Registry::HKEY_USERS\' + $hive.PSChildName + '\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'; Scope = 'user'; Arch = '' }
}

$list = @()
foreach ($r in $roots) {
    foreach ($k in (Get-ItemProperty -Path $r.Path)) {
        if (-not $k.DisplayName) { continue }
        if ($k.SystemComponent -eq 1) { continue }
        if ($k.ParentKeyName) { continue }
        if ($k.ReleaseType -in @('Update', 'Hotfix', 'Security Update')) { continue }
        $list += [ordered]@{
            Name        = [string]$k.DisplayName
            Version     = [string]$k.DisplayVersion
            Publisher   = [string]$k.Publisher
            InstallDate = [string]$k.InstallDate
            Location    = [string]$k.InstallLocation
            Scope       = $r.Scope
            Arch        = $r.Arch
        }
    }
}
[Console]::Out.Write((ConvertTo-Json -InputObject ([ordered]@{ items = $list }) -Depth 4 -Compress))
