# SecurityIQ agent - Windows Update Agent bridge.
#
# FIXED SCRIPT, embedded in the agent binary and written to the patch
# module's private state directory before each run. It is never built from
# strings. Its only inputs are positional arguments, which PowerShell passes
# to -File scripts as literal strings (never evaluated):
#
#   wua.ps1 assess
#   wua.ps1 pending
#   wua.ps1 simulate <UpdateID> [<UpdateID> ...]
#   wua.ps1 install  <UpdateID> [<UpdateID> ...]
#
# Every UpdateID must be a GUID; anything else aborts before WUA is touched.
# Output is one line of JSON on stdout. Exit code 0 on success, 1 on error.

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

function Write-Result($obj) {
    [Console]::Out.Write((ConvertTo-Json -InputObject $obj -Depth 6 -Compress))
}

try {
    if ($args.Count -lt 1) { throw 'usage: wua.ps1 assess|simulate|install [UpdateID ...]' }
    $mode = [string]$args[0]
    if ($mode -ne 'assess' -and $mode -ne 'pending' -and $mode -ne 'simulate' -and $mode -ne 'install') { throw 'unknown mode' }

    $ids = @()
    for ($i = 1; $i -lt $args.Count; $i++) {
        $id = [string]$args[$i]
        if ($id -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') {
            throw 'invalid update id argument'
        }
        $ids += $id.ToLowerInvariant()
    }
    $readOnly = ($mode -eq 'assess' -or $mode -eq 'pending')
    if (-not $readOnly -and $ids.Count -eq 0) { throw 'no update ids' }
    if ($readOnly -and $ids.Count -ne 0) { throw 'this mode takes no ids' }

    if ($mode -eq 'pending') {
        $info = New-Object -ComObject Microsoft.Update.SystemInfo
        Write-Result ([ordered]@{ mode = 'pending'; rebootRequired = [bool]$info.RebootRequired })
        exit 0
    }

    $session = New-Object -ComObject Microsoft.Update.Session
    $session.ClientApplicationID = 'SecurityIQ Agent'
    $searcher = $session.CreateUpdateSearcher()
    $search = $searcher.Search('IsInstalled=0 and IsHidden=0')

    if ($mode -eq 'assess') {
        $list = @()
        foreach ($u in $search.Updates) {
            $classIds = @(); $classNames = @()
            foreach ($c in $u.Categories) {
                if ($c.Type -eq 'UpdateClassification') {
                    $classIds += [string]$c.CategoryID
                    $classNames += [string]$c.Name
                }
            }
            $kbs = @(); foreach ($k in $u.KBArticleIDs) { $kbs += [string]$k }
            $cves = @(); foreach ($c in $u.CveIDs) { $cves += [string]$c }
            $list += [ordered]@{
                UpdateID         = [string]$u.Identity.UpdateID
                Revision         = [int]$u.Identity.RevisionNumber
                Title            = [string]$u.Title
                KB               = $kbs
                CVE              = $cves
                MsrcSeverity     = [string]$u.MsrcSeverity
                ClassificationID = $classIds
                Classification   = $classNames
                RebootBehavior   = [int]$u.InstallationBehavior.RebootBehavior
                MaxDownloadSize  = [int64]$u.MaxDownloadSize
                Type             = [int]$u.Type
                IsDownloaded     = [bool]$u.IsDownloaded
            }
        }
        Write-Result ([ordered]@{ mode = 'assess'; updates = $list })
        exit 0
    }

    $coll = New-Object -ComObject Microsoft.Update.UpdateColl
    $found = @{}
    foreach ($u in $search.Updates) {
        $uid = ([string]$u.Identity.UpdateID).ToLowerInvariant()
        if ($ids -contains $uid) {
            if ($mode -eq 'install' -and -not $u.EulaAccepted) { $u.AcceptEula() }
            [void]$coll.Add($u)
            $found[$uid] = $true
        }
    }
    $missing = @(); foreach ($id in $ids) { if (-not $found.ContainsKey($id)) { $missing += $id } }

    if ($mode -eq 'simulate' -or $coll.Count -eq 0) {
        $res = @(); foreach ($id in $found.Keys) { $res += [ordered]@{ UpdateID = $id; ResultCode = 0; HResult = 0; RebootRequired = $false } }
        Write-Result ([ordered]@{ mode = $mode; results = $res; missing = $missing; rebootRequired = $false })
        exit 0
    }

    $downloader = $session.CreateUpdateDownloader()
    $downloader.Updates = $coll
    [void]$downloader.Download()

    $installer = $session.CreateUpdateInstaller()
    $installer.Updates = $coll
    try { $installer.ForceQuiet = $true } catch { }
    try { $installer.AllowSourcePrompts = $false } catch { }
    $result = $installer.Install()

    $res = @()
    for ($i = 0; $i -lt $coll.Count; $i++) {
        $r = $result.GetUpdateResult($i)
        $res += [ordered]@{
            UpdateID       = ([string]$coll.Item($i).Identity.UpdateID).ToLowerInvariant()
            ResultCode     = [int]$r.ResultCode
            HResult        = [int]$r.HResult
            RebootRequired = [bool]$r.RebootRequired
        }
    }
    Write-Result ([ordered]@{ mode = 'install'; results = $res; missing = $missing; rebootRequired = [bool]$result.RebootRequired })
    exit 0
}
catch {
    Write-Result ([ordered]@{ error = [string]$_.Exception.Message })
    exit 1
}
