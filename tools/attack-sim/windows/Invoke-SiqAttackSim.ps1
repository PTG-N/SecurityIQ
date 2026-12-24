<#
.SYNOPSIS
    SecurityIQ attack simulation on a DISPOSABLE Windows machine
    (docs/agent/DETECTION-CONTENT.md 7; SME section 15, EDR-02).

.DESCRIPTION
    Builds the agent and the test control plane (devcp) from this checkout,
    enrols the agent, installs a detection rule set with every Windows
    library rule active, runs safe ATT&CK-mapped emulations, cleans up, and
    checks that each scenario's expected rules raised a detection at the
    control plane within 120 seconds. Writes attack-sim.json and the
    detection rate per technique (and the GitHub step summary when set).

    The emulations are hard-coded below; scenarios.json only names them.
    None does harm: a Run key pointing at notepad.exe, an encoded
    Write-Output, certutil against a local file:// URL, a scheduled task and
    a service for "cmd /c exit" that are deleted, a throwaway local user that
    is deleted, a MiniDump of a ping.exe the script started (never LSASS),
    copies of cmd.exe or PowerShell under C:\siq-sim with tell-tale names.
    It uses no external attack framework and downloads nothing.

    Refuses to run unless SIQ_DISPOSABLE_MACHINE=1 and the window is
    elevated. Exit code 1 when a required scenario was not detected.

.PARAMETER RunRoot
    Parent folder for the run. Default C:\siq-sim-run.
#>
[CmdletBinding()]
param([string]$RunRoot = 'C:\siq-sim-run', [int]$WaitSeconds = 120)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Say([string]$text) { Write-Host ('[' + (Get-Date -Format 'HH:mm:ss') + '] ' + $text) }

function Invoke-Native([string]$Exe, [string[]]$Arguments) {
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $lines = & $Exe @Arguments 2>&1 | ForEach-Object { $_.ToString() }
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $old }
    return New-Object PSObject -Property @{ Code = $code; Output = (@($lines) -join "`r`n") }
}

function Get-FreePort {
    $l = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $l.Start(); $port = ([System.Net.IPEndPoint]$l.LocalEndpoint).Port; $l.Stop()
    return $port
}

if ($env:SIQ_DISPOSABLE_MACHINE -ne '1') {
    Write-Host 'Attack simulation runs only on disposable machines: set SIQ_DISPOSABLE_MACHINE=1.' -ForegroundColor Red
    exit 2
}
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'Run this from an elevated window.' -ForegroundColor Red
    exit 2
}

$here = $PSScriptRoot
$repoRoot = (Resolve-Path (Join-Path $here '..\..\..')).Path
$moduleRoot = Join-Path $repoRoot 'agent\securityiq-agent'
$scenarios = (Get-Content -Raw -Path (Join-Path $here '..\scenarios.json') | ConvertFrom-Json).windows
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$run = Join-Path $RunRoot $stamp
$bin = Join-Path $run 'bin'
$private = Join-Path $run 'private'
$out = Join-Path $run 'send-back'
$cpDir = Join-Path $private 'devcp-state'
$agentState = Join-Path $private 'agent-state'
$sim = 'C:\siq-sim'
foreach ($d in @($bin, $private, $out, $sim)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
$agentExe = Join-Path $bin 'securityiq-agent.exe'
$devcpExe = Join-Path $bin 'devcp.exe'
$st = @{ Devcp = $null; Agent = $null; Failure = ''; Results = New-Object System.Collections.ArrayList }

function Get-DevcpStatus {
    $r = Invoke-Native $devcpExe @('status', '-json', '-dir', $cpDir)
    if ($r.Code -ne 0) { return $null }
    try { return ($r.Output | ConvertFrom-Json) } catch { return $null }
}

# Start a program with an exact command line and wait for it (at most 60 s).
function Run([string]$Exe, [string]$ArgLine) {
    $p = Start-Process -FilePath $Exe -ArgumentList $ArgLine -WindowStyle Hidden -PassThru
    if (-not $p.WaitForExit(60000)) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
}

# RFC 3339 with nanoseconds -> DateTime (UTC); .NET reads at most 7 fraction digits.
function ToUtc([string]$t) { return [DateTime]::Parse(($t -replace '(\.\d{7})\d+', '$1'), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal) }

function Encode([string]$s) { return [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($s)) }

$ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$sys = Join-Path $env:SystemRoot 'System32'

# The emulations. Each returns $true when it ran, $false when the platform lacks the tool (skipped).
function Invoke-Step([string]$step) {
    switch ($step) {
        'enc_powershell' { Run $ps ('-NoProfile -EncodedCommand ' + (Encode "Write-Output 'siq-sim'")) }
        'hidden_bypass' { Run $ps '-NoProfile -w hidden -ep bypass -Command Write-Output siq-sim' }
        'cradle_string' { Run $ps "-NoProfile -Command if (`$false) { IEX (New-Object Net.WebClient).DownloadString('http://127.0.0.1:9/x') }" }
        'amsi_string' { Run $ps "-NoProfile -Command `$s='AmsiUtils'; Write-Output `$s" }
        'office_chain' {
            Copy-Item $ps (Join-Path $sim 'WINWORD.EXE') -Force
            Run (Join-Path $sim 'WINWORD.EXE') '-NoProfile -Command cmd.exe /c exit'
        }
        'webshell_chain' {
            Copy-Item $ps (Join-Path $sim 'w3wp.exe') -Force
            Run (Join-Path $sim 'w3wp.exe') '-NoProfile -Command cmd.exe /c whoami'
        }
        'mshta_inline' { Run (Join-Path $sys 'mshta.exe') 'vbscript:close' }
        'certutil_local' {
            Set-Content -Path (Join-Path $sim 'source.txt') -Value 'siq-sim' -Encoding ASCII
            Run (Join-Path $sys 'certutil.exe') '-urlcache -f file:///C:/siq-sim/source.txt C:\siq-sim\copy.txt'
        }
        'certutil_decode' {
            Set-Content -Path (Join-Path $sim 'source.txt') -Value 'siq-sim' -Encoding ASCII
            Run (Join-Path $sys 'certutil.exe') '-f -encode C:\siq-sim\source.txt C:\siq-sim\source.b64'
            Run (Join-Path $sys 'certutil.exe') '-f -decode C:\siq-sim\source.b64 C:\siq-sim\decoded.txt'
        }
        'runkey' {
            Run (Join-Path $sys 'reg.exe') 'add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v SiqSim /t REG_SZ /d C:\Windows\System32\notepad.exe /f'
            Run (Join-Path $sys 'reg.exe') 'delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v SiqSim /f'
        }
        'schtask' {
            Run (Join-Path $sys 'schtasks.exe') '/create /tn SiqSimTask /tr "cmd.exe /c exit" /sc once /st 23:59 /f'
            Run (Join-Path $sys 'schtasks.exe') '/delete /tn SiqSimTask /f'
        }
        'svc_create' {
            Run (Join-Path $sys 'sc.exe') 'create SiqSimSvc binPath= "C:\Windows\System32\cmd.exe /c exit" start= demand'
            Run (Join-Path $sys 'sc.exe') 'delete SiqSimSvc'
        }
        'local_admin' {
            $pw = 'Siq!' + ([guid]::NewGuid().ToString('N').Substring(0, 16)) + 'aA1'
            Run (Join-Path $sys 'net.exe') "user siqsim $pw /add"
            Run (Join-Path $sys 'net.exe') 'localgroup Administrators siqsim /add'
            Run (Join-Path $sys 'net.exe') 'user siqsim /delete'
        }
        'eventlog_clear' {
            try { New-EventLog -LogName SiqSimLog -Source SiqSimSrc -ErrorAction Stop } catch { }
            Run (Join-Path $sys 'wevtutil.exe') 'cl SiqSimLog'
            try { Remove-EventLog -LogName SiqSimLog -ErrorAction Stop } catch { }
        }
        'defender_exclusion' { Run $ps '-NoProfile -Command Add-MpPreference -ExclusionPath C:\siq-sim\nonexistent-siq; Remove-MpPreference -ExclusionPath C:\siq-sim\nonexistent-siq' }
        'shadow_delete_pattern' { Run (Join-Path $sys 'vssadmin.exe') 'delete shadows /for=Z: /quiet' }
        'masquerade' {
            Copy-Item (Join-Path $sys 'cmd.exe') (Join-Path $sim 'svchost.exe') -Force
            Run (Join-Path $sim 'svchost.exe') '/c exit'
        }
        'comsvcs_pattern' {
            $target = Start-Process -FilePath (Join-Path $sys 'PING.EXE') -ArgumentList '-n 30 127.0.0.1' -WindowStyle Hidden -PassThru
            Start-Sleep -Milliseconds 500
            Run (Join-Path $sys 'rundll32.exe') ("C:\Windows\System32\comsvcs.dll, MiniDump " + $target.Id + ' C:\siq-sim\ping.dmp full')
            Stop-Process -Id $target.Id -Force -ErrorAction SilentlyContinue
            Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $sim 'ping.dmp')
        }
        'discovery' {
            foreach ($a in @(@('whoami.exe', '/all'), @('ipconfig.exe', '/all'), @('hostname.exe', ''), @('tasklist.exe', ''), @('systeminfo.exe', ''))) {
                if ($a[1] -eq '') { $p = Start-Process -FilePath (Join-Path $sys $a[0]) -WindowStyle Hidden -PassThru } else { $p = Start-Process -FilePath (Join-Path $sys $a[0]) -ArgumentList $a[1] -WindowStyle Hidden -PassThru }
                [void]$p.WaitForExit(60000)
            }
        }
        'psexesvc_name' {
            Copy-Item (Join-Path $sys 'cmd.exe') (Join-Path $sim 'PSEXESVC.exe') -Force
            Run (Join-Path $sim 'PSEXESVC.exe') '/c exit'
        }
        'wmic_create' {
            $wmic = Join-Path $sys 'wbem\WMIC.exe'
            if (-not (Test-Path $wmic)) { return $false }
            Run $wmic 'process call create "cmd.exe /c exit"'
        }
        'startup_file' {
            $f = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup\siq-sim.txt'
            Set-Content -Path $f -Value 'siq-sim' -Encoding ASCII
            Start-Sleep -Seconds 2
            Remove-Item -Force -ErrorAction SilentlyContinue $f
        }
        'ransom_note' {
            foreach ($d in @('a', 'b', 'c')) {
                New-Item -ItemType Directory -Force -Path (Join-Path $sim $d) | Out-Null
                Set-Content -Path (Join-Path $sim "$d\HOW_TO_DECRYPT.txt") -Value 'siq-sim test note' -Encoding ASCII
            }
        }
        'long_dns' { try { [void][System.Net.Dns]::GetHostAddresses(('x9k2q7m4z8' * 6) + '.siq-sim.invalid') } catch { } }
        default { throw "unknown step $step" }
    }
    return $true
}

# Detection events at the control plane: engine=sdr, rule, occurred_at.
function Get-Detections {
    $f = Join-Path $cpDir 'events.jsonl'
    $list = New-Object System.Collections.ArrayList
    if (-not (Test-Path $f)) { return $list }
    # devcp keeps the file open for appending: read it with ReadWrite sharing.
    $fs = New-Object IO.FileStream($f, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    try { $reader = New-Object IO.StreamReader($fs); $all = $reader.ReadToEnd() } finally { $fs.Dispose() }
    foreach ($line in ($all -split "`n")) {
        if ($line -notmatch '"event_type":"detection"') { continue }
        try { $e = $line | ConvertFrom-Json } catch { continue }
        if ($null -eq $e.raw_event -or $e.raw_event.engine -ne 'sdr') { continue }
        [void]$list.Add($e)
    }
    return $list
}

$exitCode = 1
try {
    $go = (Get-Command go -CommandType Application | Select-Object -First 1).Path
    $node = Get-Command node -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $node) { throw 'node is required to build the rule set (tools/attack-sim/build-ruleset.mjs)' }
    Say 'Building the agent and devcp ...'
    $env:CGO_ENABLED = '0'
    Push-Location $moduleRoot
    try {
        $b1 = Invoke-Native $go @('build', '-buildvcs=false', '-o', $agentExe, '.\cmd\agent'); if ($b1.Code -ne 0) { throw "agent build failed: $($b1.Output)" }
        $b2 = Invoke-Native $go @('build', '-buildvcs=false', '-o', $devcpExe, '.\cmd\devcp'); if ($b2.Code -ne 0) { throw "devcp build failed: $($b2.Output)" }
    } finally { Pop-Location }
    Copy-Item -Recurse -Force (Join-Path $moduleRoot 'rules') (Join-Path $bin 'rules')

    $agentPort = Get-FreePort; $adminPort = Get-FreePort
    while ($adminPort -eq $agentPort) { $adminPort = Get-FreePort }
    $st.Devcp = Start-Process -FilePath $devcpExe -WorkingDirectory $private -WindowStyle Hidden -PassThru `
        -ArgumentList @('serve', '-dir', ('"' + $cpDir + '"'), '-addr', "127.0.0.1:$agentPort", '-admin-addr', "127.0.0.1:$adminPort") `
        -RedirectStandardOutput (Join-Path $out 'devcp.log') -RedirectStandardError (Join-Path $out 'devcp.err.log')
    $status = $null; $deadline = (Get-Date).AddSeconds(60)
    while ($null -eq $status) {
        if ($st.Devcp.HasExited) { throw 'devcp stopped at start; see devcp.log' }
        if ((Get-Date) -gt $deadline) { throw 'devcp did not answer within 60 s' }
        Start-Sleep -Milliseconds 500; $status = Get-DevcpStatus
    }
    Say "devcp is up: $($status.agent_url)"
    $env:SECURITYIQ_ENROLMENT_SECRET = $status.enrolment_token
    try {
        $st.Agent = Start-Process -FilePath $agentExe -WorkingDirectory $bin -WindowStyle Hidden -PassThru `
            -ArgumentList @('serve', '--server', $status.agent_url, '--ca', ('"' + $status.ca_path + '"'), '--state', ('"' + $agentState + '"'),
                '--rules', ('"' + (Join-Path $bin 'rules\baseline.json') + '"')) `
            -RedirectStandardOutput (Join-Path $out 'agent.out.log') -RedirectStandardError (Join-Path $out 'agent.log')
    } finally { Remove-Item Env:\SECURITYIQ_ENROLMENT_SECRET -ErrorAction SilentlyContinue }
    $deadline = (Get-Date).AddSeconds(120); $device = $null
    while ($null -eq $device) {
        if ($st.Agent.HasExited) { throw 'the agent stopped at start; see agent.log' }
        if ((Get-Date) -gt $deadline) { throw 'the agent did not enrol within 2 minutes' }
        Start-Sleep -Seconds 2
        $s = Get-DevcpStatus
        if ($null -ne $s -and @($s.devices).Count -gt 0 -and @($s.devices[0].modules.PSObject.Properties).Count -gt 0) { $device = $s.devices[0] }
    }
    Say "Agent enrolled as $($device.device_id)."
    $pr = Invoke-Native $devcpExe @('policy', 'first', (Join-Path $here 'sim-policy.json'), '-wait', '120', '-dir', $cpDir)
    Say ('policy: ' + $pr.Output.Replace("`r`n", ' | '))

    # A rule set with every Windows library rule active, served and signed by devcp.
    $version = '1.' + [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $artDir = Join-Path $cpDir 'artifacts\ARTIFACT_KIND_DETECTION_RULES'
    New-Item -ItemType Directory -Force -Path $artDir | Out-Null
    $bs = Invoke-Native $node.Path @((Join-Path $here '..\build-ruleset.mjs'), '--platform', 'windows', '--version', $version, '--out', (Join-Path $artDir $version))
    if ($bs.Code -ne 0) { throw "building the rule set failed: $($bs.Output)" }
    Say $bs.Output
    $up = Invoke-Native $devcpExe @('update', 'first', 'ARTIFACT_KIND_DETECTION_RULES', $version, '-dir', $cpDir)
    if ($up.Code -ne 0) { throw "devcp update failed: $($up.Output)" }
    $deadline = (Get-Date).AddSeconds(120); $ready = $false
    while (-not $ready) {
        if ((Get-Date) -gt $deadline) { throw "the detect module did not report rule set $version within 2 minutes" }
        Start-Sleep -Seconds 3
        $s = Get-DevcpStatus
        if ($null -ne $s -and @($s.devices).Count -gt 0 -and $s.devices[0].PSObject.Properties['module_detail'] -and $null -ne $s.devices[0].module_detail) {
            $d = $s.devices[0].module_detail.PSObject.Properties | Where-Object { $_.Name -eq 'detect' }
            if ($null -ne $d -and [string]$d.Value -match ('ruleset:' + [regex]::Escape($version))) { $ready = $true; Say "detect: $($d.Value)" }
        }
    }

    # Run the scenarios.
    foreach ($sc in $scenarios) {
        $at = (Get-Date).ToUniversalTime()
        $ran = $true
        try { $ran = Invoke-Step $sc.step } catch { Say "  step $($sc.step) error: $($_.Exception.Message)" }
        Say ("ran $($sc.id) ($($sc.technique))" + $(if (-not $ran) { ' - skipped: tool not present' } else { '' }))
        [void]$st.Results.Add([ordered]@{ id = $sc.id; name = $sc.name; technique = $sc.technique; expected_rules = @($sc.expected_rules);
            required = [bool]$sc.required; ran_at = $at; skipped = (-not $ran); detected_rules = @(); latency_s = $null })
        Start-Sleep -Seconds 2
    }

    # Wait for the detections (each scenario has WaitSeconds from when it ran).
    $deadline = (Get-Date).AddSeconds($WaitSeconds + 10)
    do {
        Start-Sleep -Seconds 5
        $dets = Get-Detections
        $now = (Get-Date).ToUniversalTime()
        $pending = 0
        foreach ($r in $st.Results) {
            if ($r.skipped) { continue }
            $found = @()
            foreach ($rule in $r.expected_rules) {
                $hit = $dets | Where-Object { $_.rule.rule_id -eq $rule -and ((ToUtc $_.raw_event.anchor_occurred_at) -ge $r.ran_at.AddSeconds(-5)) } | Select-Object -First 1
                if ($null -ne $hit) { $found += $rule }
            }
            if ($found.Count -gt @($r.detected_rules).Count) {
                $r.detected_rules = $found
                $r.latency_s = [math]::Round(($now - $r.ran_at).TotalSeconds)
            }
            if ($found.Count -lt @($r.expected_rules).Count -and ($now - $r.ran_at).TotalSeconds -lt $WaitSeconds) { $pending++ }
        }
    } while ($pending -gt 0 -and (Get-Date) -lt $deadline)

    # Report.
    $rows = New-Object System.Collections.ArrayList
    $byTech = @{}
    $missedRequired = @()
    foreach ($r in $st.Results) {
        $detected = (-not $r.skipped) -and (@($r.detected_rules).Count -eq @($r.expected_rules).Count) -and ($null -ne $r.latency_s) -and ($r.latency_s -le $WaitSeconds)
        $r['detected'] = $detected
        if (-not $r.skipped) {
            if (-not $byTech.ContainsKey($r.technique)) { $byTech[$r.technique] = @{ total = 0; detected = 0 } }
            $byTech[$r.technique].total++; if ($detected) { $byTech[$r.technique].detected++ }
            if ($r.required -and -not $detected) { $missedRequired += $r.id }
        }
        $state = if ($r.skipped) { 'skipped' } elseif ($detected) { 'detected' } else { 'MISSED' }
        [void]$rows.Add("| $($r.id) | $($r.technique) | $(@($r.expected_rules) -join ', ') | $(@($r.detected_rules) -join ', ') | $(if ($r.latency_s -ne $null) { "$($r.latency_s) s" } else { '-' }) | $(if ($r.required) { 'yes' } else { 'no' }) | $state |")
    }
    $ranCount = @($st.Results | Where-Object { -not $_.skipped }).Count
    $detCount = @($st.Results | Where-Object { $_.detected }).Count
    $rate = if ($ranCount) { [math]::Round(100.0 * $detCount / $ranCount, 1) } else { 0 }
    $techLines = @($byTech.Keys | Sort-Object | ForEach-Object { "| $_ | $($byTech[$_].detected)/$($byTech[$_].total) | $([math]::Round(100.0 * $byTech[$_].detected / $byTech[$_].total))% |" })
    $md = @('## SecurityIQ attack simulation (Windows, disposable runner)', '',
        "Rule set $version with every Windows library rule active. $detCount of $ranCount scenarios detected at the control plane ($rate%); required scenarios missed: $(if ($missedRequired.Count) { $missedRequired -join ', ' } else { 'none' }).", '',
        '| Technique | Detected | Rate |', '| --- | --- | --- |') + $techLines + @('', '| Scenario | Technique | Expected rules | Detected | Time to detection | Required | Result |', '| --- | --- | --- | --- | --- | --- | --- |') + $rows
    $text = $md -join "`n"
    Set-Content -Path (Join-Path $out 'attack-sim.md') -Value $text -Encoding UTF8
    $report = [ordered]@{ format = 'securityiq.attack-sim-result/v1'; platform = 'windows'; ruleset_version = $version; device_id = $device.device_id
        scenarios = $st.Results; ran = $ranCount; detected = $detCount; detection_rate = $rate; missed_required = $missedRequired
        by_technique = @($byTech.Keys | Sort-Object | ForEach-Object { [ordered]@{ technique = $_; total = $byTech[$_].total; detected = $byTech[$_].detected } }) }
    Set-Content -Path (Join-Path $out 'attack-sim.json') -Value ($report | ConvertTo-Json -Depth 6) -Encoding UTF8
    Write-Host $text
    if ($env:GITHUB_STEP_SUMMARY) { Add-Content -Path $env:GITHUB_STEP_SUMMARY -Value $text -Encoding UTF8 }
    if ($missedRequired.Count -eq 0) { $exitCode = 0 } else { $st.Failure = "required scenarios not detected within $WaitSeconds s: $($missedRequired -join ', ')" }
} catch {
    $st.Failure = $_.Exception.Message
} finally {
    if ($st.Failure) { Write-Host ('ERROR: ' + $st.Failure) -ForegroundColor Red }
    foreach ($p in @($st.Agent, $st.Devcp)) {
        if ($null -ne $p -and -not $p.HasExited) {
            [void](Invoke-Native $devcpExe @('interrupt', [string]$p.Id))
            if (-not $p.WaitForExit(30000)) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
        }
    }
    # Clean up whatever a step left behind.
    [void](Invoke-Native (Join-Path $sys 'reg.exe') @('delete', 'HKCU\Software\Microsoft\Windows\CurrentVersion\Run', '/v', 'SiqSim', '/f'))
    [void](Invoke-Native (Join-Path $sys 'schtasks.exe') @('/delete', '/tn', 'SiqSimTask', '/f'))
    [void](Invoke-Native (Join-Path $sys 'sc.exe') @('delete', 'SiqSimSvc'))
    [void](Invoke-Native (Join-Path $sys 'net.exe') @('user', 'siqsim', '/delete'))
    try { Remove-EventLog -LogName SiqSimLog -ErrorAction Stop } catch { }
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $sim
    Copy-Item -Force -ErrorAction SilentlyContinue (Join-Path $cpDir 'events.jsonl') (Join-Path $out 'events.jsonl')
    Say "Results in $out"
}
exit $exitCode
