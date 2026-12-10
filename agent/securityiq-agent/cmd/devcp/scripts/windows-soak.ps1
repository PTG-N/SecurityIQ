<#
.SYNOPSIS
    One-command Windows soak test of the SecurityIQ agent against devcp.

.DESCRIPTION
    Run from an elevated Windows PowerShell 5.1 window (Run as administrator).
    It:
      1. checks that the window is elevated;
      2. builds securityiq-agent.exe and devcp.exe from this checkout into a
         new folder C:\siq-run\<date-time>\bin (old binaries are never reused);
      3. starts devcp in the background (hidden window, output to a log file);
      4. reads the agent URL, the CA to pin and the enrolment token from
         "devcp status -json";
      5. starts the agent in the background with --ca and a new state folder;
      6. waits for the enrolment and the first HELLO, loads the test policy
         and checks module health;
      7. generates light activity (processes, files, DNS, HTTPS);
      8. samples the agent's CPU (share of all cores) and memory every 10 s;
      9. writes a summary with PASS or FAIL against 2% CPU and 150 MB;
     10. stops the agent and devcp cleanly, also after Ctrl+C or an error;
     11. prints the one folder to send back.

    Nothing outside C:\siq-run, the temp folder and the agent's normal
    effects (ETW session, canary folder, firewall rules only if a command
    asks) is changed. devcp is a TEST control plane.

.PARAMETER Minutes
    How long to sample, in minutes. Default 30.

.PARAMETER Policy
    Policy file to load. Default: cmd\devcp\examples\test-policy.json.

.PARAMETER RunRoot
    Parent folder for the run. Default C:\siq-run.

.PARAMETER Noisy
    Also run a file flood (create, write, delete in a tight loop) for the
    whole sampling period, to check that the agent stays in budget on a
    noisy machine.

.PARAMETER StopOld
    Stop securityiq-agent.exe and devcp.exe processes left from an earlier
    run instead of refusing to start.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File C:\src\securityiq\agent\securityiq-agent\cmd\devcp\scripts\windows-soak.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File C:\src\securityiq\agent\securityiq-agent\cmd\devcp\scripts\windows-soak.ps1 -Minutes 5
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 1440)]
    [int]$Minutes = 30,
    [string]$Policy = '',
    [string]$RunRoot = 'C:\siq-run',
    [switch]$Noisy,
    [switch]$StopOld
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$inv = [Globalization.CultureInfo]::InvariantCulture
# This process only: Windows PowerShell 5.1 may default to TLS 1.0 for the
# HTTPS activity below.
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$CpuBudgetPercent = 2.0
$MemBudgetMB = 150.0
$SampleSeconds = 10

function Say([string]$text) {
    Write-Host ('[' + (Get-Date -Format 'HH:mm:ss') + '] ' + $text)
}

function Fmt([double]$value) {
    return $value.ToString('F2', $inv)
}

# Runs a program and returns its exit code and output (stdout and stderr as
# text). Windows PowerShell 5.1 turns stderr lines into errors when
# $ErrorActionPreference is Stop, so it is relaxed for the call.
function Invoke-Native([string]$Exe, [string[]]$Arguments) {
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $lines = & $Exe @Arguments 2>&1 | ForEach-Object { $_.ToString() }
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $old
    }
    return New-Object PSObject -Property @{ Code = $code; Output = (@($lines) -join "`r`n") }
}

function Get-FreePort {
    $l = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $l.Start()
    $port = ([System.Net.IPEndPoint]$l.LocalEndpoint).Port
    $l.Stop()
    return $port
}

function Add-Text([string]$Path, [string]$Text) {
    Add-Content -Path $Path -Value $Text -Encoding UTF8
}

# ---- 1. Elevated? ---------------------------------------------------------

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host ''
    Write-Host 'This window is not elevated.' -ForegroundColor Red
    Write-Host 'Close it. Then: Start menu, type PowerShell, right-click Windows PowerShell,'
    Write-Host 'choose "Run as administrator", and run the same command again.'
    exit 1
}

# ---- Paths ----------------------------------------------------------------

$moduleRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path   # agent\securityiq-agent
$repoRoot = (Resolve-Path (Join-Path $moduleRoot '..\..')).Path
if (-not (Test-Path (Join-Path $moduleRoot 'go.mod'))) {
    Write-Host "Cannot find go.mod in $moduleRoot. Run the script from inside the checkout." -ForegroundColor Red
    exit 1
}
if ($Policy -eq '') {
    $Policy = Join-Path $moduleRoot 'cmd\devcp\examples\test-policy.json'
}
$Policy = (Resolve-Path $Policy).Path

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$run = Join-Path $RunRoot $stamp
$bin = Join-Path $run 'bin'
$private = Join-Path $run 'private'          # keys and state: never send
$out = Join-Path $run 'send-back'            # the one folder to send back
$cpDir = Join-Path $private 'devcp-state'
$agentState = Join-Path $private 'agent-state'
$activityDir = Join-Path $env:TEMP ('siq-soak-' + $stamp)
foreach ($d in @($bin, $private, $out, $activityDir)) {
    New-Item -ItemType Directory -Force -Path $d | Out-Null
}
$agentExe = Join-Path $bin 'securityiq-agent.exe'
$devcpExe = Join-Path $bin 'devcp.exe'
$csv = Join-Path $out 'usage.csv'
$summaryTxt = Join-Path $out 'summary.txt'
$progressLog = Join-Path $out 'progress.txt'

Start-Transcript -Path $progressLog -Append | Out-Null

# Everything that must be cleaned up lives here, so finally can see it.
$st = @{
    Devcp = $null; Agent = $null; Sleeper = $null; NoisyJob = $null
    Samples = New-Object System.Collections.ArrayList
    Failure = ''; Completed = $false; Notes = New-Object System.Collections.ArrayList
    HealthStart = $null; StatusEnd = $null; NoisyOps = 0
    Commit = 'unknown'; GoVersion = 'unknown'
    Counts = @{ Processes = 0; FileOps = 0; Dns = 0; DnsOK = 0; Https = 0; HttpsOK = 0 }
}
$exitCode = 1

function Get-DevcpStatus {
    $r = Invoke-Native $devcpExe @('status', '-json', '-dir', $cpDir)
    if ($r.Code -ne 0) { return $null }
    try { return ($r.Output | ConvertFrom-Json) } catch { return $null }
}

function Stop-Cleanly($proc, [string]$name) {
    if ($null -eq $proc) { return }
    try {
        if ($proc.HasExited) {
            Say "$name had already stopped (exit code $($proc.ExitCode))."
            [void]$st.Notes.Add("$name had already stopped (exit code $($proc.ExitCode))")
            return
        }
        Say "Stopping $name (process $($proc.Id))..."
        $r = Invoke-Native $devcpExe @('interrupt', [string]$proc.Id)
        if ($r.Code -ne 0) { Say "  interrupt failed: $($r.Output)" }
        if (-not $proc.WaitForExit(30000)) {
            Say "  $name did not stop within 30 s; forcing it."
            [void]$st.Notes.Add("$name did not stop within 30 s of Ctrl+Break and was killed")
            Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
            [void]$proc.WaitForExit(10000)
        } else {
            Say "  $name stopped."
        }
    } catch {
        Say "  stopping $name failed: $($_.Exception.Message)"
    }
}

function Invoke-Activity([int]$tick) {
    # Processes: one short-lived program, and a sleeper that the next tick kills.
    try {
        Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\whoami.exe') -WindowStyle Hidden -Wait
        $st.Counts.Processes++
        if ($null -ne $st.Sleeper) {
            Stop-Process -Id $st.Sleeper.Id -Force -ErrorAction SilentlyContinue
        }
        $st.Sleeper = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\PING.EXE') `
            -ArgumentList @('-n', '60', '127.0.0.1') -WindowStyle Hidden -PassThru
        $st.Counts.Processes++
    } catch { }
    # Files: create, append, rename and delete under the temp folder.
    try {
        for ($i = 0; $i -lt 5; $i++) {
            $f = Join-Path $activityDir ('file-' + (($tick * 5 + $i) % 40) + '.txt')
            Add-Content -Path $f -Value ((Get-Date -Format o) + " tick $tick") -Encoding ASCII
            $st.Counts.FileOps++
        }
        $old = Join-Path $activityDir ('file-' + (($tick * 5) % 40) + '.txt')
        $new = Join-Path $activityDir ('renamed-' + $tick + '.txt')
        if (Test-Path $old) { Move-Item -Path $old -Destination $new -Force; $st.Counts.FileOps++ }
        Get-ChildItem -Path $activityDir -Filter 'renamed-*.txt' | Where-Object { $_.Name -ne ('renamed-' + $tick + '.txt') } |
            ForEach-Object { Remove-Item -Path $_.FullName -Force; $st.Counts.FileOps++ }
    } catch { }
    # DNS: a few names every tick.
    foreach ($name in @('www.microsoft.com', 'github.com', 'example.com')) {
        $st.Counts.Dns++
        try { [void][System.Net.Dns]::GetHostAddresses($name); $st.Counts.DnsOK++ } catch { }
    }
    # HTTPS: one request every third tick (works only with internet access).
    if ($tick % 3 -eq 0) {
        $st.Counts.Https++
        try {
            $req = [System.Net.WebRequest]::Create('https://www.microsoft.com/')
            $req.Method = 'HEAD'
            $req.Timeout = 5000
            $resp = $req.GetResponse()
            $resp.Close()
            $st.Counts.HttpsOK++
        } catch { }
    }
}

function Write-Summary {
    $lines = New-Object System.Collections.ArrayList
    $samples = @($st.Samples)
    $cpuAvg = 0.0; $cpuMax = 0.0; $wsMax = 0.0; $privMax = 0.0
    if ($samples.Count -gt 0) {
        $cpuAvg = ($samples | Measure-Object -Property Cpu -Average).Average
        $cpuMax = ($samples | Measure-Object -Property Cpu -Maximum).Maximum
        $wsMax = ($samples | Measure-Object -Property WsMB -Maximum).Maximum
        $privMax = ($samples | Measure-Object -Property PrivMB -Maximum).Maximum
    }
    $cpuOK = ($samples.Count -gt 0) -and ($cpuAvg -lt $CpuBudgetPercent)
    $memOK = ($samples.Count -gt 0) -and ($wsMax -lt $MemBudgetMB)
    $verdict = 'FAIL'
    if ($cpuOK -and $memOK -and $st.Completed -and $st.Failure -eq '') { $verdict = 'PASS' }
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    [void]$lines.Add("SecurityIQ Windows soak  $stamp")
    [void]$lines.Add("RESULT            $verdict")
    if ($os) { [void]$lines.Add("machine           $env:COMPUTERNAME, $($os.Caption) $($os.Version), $([Environment]::ProcessorCount) logical CPUs, $([math]::Round($os.TotalVisibleMemorySize / 1MB, 1)) GB") }
    [void]$lines.Add("commit            $($st.Commit)")
    [void]$lines.Add("go                $($st.GoVersion)")
    [void]$lines.Add("planned           $Minutes min, sample every $SampleSeconds s; noisy file flood: $([bool]$Noisy)")
    [void]$lines.Add("samples           $($samples.Count) (completed: $($st.Completed))")
    [void]$lines.Add("cpu avg           $(Fmt $cpuAvg)% of all cores (budget $CpuBudgetPercent%)  $(if ($cpuOK) { 'PASS' } else { 'FAIL' })")
    [void]$lines.Add("cpu max sample    $(Fmt $cpuMax)%")
    [void]$lines.Add("working set max   $(Fmt $wsMax) MB (budget $MemBudgetMB MB)  $(if ($memOK) { 'PASS' } else { 'FAIL' })")
    [void]$lines.Add("private bytes max $(Fmt $privMax) MB")
    if ($samples.Count -ge 12) {
        $n = [math]::Floor($samples.Count / 4)
        $first = ($samples[0..($n - 1)] | Measure-Object -Property WsMB -Average).Average
        $last = ($samples[($samples.Count - $n)..($samples.Count - 1)] | Measure-Object -Property WsMB -Average).Average
        [void]$lines.Add("working set trend first quarter avg $(Fmt $first) MB, last quarter avg $(Fmt $last) MB")
    }
    $c = $st.Counts
    [void]$lines.Add("activity          $($c.Processes) processes, $($c.FileOps) file operations, DNS $($c.DnsOK)/$($c.Dns), HTTPS $($c.HttpsOK)/$($c.Https), noisy file operations $($st.NoisyOps)")
    if ($st.Failure -ne '') { [void]$lines.Add("ERROR             $($st.Failure)") }
    foreach ($note in $st.Notes) { [void]$lines.Add("note              $note") }
    foreach ($pair in @(@('start', $st.HealthStart), @('end', $st.StatusEnd))) {
        $s = $pair[1]
        if ($null -eq $s) { [void]$lines.Add("modules ($($pair[0]))   (no status from devcp)"); continue }
        foreach ($d in @($s.devices)) {
            $mods = @()
            foreach ($p in $d.modules.PSObject.Properties) { $mods += ($p.Name + '=' + $p.Value) }
            [void]$lines.Add("modules ($($pair[0]))   " + ($mods -join ', '))
            if ($d.PSObject.Properties['module_detail'] -and $null -ne $d.module_detail) {
                foreach ($p in $d.module_detail.PSObject.Properties) { [void]$lines.Add("  $($p.Name): $($p.Value)") }
            }
            [void]$lines.Add("agent self-report cpu $(Fmt $d.cpu_percent)%, rss $(Fmt $d.rss_mb) MB, spool $($d.spool_depth), last seen $($d.last_seen_ago_seconds) s ago")
        }
    }
    if ($null -ne $st.StatusEnd) {
        [void]$lines.Add("events at devcp   $($st.StatusEnd.events_total)")
        foreach ($p in ($st.StatusEnd.events_by_type.PSObject.Properties | Sort-Object Name)) {
            [void]$lines.Add(('  {0,-22} {1}' -f $p.Name, $p.Value))
        }
        foreach ($p in ($st.StatusEnd.command_results_by_status.PSObject.Properties | Sort-Object Name)) {
            [void]$lines.Add(('  command results {0,-12} {1}' -f $p.Name, $p.Value))
        }
    }
    $text = $lines -join "`r`n"
    Set-Content -Path $summaryTxt -Value $text -Encoding UTF8
    Write-Host ''
    Write-Host $text
    return $verdict
}

try {
    # ---- Earlier runs still going? ----------------------------------------
    $old = @(Get-Process -Name 'securityiq-agent', 'devcp' -ErrorAction SilentlyContinue)
    if ($old.Count -gt 0) {
        foreach ($p in $old) { Say "Still running from an earlier run: $($p.ProcessName) (process $($p.Id)) $($p.Path)" }
        if (-not $StopOld) {
            throw 'Programs from an earlier run are still running. Close their windows, or run this script again with -StopOld.'
        }
        foreach ($p in $old) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
        Start-Sleep -Seconds 2
    }
    $svc = Get-Service -Name 'SecurityIQAgent' -ErrorAction SilentlyContinue
    if ($null -ne $svc -and $svc.Status -eq 'Running') {
        throw 'The SecurityIQAgent service is running. Stop it first (Stop-Service SecurityIQAgent): two agents would fight over the same trace session.'
    }

    # ---- 2. Build ---------------------------------------------------------
    $go = Get-Command go -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $go) {
        $fallback = 'C:\Program Files\Go\bin\go.exe'
        if (Test-Path $fallback) { $goExe = $fallback } else { throw 'Go is not on the PATH of this window. Install Go 1.24 or later from go.dev, then open a new elevated window.' }
    } else {
        $goExe = $go.Path
    }
    $st.GoVersion = (Invoke-Native $goExe @('version')).Output
    $git = Get-Command git -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    $st.Commit = 'unknown (git not found)'
    if ($null -ne $git) {
        # safe.directory: the checkout may belong to the normal (not elevated) user.
        $rev = Invoke-Native $git.Path @('-c', 'safe.directory=*', '-C', $repoRoot, 'rev-parse', 'HEAD')
        $dirty = Invoke-Native $git.Path @('-c', 'safe.directory=*', '-C', $repoRoot, 'status', '--porcelain', '--untracked-files=no')
        $branch = Invoke-Native $git.Path @('-c', 'safe.directory=*', '-C', $repoRoot, 'rev-parse', '--abbrev-ref', 'HEAD')
        if ($rev.Code -eq 0) {
            $st.Commit = $rev.Output.Trim() + ' (' + $branch.Output.Trim() + ')'
            if ($dirty.Code -eq 0 -and $dirty.Output.Trim() -ne '') { $st.Commit += ' with local changes' }
        }
    }
    Say "Run folder: $run"
    Say "Commit: $($st.Commit)"
    Say "Building into $bin ..."
    $env:CGO_ENABLED = '0'
    Push-Location $moduleRoot
    try {
        # -buildvcs=false: go would otherwise call git, which refuses a
        # checkout owned by another user in an elevated window.
        $b1 = Invoke-Native $goExe @('build', '-buildvcs=false', '-o', $agentExe, '.\cmd\agent')
        if ($b1.Code -ne 0) { throw "go build of the agent failed:`r`n$($b1.Output)" }
        $b2 = Invoke-Native $goExe @('build', '-buildvcs=false', '-o', $devcpExe, '.\cmd\devcp')
        if ($b2.Code -ne 0) { throw "go build of devcp failed:`r`n$($b2.Output)" }
    } finally {
        Pop-Location
    }
    Copy-Item -Recurse -Force (Join-Path $moduleRoot 'rules') (Join-Path $bin 'rules')
    Copy-Item -Force $Policy (Join-Path $out 'policy.json')
    Set-Content -Path (Join-Path $out 'commit.txt') -Value $st.Commit -Encoding UTF8
    Say 'Build done.'

    # ---- 3. devcp ---------------------------------------------------------
    $agentPort = Get-FreePort
    $adminPort = Get-FreePort
    while ($adminPort -eq $agentPort) { $adminPort = Get-FreePort }
    Say "Starting devcp (agent port $agentPort, admin port $adminPort) ..."
    $st.Devcp = Start-Process -FilePath $devcpExe -WorkingDirectory $private -WindowStyle Hidden -PassThru `
        -ArgumentList @('serve', '-dir', ('"' + $cpDir + '"'), '-addr', "127.0.0.1:$agentPort", '-admin-addr', "127.0.0.1:$adminPort") `
        -RedirectStandardOutput (Join-Path $out 'devcp.log') -RedirectStandardError (Join-Path $out 'devcp.err.log')
    $null = $st.Devcp.Handle   # keep the handle so ExitCode is readable later

    # ---- 4. URL, CA and token from devcp ----------------------------------
    $status = $null
    $deadline = (Get-Date).AddSeconds(60)
    while ($null -eq $status) {
        if ($st.Devcp.HasExited) { throw "devcp stopped at start (exit code $($st.Devcp.ExitCode)); see devcp.log and devcp.err.log in $out" }
        if ((Get-Date) -gt $deadline) { throw "devcp did not answer within 60 s; see devcp.log in $out" }
        Start-Sleep -Milliseconds 500
        $status = Get-DevcpStatus
    }
    Say "devcp is up: $($status.agent_url), CA $($status.ca_path)"

    # ---- 5. Agent ---------------------------------------------------------
    Say 'Starting the agent ...'
    $env:SECURITYIQ_ENROLMENT_SECRET = $status.enrolment_token
    try {
        $st.Agent = Start-Process -FilePath $agentExe -WorkingDirectory $bin -WindowStyle Hidden -PassThru `
            -ArgumentList @('serve', '--server', $status.agent_url, '--ca', ('"' + $status.ca_path + '"'),
                '--state', ('"' + $agentState + '"'), '--rules', ('"' + (Join-Path $bin 'rules\baseline.json') + '"')) `
            -RedirectStandardOutput (Join-Path $out 'agent.out.log') -RedirectStandardError (Join-Path $out 'agent.log')
        $null = $st.Agent.Handle
    } finally {
        Remove-Item Env:\SECURITYIQ_ENROLMENT_SECRET -ErrorAction SilentlyContinue
    }

    # ---- 6. Enrol, HELLO, policy, health ----------------------------------
    $deadline = (Get-Date).AddSeconds(120)
    $device = $null
    while ($null -eq $device) {
        if ($st.Agent.HasExited) { throw "the agent stopped at start (exit code $($st.Agent.ExitCode)); see agent.log in $out" }
        if ((Get-Date) -gt $deadline) { throw "the agent did not enrol and say HELLO within 2 minutes; see agent.log and devcp.log in $out" }
        Start-Sleep -Seconds 2
        $s = Get-DevcpStatus
        if ($null -ne $s -and @($s.devices).Count -gt 0 -and $s.devices[0].last_seen_ago_seconds -lt 60 -and
            @($s.devices[0].modules.PSObject.Properties).Count -gt 0) {
            $device = $s.devices[0]
        }
    }
    Say "Agent enrolled as $($device.device_id) ($($device.hostname), agent $($device.agent_version))."
    Say 'Loading the test policy ...'
    $pr = Invoke-Native $devcpExe @('policy', 'first', $Policy, '-wait', '120', '-dir', $cpDir)
    Set-Content -Path (Join-Path $out 'policy-result.txt') -Value $pr.Output -Encoding UTF8
    Say ('  ' + $pr.Output.Replace("`r`n", "`r`n  "))
    if ($pr.Code -ne 0) {
        [void]$st.Notes.Add('the policy was not applied by every module (see policy-result.txt)')
    }
    $deadline = (Get-Date).AddSeconds(90)
    while ($true) {
        $s = Get-DevcpStatus
        $bad = @()
        if ($null -ne $s -and @($s.devices).Count -gt 0) {
            foreach ($p in $s.devices[0].modules.PSObject.Properties) { if ($p.Value -ne 'healthy') { $bad += ($p.Name + '=' + $p.Value) } }
            $st.HealthStart = $s
        }
        if ($null -ne $s -and $bad.Count -eq 0) { Say '  every module is healthy.'; break }
        if ((Get-Date) -gt $deadline) {
            Say ('  not healthy after 90 s: ' + ($bad -join ', ') + ' (continuing; this goes in the summary)')
            [void]$st.Notes.Add('not healthy 90 s after the policy: ' + ($bad -join ', '))
            break
        }
        Start-Sleep -Seconds 5
    }

    # ---- 7 and 8. Activity and sampling -----------------------------------
    if ($Noisy) {
        $stopFile = Join-Path $activityDir 'noisy.stop'
        $noisyDir = Join-Path $activityDir 'noisy'
        New-Item -ItemType Directory -Force -Path $noisyDir | Out-Null
        $st.NoisyJob = Start-Job -ArgumentList @($noisyDir, $stopFile) -ScriptBlock {
            param($dir, $stop)
            $n = 0
            $bytes = New-Object byte[] 256
            while (-not [System.IO.File]::Exists($stop)) {
                for ($i = 0; $i -lt 200; $i++) {
                    $f = [System.IO.Path]::Combine($dir, 'n' + ($i % 50) + '.tmp')
                    [System.IO.File]::WriteAllBytes($f, $bytes)
                    [System.IO.File]::Delete($f)
                    $n += 2
                }
            }
            return $n
        }
        Say 'Noisy file flood started.'
    }
    'time,elapsed_s,cpu_pct_all_cores,working_set_mb,private_mb,handles,threads' | Set-Content -Path $csv -Encoding ASCII
    $ncpu = [Environment]::ProcessorCount
    $ticks = $Minutes * 60 / $SampleSeconds
    Say "Sampling for $Minutes minutes ($ticks samples, every $SampleSeconds s). Ctrl+C stops early and still cleans up."
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $st.Agent.Refresh()
    $prevCpu = $st.Agent.TotalProcessorTime.TotalSeconds
    $prevWall = $clock.Elapsed.TotalSeconds
    for ($tick = 1; $tick -le $ticks; $tick++) {
        Invoke-Activity $tick
        $wait = $tick * $SampleSeconds - $clock.Elapsed.TotalSeconds
        if ($wait -gt 0) { Start-Sleep -Milliseconds ([int]($wait * 1000)) }
        $st.Agent.Refresh()
        if ($st.Agent.HasExited) { throw "the agent stopped during the soak (exit code $($st.Agent.ExitCode)); see agent.log in $out" }
        $cpu = $st.Agent.TotalProcessorTime.TotalSeconds
        $wall = $clock.Elapsed.TotalSeconds
        $pct = 100.0 * ($cpu - $prevCpu) / ($wall - $prevWall) / $ncpu
        $ws = $st.Agent.WorkingSet64 / 1MB
        $priv = $st.Agent.PrivateMemorySize64 / 1MB
        $prevCpu = $cpu
        $prevWall = $wall
        [void]$st.Samples.Add((New-Object PSObject -Property @{ Cpu = $pct; WsMB = $ws; PrivMB = $priv }))
        $row = (Get-Date -Format 's') + ',' + [int]$wall + ',' + (Fmt $pct) + ',' + (Fmt $ws) + ',' + (Fmt $priv) + ',' + $st.Agent.HandleCount + ',' + $st.Agent.Threads.Count
        Add-Content -Path $csv -Value $row -Encoding ASCII
        if ($tick % 30 -eq 0 -or $tick -eq 1) {
            Say ("  sample $tick/$ticks  cpu $(Fmt $pct)%  working set $(Fmt $ws) MB")
        }
    }
    $st.Completed = $true
} catch {
    $st.Failure = $_.Exception.Message
    Write-Host ''
    Write-Host ('ERROR: ' + $st.Failure) -ForegroundColor Red
} finally {
    # ---- 10. Clean up, whatever happened ----------------------------------
    Write-Host ''
    if (-not $st.Completed -and $st.Failure -eq '') {
        $st.Failure = 'stopped early (Ctrl+C)'
        Say 'Stopped early; cleaning up.'
    }
    if ($null -ne $st.NoisyJob) {
        try {
            Set-Content -Path (Join-Path $activityDir 'noisy.stop') -Value 'stop'
            if (Wait-Job -Job $st.NoisyJob -Timeout 30) {
                $st.NoisyOps = [int64](@(Receive-Job -Job $st.NoisyJob) | Select-Object -Last 1)
            }
            Remove-Job -Job $st.NoisyJob -Force
        } catch { }
    }
    if ($null -ne $st.Sleeper) { Stop-Process -Id $st.Sleeper.Id -Force -ErrorAction SilentlyContinue }
    if ($null -ne $st.Devcp -and -not $st.Devcp.HasExited) {
        # Last status before the agent stops: module health as it ran.
        $last = Get-DevcpStatus
        if ($null -ne $last) { $st.StatusEnd = $last }
    }
    Stop-Cleanly $st.Agent 'the agent'
    if ($null -ne $st.Devcp -and -not $st.Devcp.HasExited) {
        Start-Sleep -Seconds 2
        $last = Get-DevcpStatus     # event counts after the agent's final upload
        if ($null -ne $last) {
            if ($null -ne $st.StatusEnd) { $last.devices = $st.StatusEnd.devices }
            $st.StatusEnd = $last
        }
        try {
            Set-Content -Path (Join-Path $out 'devcp-status.json') -Value ($st.StatusEnd | ConvertTo-Json -Depth 6) -Encoding UTF8
            $tail = Invoke-Native $devcpExe @('events', '-n', '300', '-dir', $cpDir)
            Set-Content -Path (Join-Path $out 'events-last-300.txt') -Value $tail.Output -Encoding UTF8
            $res = Invoke-Native $devcpExe @('results', '-n', '0', '-dir', $cpDir)
            Set-Content -Path (Join-Path $out 'results.txt') -Value $res.Output -Encoding UTF8
        } catch { }
    }
    Stop-Cleanly $st.Devcp 'devcp'
    Remove-Item -Recurse -Force $activityDir -ErrorAction SilentlyContinue
    try {
        $verdict = Write-Summary
        if ($verdict -eq 'PASS') { $exitCode = 0 }
    } catch {
        Write-Host ('Could not write the summary: ' + $_.Exception.Message) -ForegroundColor Red
    }
    try { Stop-Transcript | Out-Null } catch { }
    Write-Host ''
    Write-Host 'Send back this one folder (zip it). It holds no keys:' -ForegroundColor Green
    Write-Host "    $out" -ForegroundColor Green
}
exit $exitCode
