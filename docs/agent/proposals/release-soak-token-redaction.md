# Proposal (release lane): keep enrolment tokens out of the soak send-back folder

**For:** core lane (`cmd/devcp/scripts/windows-soak.ps1`, `cmd/devcp`).
**Status:** applied by the core lane 11 Dec 2026: devcp prints tokens only to an interactive terminal (`HideTokens`); redirected output says `<hidden: run 'devcp token'>`. No contract change.

## Problem

`devcp serve` prints the current enrolment token at start and
"next enrolment token: <value>" after each enrolment to stdout.
`windows-soak.ps1` redirects that stdout to `send-back\devcp.log`, the folder
the tester is told "holds no keys" and zips to us. The token belongs to a
throwaway test devcp, so the risk is small, but the promise is wrong and
testers copy habits to real servers.

`linux-soak.sh` (release lane, round 6) redacts both forms in its copy of
`devcp.log`.

## Change

Either (preferred) devcp gets a `-quiet-tokens` flag (or stops printing the
token when stdout is not a terminal), pointing at `devcp token` instead; or
`windows-soak.ps1`, in its `finally` block after devcp has stopped, rewrites
`devcp.log`:

```powershell
$log = Join-Path $out 'devcp.log'
if (Test-Path $log) {
  $t = (Get-Content $log -Raw) -replace '(?m)([Tt]oken[^:\r\n]*: *)\S+', '$1<redacted>' `
                               -replace '(?m)(enrolment token \(.*\r?\n\s*)\S+', '$1<redacted>'
  Set-Content -Path $log -Value $t -Encoding UTF8
}
```

Test: after a run, `Select-String -Path send-back\* -SimpleMatch <token from private\devcp-state>` finds nothing.
