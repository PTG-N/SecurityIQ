# Proposal (release lane): keep the SELinux label of the binary across a self-update

**For:** core lane (`cmd/agent/applyupdate.go`). **Status:** proposed 10 Dec
2026 (release round 5). Linux only, standard library only, no contract change.
Only matters on hosts that load the reference SELinux module
(`packaging/linux/selinux/`, untested).

## Problem

`apply-update` copies the staged binary to `/usr/bin/securityiq-agent.new`
and renames it over `/usr/bin/securityiq-agent` (and the old one to
`.previous`). A file created in `/usr/bin` gets the directory's default
label, `bin_t`; `rename` keeps it. With the module loaded, the binary
should be `securityiq_exec_t` so that systemd starts it as `securityiq_t`.
After the first self-update it is `bin_t`, and the agent silently runs as
`unconfined_service_t` until someone runs `restorecon`. Nothing fails, so
nobody notices the lost confinement.

## Design

Before the rename of `.new` over the installed path, copy the extended
attribute `security.selinux` from the installed binary to `.new`:

```go
// Linux only; no-op when the attribute is absent (SELinux off, Ubuntu).
buf := make([]byte, 256)
if n, err := syscall.Getxattr(exe, "security.selinux", buf); err == nil && n > 0 {
    if err := syscall.Setxattr(newPath, "security.selinux", buf[:n], 0); err != nil {
        logf("keep SELinux label: %v", err) // log, do not fail the update
    }
}
```

No external program (`restorecon`/`chcon`) is run, so rule 1 (no generic
execution) is untouched. The rollback path (`.previous` back over the
installed path) already keeps the old file's own label.

## Test

Unit test with a temp file on a file system with user xattrs is not
possible for `security.*` without SELinux; cover it on the RHEL 9 pilot VM:
`ls -Z /usr/bin/securityiq-agent` before and after a self-update must both
show `securityiq_exec_t`, and `ps -eZ` must show `securityiq_t`.
