# SELinux reference policy for the SecurityIQ agent (RHEL 9)

**Status: reference, UNTESTED.** Nobody has built or loaded this module on a
RHEL host yet. Treat it as a starting point for the RHEL pilot, not as a
finished policy.

| File | What it is |
| --- | --- |
| `securityiq.te` | Type enforcement: the `securityiq_t` domain for `securityiq-agent serve`, its file types, two booleans |
| `securityiq.fc` | File contexts: the binary, `/etc/securityiq`, `/var/lib/securityiq`, the unit file |

## Do you need it?

No, not for the pilot. Without this module, systemd starts
`/usr/bin/securityiq-agent` (label `bin_t`) as `unconfined_service_t`, and
the agent works with SELinux enforcing. The module *confines* the agent: if
the agent were ever compromised, it could do only what the policy lists.
Because an endpoint agent must read every file, see every process and kill
processes, that confinement is narrower than unconfined, not narrow.

Decide after the pilot. Until then, leave the agent unconfined.

## What the policy allows, and why

The rules follow what the agent really does on Linux (see the comments at
the top of `securityiq.te`): its state folder (read/write), `/etc/securityiq`
(read), TLS to the control plane on port 443, the systemd notify socket and
the journal, `/proc` of every process, netlink (proc connector, sock_diag
including SOCK_DESTROY, route, netfilter), `/usr/sbin/nft` run in its own
domain, inotify on any file, wtmp/btmp/utmp, and signals to any process.

Two booleans:

| Boolean | Default | Turns on |
| --- | --- | --- |
| `securityiq_quarantine` | on | moving any non-security file into quarantine and back |
| `securityiq_patch` | off | running dnf/rpm as `rpm_t` (patch and software modules); also needs the `patch-override.conf` systemd drop-in |

If the control plane does not listen on 443:
`sudo semanage port -a -t http_port_t -p tcp <port>`.

## Build

On a RHEL 9 build host (not on every endpoint):

```sh
sudo dnf install -y selinux-policy-devel policycoreutils-python-utils
cd packaging/linux/selinux
make -f /usr/share/selinux/devel/Makefile securityiq.pp
```

The `.te` file uses the reference-policy macros (`init_daemon_domain`,
`files_read_all_files`, ...). The devel Makefile expands them with m4 and
then runs the two tools that build any module. Done by hand, the last two
steps are:

```sh
checkmodule -M -m -o securityiq.mod tmp/securityiq.tmp        # compile (MLS-aware)
semodule_package -o securityiq.pp -m securityiq.mod -f tmp/securityiq.mod.fc
```

`checkmodule` cannot read the macros itself: always let the Makefile do the
m4 step. If the build stops with "unknown interface", that interface does
not exist in your `selinux-policy` version; replace it with the raw `allow`
rules from `/usr/share/selinux/devel/include/` or drop it.

The built `securityiq.pp` is a binary: never commit it (CLAUDE.md rule 9).

## Install and test: permissive first

1. Snapshot the VM.
2. Load the module and relabel:

   ```sh
   sudo semodule -i securityiq.pp
   sudo restorecon -RFv /usr/bin/securityiq-agent /etc/securityiq /var/lib/securityiq \
        /usr/lib/systemd/system/securityiq-agent.service
   ls -Z /usr/bin/securityiq-agent          # securityiq_exec_t
   ```

3. Make **only this domain** permissive (the rest of the host stays
   enforcing), then restart the agent:

   ```sh
   sudo semanage permissive -a securityiq_t
   sudo systemctl restart securityiq-agent
   ps -eZ | grep securityiq-agent           # ...:securityiq_t:...
   ```

4. Exercise everything the agent does: the TLS session, telemetry (process
   starts, network connections, file changes, SSH logons good and bad),
   posture, a prevent scan, quarantine and restore of a test file,
   isolation and release (keep the hypervisor console open), and a
   self-update. `docs/agent/TESTING.md` lists the steps.
5. Collect the denials that permissive mode logged instead of enforcing:

   ```sh
   sudo ausearch -m AVC,USER_AVC -c securityiq-agent -ts boot
   sudo ausearch -m AVC -c nft -ts boot
   sudo ausearch -m AVC -ts boot | audit2allow -R      # suggestions only
   ```

   Do not paste `audit2allow` output in blindly: add a rule only when you
   can say which agent feature needs it, and add that reason as a comment.
6. Rebuild with a higher version in `policy_module(securityiq, ...)`,
   reload, and repeat until a full test run logs no denials.
7. Then enforce the domain: `sudo semanage permissive -d securityiq_t`, and
   run the whole test again.

## Known gaps

- **Self-update and labels.** `securityiq-agent apply-update` writes
  `/usr/bin/securityiq-agent.new` and renames it over the binary. The new
  file gets `bin_t` (the label of `/usr/bin`), so after the first
  self-update the agent runs unconfined again until someone runs
  `restorecon`. A package upgrade (`dnf upgrade`) relabels correctly.
  `docs/agent/proposals/release-selinux-update-label.md` asks core to copy
  the SELinux label onto the new binary before the rename.
- The label of the systemd notify socket differs between policy versions;
  check it with `ls -Z /run/systemd/notify`.
- Not covered: `securityiq_patch` with apt (Ubuntu does not use SELinux),
  the update unit (stays unconfined by design).

## Remove

```sh
sudo semanage permissive -d securityiq_t 2>/dev/null
sudo semodule -r securityiq
sudo restorecon -RFv /usr/bin/securityiq-agent /etc/securityiq /var/lib/securityiq
sudo systemctl restart securityiq-agent
```

## Self-update and the binary's label

A self-update renames a new file over `/usr/bin/securityiq-agent`; a new
file in `/usr/bin` gets `bin_t`, and the agent would then run unconfined
without any error. Three layers keep `securityiq_exec_t`:

1. `securityiq.te`: a named type transition labels the updater's
   `securityiq-agent.new` (created by `unconfined_service_t`) as
   `securityiq_exec_t` at creation, so the rename keeps it.
2. `securityiq.fc` matches `securityiq-agent`, `.new` and `.previous`, so
   `restorecon` gives all three the right type.
3. `securityiq-agent.service` runs
   `ExecStartPre=-+/usr/sbin/restorecon -i /usr/bin/securityiq-agent /usr/bin/securityiq-agent.previous`
   before every start, outside the unit's sandbox; a no-op without SELinux.

The Go updater could also copy the `security.selinux` attribute itself
(`docs/agent/proposals/release-selinux-update-label.md`, core lane).
Pilot check: after a console self-update, `ls -Z /usr/bin/securityiq-agent`
shows `securityiq_exec_t` and `ps -eZ | grep securityiq` shows `securityiq_t`.
