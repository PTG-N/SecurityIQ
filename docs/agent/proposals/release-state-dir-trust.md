# Proposal (release → core): state directory trust and the macOS state path

- **From:** release lane, round 3 (security review 2026-12-10, SR-06 and SR-10)
- **For:** core lane (`internal/config`, `internal/agent`, `cmd/agent`, `docs/`)
- **Status (core round 6, 9 Dec 2026):** asks 1 and 2 APPLIED; ask 3
  ACCEPTED for the windows, linux and macos lanes (quarantine code is
  theirs); ask 4 no change (agreed); ask 5 NOT APPLIED by core
  (`docs/AGENT-DEPLOYMENT.md` is outside `docs/agent/`; listed for the release
  lane in `core-ca-pin.md`).
  - Ask 1: `config.defaultStateDir` on darwin is
    `/Library/Application Support/SecurityIQ`.
  - Ask 2: `config.SecureStateDir` runs in `identity.Load` (so `serve`,
    `join`, `enrol`, `run`, `status`) and at the start of `apply-update`.
    Unix: the directory and every parent owned by root (or the agent's own
    euid, for development runs), no group/other write unless root-owned and
    sticky, no symlinks inside, every entry owned by root or the agent; the
    directory is repaired to 0700 and group/other write bits are removed.
    Windows: owner SYSTEM, Administrators, TrustedInstaller or the agent's
    account (GetNamedSecurityInfoW), the same for each direct child, and a
    protected DACL whose allow entries grant write only to those; otherwise
    the DACL is replaced with a protected SYSTEM + Administrators (+ the
    agent's account) DACL. No dev or test flag is needed: the agent's own
    account is trusted, and in production that is root or SYSTEM.
  - Until ask 3 lands, regular files directly inside
    `modules/respond/quarantine/` are exempt from the owner check, as in the
    installers (`config.QuarantineDir`).
  - The Windows part compiles and vets but has not run on a Windows VM.

## What the installers now do

- **Linux:** `/etc/securityiq` (root:root 0755) and `/var/lib/securityiq`
  (root:root 0700) are created or taken over by
  `/usr/libexec/securityiq-agent/secure-dir` before anything is written.
- **macOS:** the state directory is now
  **`/Library/Application Support/SecurityIQ`** (root:wheel 0700), not
  `/usr/local/var/securityiq`, which Homebrew gives to the user on Intel Macs.
  The `.pkg` writes `state_dir` into `config.json`, updates both LaunchDaemon
  plists, and migrates an old `/usr/local/var/securityiq` only when
  `secure-dir --check` proves that no non-root user could have changed it.
  Otherwise the Mac must enrol again.
- **Windows:** `install-agent.ps1` (run by the MSI right after `InstallFiles`)
  takes `C:\ProgramData\SecurityIQ` over: owner Administrators, protected DACL
  for SYSTEM and Administrators only, reset on every child. Untrusted folders
  are moved aside to `SecurityIQ.untrusted-<UTC>`.
- In all three, "untrusted" means: the directory is a link or junction; it or
  anything in it is owned by someone other than root, SYSTEM, Administrators
  or TrustedInstaller; or it grants write access to anyone else. Quarantined
  samples (`modules/respond/quarantine/q*.bin`) are exempt, because the agent
  keeps the original owner when it moves a file into quarantine.
- `apply-update` (all platforms) refuses to run when the state directory is
  untrusted.

## Asks

1. **Default macOS state directory.** In `internal/config/config.go`,
   `defaultStateDir()`, change `darwin` from `/usr/local/var/securityiq` to
   `/Library/Application Support/SecurityIQ`. Installed agents are not
   affected, because the installer sets `state_dir` in `config.json`. The
   change protects hand-run or development agents that fall back to the
   default.
2. **Agent self-check at start-up (fail closed).** This is the core part of
   SR-06. `serve`, `join` and `apply-update` should refuse to start when any
   of the following holds:
   - the state directory is a symlink or reparse point;
   - it, or any of its parents, is not owned by root, SYSTEM or
     Administrators;
   - it, or any of its parents, can be written by group or others (allow
     root-owned sticky directories);
   - on Windows, its DACL is not protected, or it grants any SID other than
     SYSTEM and Administrators write access.
   Exempt dev builds or an explicit test flag. The installers' checks match
   this, so a correctly installed device never trips it.
3. **Quarantine owner.** When a file moves into the quarantine store, chown
   it to root or SYSTEM. Without this, the user who owned the original keeps
   owner rights on the stored sample: on Windows that includes WRITE_DAC. The
   installers could then drop the `q*.bin` exemption. Owners: the windows
   lane (`quarantine.go`) and the linux and macos lanes.
4. **Enrolment token channel: no change needed.** `join` reads the token only
   from `SECURITYIQ_ENROLMENT_SECRET`, so every installer now hands it over in
   the environment of that one child. The token sources are:
   - Windows: the MSI writes the hidden `ENROLMENT_TOKEN` to a SYSTEM-only
     staged file, and `install-agent.ps1` reads it and deletes it.
   - Linux and macOS: a root 0600 file or the environment.

   A `--token-file` flag is not required. If core adds one, it must refuse a
   file that is not owned by root, SYSTEM or Administrators, or that others
   can write. The installers would then not need the environment variable at
   all.
5. **Docs.** In `docs/AGENT-DEPLOYMENT.md` (the macOS section, about line
   195), change `/usr/local/var/securityiq` to
   `/Library/Application Support/SecurityIQ`.
