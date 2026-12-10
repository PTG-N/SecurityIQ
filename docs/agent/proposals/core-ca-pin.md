# Proposal (core → release): remove the system-roots and plain-http waivers from the installers

- **From:** core lane, round 6 (security review SR-05), 9 Dec 2026
- **For:** release lane, next round
- **Status:** applied by the release lane, round 4 (10 Dec 2026)

## Core decision

The agent requires a pinned control-plane CA. There is **no** system-roots
waiver and no plain-http mode in the binary:

- `serve`, `join` and the legacy commands refuse to start without `--ca`,
  `ca_file` in `config.json` or `SECURITYIQ_CA_FILE`
  (`controlplane.ErrNoCAPin`). The operating system's roots are never used.
- The server URL must be `https://`; anything else is refused.
- `InsecureSkipVerify` exists only in binaries built with `-tags devtls`,
  which are never released (`TestNoSkipVerifyInReleaseBuild`).
- Redirects are never followed.

See `docs/agent/WIRE.md` "Transport trust".

## What breaks today

The installers still accept `--allow-system-roots` / `ALLOW_SYSTEM_ROOTS=1`
(and `--allow-insecure-http`), and export `SECURITYIQ_ALLOW_SYSTEM_ROOTS` /
`SECURITYIQ_ALLOW_INSECURE_HTTP`. The agent ignores both variables. With
the waiver and no CA file, `join` exits 1 with "a pinned control-plane CA is
required" and `serve` refuses to start. Nothing is enrolled over an
unpinned or plain connection, so this fails closed, but the installer
reports a confusing failure.

## Asks (release lane)

1. Remove `--allow-system-roots`, `ALLOW_SYSTEM_ROOTS`, `--allow-insecure-http`
   and the two environment variables from `scripts/install-agent.*`,
   `packaging/common/securityiq-enrol`, `packaging/windows/agent.wxs`,
   `packaging/linux/package-hooks` and the CI workflow.
2. Make a CA file mandatory for first enrolment and for every service
   definition (`--ca <state-adjacent ca.pem>` in the unit, plist and
   Windows service arguments), and fail the install early with a clear
   message when it is missing.
3. `docs/AGENT-DEPLOYMENT.md`: say that a CA file is required, and change
   the macOS state path (about line 195) from `/usr/local/var/securityiq` to
   `/Library/Application Support/SecurityIQ` (release-state-dir-trust.md
   ask 5; that file is not in the core lane's folders).
