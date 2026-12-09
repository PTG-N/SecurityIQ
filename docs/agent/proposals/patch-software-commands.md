# Proposal (patch lane): INSTALL_SOFTWARE and UNINSTALL_SOFTWARE

**Status (core round 6, 9 Dec 2026):** SUPERSEDED by decision 4 and `modules-r3-software-artifact-fetch.md` (applied). What replaced it: the parameter is `softwareId`, not `packageId`; the manifest is its own artefact (`ARTIFACT_KIND_SOFTWARE_MANIFEST`, signed over the `securityiq-software-manifest-v1` signing bytes) and the package is fetched on demand and bound by the manifest's SHA-256 and size (WIRE.md "Software packages"). Open questions: download is a `GET artifacts` fetch through `module.SoftwarePackages`, not the upload channel; no `software.allow_install` flag was added (decision-gate approval plus `software.deny` decide). The module implements MSI on Windows only; every other platform answers `failed` (CONTRACTS.md "Command support by OS"). Original text kept below.

## Why

The `software` module replaces Endpoint Central software deployment. Today
it only inventories. Installing and removing approved software needs two
catalogue entries. Neither may become a generic execution primitive.

## Catalogue entries

```go
InstallSoftware   Type = "INSTALL_SOFTWARE"   // signed package artefact from the approved catalogue
UninstallSoftware Type = "UNINSTALL_SOFTWARE" // installed product from the approved catalogue

InstallSoftware: {Type: InstallSoftware, NeedsApproval: true,
	Reversible: true, ReversedBy: UninstallSoftware,
	Params: []Param{{"packageId", KindCatalogID, true}}},
UninstallSoftware: {Type: UninstallSoftware, NeedsApproval: true,
	Params: []Param{{"packageId", KindCatalogID, true}}},
```

Owned by module `software`. Names avoid RUN/EXECUTE/SHELL/SCRIPT, so
`TestNoGenericExecution` still passes.

## What `packageId` refers to

A catalogue id (e.g. `pkg-7zip-23.01-win-x64`) of a **package artefact**
the control plane has published through the existing artefact channel and
signed with the command key (same Ed25519 key and length-prefixed encoding
as commands and policy, domain `securityiq-artefact-v1`). The artefact
manifest fixes everything; the command carries only the id:

```json
{
  "id": "pkg-7zip-23.01-win-x64",
  "platform": "windows", "arch": "x64",
  "format": "msi",                    // msi | msix | pkg | deb | rpm  (closed set)
  "sha256": "…", "size": 1594368,
  "product": {"name": "7-Zip 23.01 (x64 edition)", "version": "23.01", "publisher": "Igor Pavlov"},
  "detect": {"msi_product_code": "{23170F69-40C1-2702-2301-000001000000}"},
  "uninstall": {"msi_product_code": "{23170F69-40C1-2702-2301-000001000000}"}
}
```

There is no free-form "install command line" or "arguments" field anywhere.
Each `format` maps to one fixed argument list in the agent:

| Format | Install | Uninstall |
| --- | --- | --- |
| msi | `msiexec.exe /i <file> /qn /norestart` | `msiexec.exe /x <product code> /qn /norestart` |
| msix | `Add-AppxProvisionedPackage` via a fixed embedded script, path as argument | `Remove-AppxProvisionedPackage` by package family name |
| pkg | `/usr/sbin/installer -pkg <file> -target /` (after `pkgutil --check-signature`) | per-receipt file list removal is unsafe; not supported, `UNINSTALL_SOFTWARE` returns unsupported on macOS for pkg |
| deb | `apt-get install -y <file>` | `apt-get remove -y <package>` |
| rpm | `dnf install -y <file>` | `dnf remove -y <name>` |

Product codes, package names and paths are validated with fixed regexes and
passed as separate arguments through the patch lane's runner (allow-listed
absolute binaries, no shell).

## Agent checks (fail closed)

1. The artefact manifest's signature verifies; its id equals `packageId`;
   its platform/arch match the device.
2. Downloaded bytes match `sha256` and `size` before anything runs; the
   file lives in the module's StateDir with 0600 permissions.
3. Install and uninstall respect the `patch` maintenance windows (reuse
   that section; no separate windows) and `software.deny` (refuse to
   install a denied product).
4. `UNINSTALL_SOFTWARE` only for a product the latest inventory shows and
   whose detect rule matches.
5. Result output: `{packageId, product, version, status, exit_code,
   reboot_required}`. No new event type is needed: the module re-runs its
   inventory afterwards, and the usual diff raises `policy_drift` only if
   the result breaks the allow/deny policy.
6. Never reboots; a required reboot is reported and left to an
   `INSTALL_PATCHES` window or the user.

## Open questions for the architect

- Artefact download: reuse the `COLLECT_ARTEFACT` channel in reverse, or a
  new `FetchArtefact` RPC in `agent.proto`?
- Whether `INSTALL_SOFTWARE` needs its own policy flag (`software.allow_install`,
  default false) in addition to the decision-gate approval.
