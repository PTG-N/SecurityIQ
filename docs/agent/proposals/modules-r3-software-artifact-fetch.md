# Proposal (modules lane, round 3): signed software packages for modules

Status: applied by the core lane (9 Dec 2026); was proposed — for the core lane (`internal/module`, `internal/agentrt`,
`internal/agent`, `proto/`). Needed for decision 4 (`INSTALL_SOFTWARE`).

## Problem

Modules have no way to obtain a signed artefact on demand. The agent's
update path (`internal/agent/update.go`) downloads an artefact only when
the server pushes an `UpdateNotice`, verifies it with the command key, and
keeps a single `artifacts/<kind>/current` file per kind. For
`ARTIFACT_KIND_SOFTWARE_PACKAGE` that is unusable: there is no mapping from
a `softwareId` to a package, only one "current" package exists, and the
package manifest (format, product, MSI product code) is not exposed.

## Proposed minimal Runtime addition

```go
// in internal/module (optional capability; type-asserted, so no existing
// Runtime implementation breaks)
type SoftwarePackages interface {
	// FetchSoftwarePackage downloads (or reuses) the package for a
	// catalogue id, verifies the signed manifest and the bytes, and returns
	// the manifest and the path of the verified file in agent-private
	// storage (0600, under StateDir/artifacts/ARTIFACT_KIND_SOFTWARE_PACKAGE/).
	FetchSoftwarePackage(ctx context.Context, softwareID string) (software.SignedPackage, error)
}
```

To avoid an import from core into a lane package, core would define the
two types (`SignedPackage`, `PackageManifest`) itself with the same fields
as `internal/modules/software/install.go`; the software module already
type-asserts `rt.(software.PackageFetcher)` and will switch to the core type
when it lands. Until then `INSTALL_SOFTWARE` fails at once with a clear
detail and nothing runs.

Agent-side checks in the implementation (fail closed):

1. The manifest is signed with the tenant command key (Ed25519 or P-256,
   `internal/sigkey`), domain `securityiq-software-manifest-v1`; its `id`
   equals the requested `softwareId`; `platform`/`arch` match the device.
2. Bytes are fetched with `controlplane.Client.FetchArtifact(kind=
   ARTIFACT_KIND_SOFTWARE_PACKAGE, version=<softwareId>)`, capped at the
   existing 100 MB limit, and must match the manifest `sha256` and `size`
   before being written.
3. No URL, path or command line from the server is ever used; the file name
   on disk is derived from the id.

The software module re-verifies id, platform, format, size and SHA-256 of
the file before it runs anything (`verifyPackage`).

## Manifest

As in `patch-software-commands.md`: `id, platform, arch, format (msi | msix |
pkg | deb | rpm), sha256, size, product{name, version, publisher},
uninstall{msi_product_code}`. MSI packages without a valid
`uninstall.msi_product_code` are refused, because the agent could not
remove them safely later.

## Wire

Either a new `GetSoftwareManifest(software_id)` RPC returning the signed
manifest, or the manifest carried as the first part of the artefact
download. The core lane chooses; the module only needs the interface above.
