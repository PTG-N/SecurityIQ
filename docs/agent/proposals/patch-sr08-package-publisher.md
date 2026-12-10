# Proposal (patch lane, round 2): SR-08 agent side — package publisher, ProductCode, locked package

**Status (10 Dec 2026):** implemented on `lane/patch`. **Core lane:** copy the
two rows in §2 into `docs/agent/CONTRACTS.md` ("### `software`") and the
sentence under them. Until then `TestPolicyKeysDocumented` (`cmd/agent`)
fails on this branch with "CONTRACTS.md section software does not document
key require_signed_packages / allowed_publishers"; every other test passes.

Code: `internal/modules/software/{publisher.go,wintrust.go,verify_windows.go,verify_other.go,install.go}`,
`internal/modules/patch/lockedfile/` (new, patch-owned), `internal/modules/patch/wua.go`.

## 1. What changed

Security review findings SR-08 (agent side) and the two SR-06 consumers the
patch lane owns (`software/install.go` hash-then-msiexec, `patch/wua.go`
script written, re-read, run).

`INSTALL_SOFTWARE` on Windows now runs, in this order, all through one
handle opened with `FILE_SHARE_READ` only (no writer, no delete, no rename
of the file or its parent folders while open):

1. Manifest checks as before (id, platform, format, sha256, size, product
   code present).
2. Open the package write-locked (`lockedfile.Open`). Its final path
   (`GetFinalPathNameByHandleW`) must equal the long form of the expected
   path, so a junction or symbolic link anywhere in the path is refused, as
   is a network share.
3. SHA-256 through the handle must equal the signed manifest.
4. `WinVerifyTrust(WINTRUST_ACTION_GENERIC_VERIFY_V2)`: `WTD_UI_NONE`,
   `WTD_REVOKE_WHOLECHAIN`, `WTD_REVOCATION_CHECK_CHAIN`,
   `WTD_DISABLE_MD2_MD4`, `WINTRUST_FILE_INFO.hFile` = the locked handle,
   `WTD_STATEACTION_VERIFY` and always `WTD_STATEACTION_CLOSE`. Signer CN:
   `WTHelperProvDataFromStateData` → `WTHelperGetProvSignerFromChain(0)` →
   `WTHelperGetProvCertFromChain(0)` → `CertGetNameStringW(CERT_NAME_ATTR_TYPE, "2.5.4.3")`.
   DLLs load from the absolute System32 path.
5. Decision (`decidePublisher`, pure, table-tested):
   - invalid signature (any code but 0 and `TRUST_E_NOSIGNATURE`, including
     `CRYPT_E_REVOCATION_OFFLINE`) → refuse, whatever the policy;
   - unsigned → refuse if `require_signed_packages` (default), or if the
     manifest names a publisher, or if `allowed_publishers` is set;
   - `product.publisher` set → must equal the signer CN exactly;
   - `allowed_publishers` non-empty → signer CN must be in it (exact).
6. MSI Property table read-only (fixed query) → the package's own
   ProductCode must equal `uninstall.msi_product_code` (case-insensitive
   GUID). The deny policy is also checked against the MSI's own
   `ProductName`.
7. SHA-256 through the handle again; refuse on any change.
8. `msiexec /i <final path> /qn /norestart` while the handle is still open;
   the handle closes when msiexec returns.

The install record stores the package's own ProductCode with
`msi_product_code_from_package: true` and the signer CN. `UNINSTALL_SOFTWARE`
refuses a record without that flag (records written before this change held
the uploader's ProductCode). Result output adds `signature`, `signer`,
`msi_product_code`, `msi_product_name`, `msi_manufacturer`.

`patch` WUA: `wua.ps1` is written, opened write-locked, compared with the
embedded copy through that handle, and the handle is held while
`powershell.exe -File <final path>` runs.

## 2. New policy keys (for CONTRACTS.md, "### `software`")

| Key | Default | Rule |
| --- | --- | --- |
| `require_signed_packages` | `true` | `INSTALL_SOFTWARE` refuses a package with no Authenticode signature. An invalid signature (tampered, revoked, untrusted root, revocation not checkable) is refused whatever this says |
| `allowed_publishers` | `[]` | Exact, case-sensitive signer subject CNs; when non-empty `INSTALL_SOFTWARE` installs only packages signed by one of them. ≤ 256 chars each |

Sentence to add under the table: "When a manifest sets `product.publisher`,
the package's verified signer CN must equal it exactly. The ProductCode
recorded for `UNINSTALL_SOFTWARE` is read from the MSI, and must equal the
manifest's `uninstall.msi_product_code`."

## 3. Operational notes

- Revocation is checked for the whole chain and fails closed: a device that
  cannot reach the CRL/OCSP endpoints of the signer's CA cannot install.
  Allow those URLs through the proxy, or pre-populate the CRL cache.
- `product.publisher` must be typed exactly as the certificate's CN (for
  example `Microsoft Corporation`, `Mozilla Corporation`). The control
  plane should derive it from the MSI on upload (SR-08 server part).
- Only Windows verifies and installs; other platforms still refuse
  `INSTALL_SOFTWARE`, and the non-Windows checker refuses too.

## 4. Verified where

Unit tests on Linux with `-race` (decision table, trust-code mapping, struct
layouts on amd64 and 386 at run time, arm64 at compile time, install flow
with a fake checker, tamper during verification). `GOOS=windows go test -c`
compiles. **Not run on Windows yet**: steps in `patch-test-guide.md`.
