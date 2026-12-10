# Proposal (patch → core, control-plane): pinned publishers for INSTALL_SOFTWARE (SR2-07, SR-08)

Security review 2 found that `INSTALL_SOFTWARE` accepted any valid
Authenticode signer when `software.allowed_publishers` was empty (the
default), and otherwise matched the publisher by CN string only. The patch
lane fixed this on `lane/patch` (`internal/modules/software/publisher.go`,
`publisher_pin.go`, `verify_windows.go`).

## Behaviour now

- **Empty `allowed_publishers` refuses every install** (fail closed), at once
  and before any package is fetched, with: "software.allowed_publishers is
  empty: INSTALL_SOFTWARE is refused until the software policy names the
  allowed publishers (cn:…, sha256:… or ca-sha256:…)".
- Unsigned packages are always refused (no entry can match them);
  `require_signed_packages: false` no longer allows anything extra.
- Invalid signatures are refused as before.
- The agent reads the whole verified chain from the WinVerifyTrust provider
  data (`CRYPT_PROVIDER_SGNR.pasCertChain`, through
  `WTHelperGetProvCertFromChain` and a hand-written `CERT_CONTEXT`), copies
  each certificate's DER, and computes SHA-256 thumbprints. The leaf subject
  is parsed with `crypto/x509`.
- A leaf subject with several CN attributes is refused.
- The signer CN is refused if it has control, format (zero-width, bidi),
  private-use or combining characters, non-ASCII spaces, leading or
  trailing spaces, or letters from more than one script (for example a
  Cyrillic "М" in "Microsoft"). Han with Kana, Hangul or Bopomofo counts as
  one script.
- A non-ASCII CN is accepted only through an explicit `cn:` or `sha256:`
  entry, never through a `ca-sha256:` pin alone.
- The manifest publisher, when set, must still equal the signer CN exactly.
- The command output adds `signer_sha256` (leaf thumbprint) and
  `publisher_match` (the entry that matched).

## Key formats for CONTRACTS.md (software section)

Replace the `allowed_publishers` row with:

| Key | Default | Rule |
| --- | --- | --- |
| `allowed_publishers` | `[]` (**refuses every `INSTALL_SOFTWARE`**) | Each entry is one of: `cn:<exact CN>` (leaf signer subject CN, byte for byte, case-sensitive); `sha256:<64 hex>` (SHA-256 of the leaf signing certificate's DER); `ca-sha256:<64 hex>` (SHA-256 of an intermediate or root certificate in the chain WinVerifyTrust verified; never matches the leaf). A plain string with no prefix is an exact CN (compatibility). Hex is case-insensitive. CNs with control, invisible or combining characters, outer spaces or mixed scripts refuse the policy. ≤ 256 chars each |
| `require_signed_packages` | `true` | Unchanged; unsigned packages are refused in any case because no entry can match them |

CN comparison is exact bytes, not Unicode NFC: the standard library has no
normalisation tables and the agent takes no third-party modules. Exact
comparison can only refuse a CN written in another normal form, never accept
a different one, and combining marks are refused so a decomposed form cannot
be listed.

## Deployment guidance

- **Internal packages (company code-signing CA):** use
  `ca-sha256:<SHA-256 of the company's issuing CA certificate>`. Every
  package signed by a certificate from that CA is accepted, whatever CN the
  requester chose, and nothing signed by another CA is. Pin the issuing
  (intermediate) CA rather than the root so that other CAs under the same
  root are not trusted.
- **Third-party vendors:** prefer `sha256:<leaf thumbprint>` of the vendor's
  current signing certificate (update it when the vendor renews), or
  `ca-sha256:` of the vendor-specific issuing CA if it has one. Use `cn:` only
  where a pin is impractical, and never with a public CA alone.
- The thumbprint is the SHA-256 of the certificate DER, as shown by
  `certutil -hashfile cert.cer SHA256` or
  `Get-PfxCertificate … | % { $_.GetCertHash('SHA256') }`.

## Control plane

- Validate `software.allowed_publishers` when publishing policy, with the
  same rules as the agent (the agent refuses the whole software section
  otherwise): prefix `cn:`, `sha256:` or `ca-sha256:`; thumbprints exactly 64
  hex digits; CNs non-empty, ≤ 256 chars, without control, format, private-use
  or combining characters, outer spaces or mixed scripts.
- Warn when `allowed_publishers` is empty but INSTALL_SOFTWARE approvals are
  being raised for the device group: every such install will fail.
- Show `signer`, `signer_sha256` and `publisher_match` from the command
  output to approvers and in the audit trail.
