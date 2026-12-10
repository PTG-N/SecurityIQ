# Prevent rule bundles

The `prevent` module loads only **signed artefacts**. Each artefact is one
JSON envelope that holds either a hash set or a YARA-subset rule set. This
page is the format reference for the publishing pipeline and for rule
authors. The agent verifies every artefact itself: a bundle that fails
verification is refused as a whole, and the previous verified set stays in
force.

The rules are data. The agent's own matcher reads them. Nothing in a bundle
is executed (CLAUDE.md rule 1).

## Envelope

```json
{
  "format": "securityiq.prevent.artefact/v1",
  "kind": "hash_set",
  "version": "2026.12.10.1",
  "issued_at": "2026-12-10T10:00:00Z",
  "payload": "<base64 of the payload bytes>",
  "signature": "<base64 signature>"
}
```

- `kind` is `hash_set` or `yara_set`.
- `version` is 1 to 64 characters from `[A-Za-z0-9._-]`, starting with a
  letter or digit.
- The envelope is at most 64 MB. Unknown fields are refused.

### Signing

The publisher signs these five lines, joined by `\n` with no trailing
newline:

```
securityiq-prevent-artefact-v1
<kind>
<version>
<issued_at, RFC 3339 UTC, whole seconds>
<lowercase hex SHA-256 of the payload bytes>
```

The domain tag in the first line stops a command or policy signature from
being replayed as an artefact.

The agent accepts two key types (decision 8). Keys are listed in the
policy's `prevent.signing_public_keys`; up to 8 are allowed, so a key can be
rotated.

| Key | Policy encoding | Signature |
| --- | --- | --- |
| Ed25519 | base64 of the 32-byte key | 64 bytes |
| ECDSA P-256 (ES256, for example an Azure Key Vault Managed HSM key) | base64 of the DER SubjectPublicKeyInfo | ECDSA over SHA-256 of the signed bytes, as 64-byte `r‖s` or ASN.1 DER |

`prevent.SignArtefact` is the reference Ed25519 implementation. With no key
configured, every policy-listed file is refused (pushed sets: see below).

### Delivery

**Pushed (preferred).** The control plane pushes one current set per kind:
`ARTIFACT_KIND_HASH_SET` (8) and `ARTIFACT_KIND_YARA_SET` (3), each an
envelope as above. The agent installs it and verifies its command-key
signature; the module reads it only through `module.VerifiedArtefacts`,
which re-verifies on every read, and polls every 5 minutes for a new
version. When `signing_public_keys` is set the envelope must also verify
with one of those keys (publisher pinning); without keys only its
structure is checked, as the command key already vouches for the bytes.
Fail closed: a runtime without the capability, or a pushed set that does
not verify, refuses the whole engine update and keeps the previous one.

**Policy-listed files.** Policy may also list files in `prevent.hash_sets`
and `prevent.rule_sets`. Each entry is an absolute local path or a path
relative to the module's state directory, for example
`artefacts/hash-set.json`, and needs `signing_public_keys`.

- UNC, device and network paths are refused (security review SR-04).
- `..` is refused.

## `hash_set` payload

```json
{
  "block": [
    { "sha256": "<64 hex>", "name": "Family.Variant", "severity": "critical" },
    { "sha1": "<40 hex>", "name": "Feed.Item" },
    { "md5": "<32 hex>", "name": "Feed.Item", "severity": "high" }
  ],
  "allow": [
    { "sha256": "<64 hex>", "name": "Signed vendor installer 4.2" }
  ],
  "ignore_rules": [
    { "rule": "SIQ_PowerShell_Encoded_Hidden", "reason": "FP in build agents, ticket SEC-123" }
  ]
}
```

- Each entry has exactly one of `sha256`, `sha1` or `md5`, as lowercase
  hex.
  - Prefer SHA-256.
  - SHA-1 and MD5 are for intelligence feeds that publish only those.
  - The agent computes SHA-1 and MD5 only while a loaded set uses them.
- Block entries need severity `high` or `critical`. The default is
  `critical`.
- An allow entry wins over a block entry for the same file. This is
  ClamAV's `.fp`/`.sfp` behaviour.
- `ignore_rules` drops every finding of the named rule everywhere, including
  `SIQ.Heuristics.*` findings. This is ClamAV's `.ign2` behaviour.
  - A dropped finding is counted in `raw_event.suppressed`.
  - Hash findings are never ignored.

## `yara_set` payload

The payload is rule source text in the supported YARA subset.

- The full grammar is in the package documentation of
  `internal/modules/prevent` (`doc.go`).
- Examples are the starter rules in `rules/yara/*.yar`.

### What the subset adds over plain string rules

- `import "pe"`, `"elf"`, `"macho"` and `"math"`. Any other module is
  refused.
- Typed conditions:
  - integers and floats;
  - `"text"`;
  - `uint8`, `uint16` and `uint32` at an offset, plus the big-endian
    `uint16be` and `uint32be`;
  - `+` and `-`;
  - comparisons;
  - the text operators `contains`, `icontains`, `startswith`, `endswith`
    and `iequals`.
- Executable fields:
  - `pe.imports("kernel32.dll", "VirtualAlloc")`;
  - `pe.section_index("UPX0")`;
  - `pe.sections[i].name`;
  - `pe.entry_point`;
  - `elf.type`;
  - `macho.has_import("_ptrace")`;
  - `math.entropy(offset, size)`;
  - and the other members listed in `doc.go`.
  - The members `elf.section_index`, `elf.imports` and `elf.has_library`
    are SecurityIQ extensions, not upstream YARA.

### Rules of thumb

- A value that does not exist makes comparisons with it false. Examples are
  `pe.*` on a file that is not a PE, or a read past the end of the file.
  - Unlike YARA, `not` of such a comparison is true.
  - Guard negations, for example
    `pe.is_pe and not pe.imports("x.dll")`.
- Severity `high` or `critical` makes a file **malicious**, which raises a
  detection. Lower severities make it **suspicious**, which produces a
  `scan_result` only.
- Hex jumps go up to `[4096]`. Strings with jumps are verified in amortised
  linear time.
  - If a hostile rule and file still exhaust the per-file budget, the file
    is reported suspicious with `SIQ.Heuristics.Scan.Incomplete`. It is not
    reported clean.
- Rules see the first `limits.max_scan_mb` of a file (default 16 MB).
  Module fields and `math.entropy` read the whole file.
  - Executable parsing reads at most 32 MB.
  - Entropy reads at most 1 MB plus 4 × the file size.
- Every rule set must compile as a whole. A single error refuses the
  update. Errors carry `source:line:col`.

## Starter rules (`rules/yara/`)

| File | Rules | Severity |
| --- | --- | --- |
| `eicar.yar` | EICAR test file (the string is split so the file itself is not detected) | high |
| `powershell_cradles.yar` | Download cradles and encoded hidden PowerShell | high / medium |
| `ransom_notes.yar` | Ransom-note phrases | high / low |
| `packers.yar` | UPX-packed PE; near-random first section | low |

Tests never use real malware or the EICAR file. They use the
`SIQ-TEST-MALWARE-MARKER-7F3A2C` marker and executables generated in
memory.
