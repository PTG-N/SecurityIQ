# Proposal: prevent module, parity with ClamAV

**Status (core round 6, 10 Dec 2026):** Policy keys APPLIED to CONTRACTS.md `prevent` (core round 6, 10 Dec 2026; `TestPolicyKeysDocumented` checks them against `prevent/policy.go`). `ARTIFACT_KIND_HASH_SET` exists (proto value 8) and pushed sets are read with `module.VerifiedArtefacts`. Shared path validator landed as `pathsafe.LocalAbs` / `pathsafe.Local` (`internal/command/pathsafe`); prevent should replace its local `pathsafe.go` stand-in, and SCAN_PATH is now checked by the core verifier (`local_abs_path`). Automatic quarantine: see `prevent-auto-quarantine.md` (decision needed).

Lane: prevent · Round 4 · Status: implemented on `lane/prevent`. Policy keys need copying into CONTRACTS.md by the core lane (section "New policy keys"). · Needs: core lane (CONTRACTS.md, proto `ARTIFACT_KIND_HASH_SET`, shared path validator), respond and control-plane lanes (automatic quarantine, see `prevent-auto-quarantine.md`).

The `prevent` module replaces ClamAV on Quest Global endpoints. It uses only
the Go standard library: no libclamav, no third-party YARA. This page
compares the two and records what round 4 added.

## Parity table

| Capability | ClamAV | Ours before round 4 | Ours now | Plan / gap left |
| --- | --- | --- | --- | --- |
| Hash signatures | MD5/SHA-1/SHA-256 file hashes (`.hdb`/`.hsb`), PE section hashes (`.mdb`/`.msb`) | SHA-256 only | SHA-256, SHA-1 and MD5 block and allow entries. SHA-1 and MD5 are computed only while a loaded set uses them | **Section hashes:** add `pe_section` entries (size + hash of one section's raw data) to `hash_set`. `debug/pe` gives the offsets. Round 5 |
| Body / byte patterns | `.ndb`/`.ldb` hex bodies with wildcards, nibbles, alternatives, offsets, anchors; PCRE | YARA-subset text/hex strings, `??`, bounded jumps | Same, plus `uintN(offset)` reads. Jump verification is amortised and cannot be padded blind (SR-11). Budget exhaustion is reported as "incomplete", never as clean | Nibble wildcards and `( AA \| BB )` alternatives fit the matcher (expand to variants, capped). Offsets need per-hit positions (`$a at N`, `#a`). No regex (rule 1 spirit and ReDoS risk) |
| Archives | zip, rar, 7z, tar, gzip, bzip2, cab, OLE2, PDF, SFX, many more; `MaxRecursion`, `MaxFiles`, `MaxScanSize`, `MaxFileSize`, zip-bomb heuristics | none | zip, gzip, tar, nested (default depth 3). Limits on members, total and per-member bytes, compression ratio (bomb heuristic `SIQ.Heuristics.Archive.Bomb`), and time per file. Paced by the governor. Encrypted zip members are counted | `bzip2` (stdlib decoder) is easy. Zip SFX (zip appended to a PE) is cheap with `zip.NewReader` on the overlay. OLE2/VBA, PDF, rar and 7z need parsers we would have to write; out of scope without approval |
| PE / ELF / Mach-O awareness | Full PE parser, section/entry-point signatures, bytecode signatures, unpackers (UPX, etc.) | none | YARA-style `pe`, `elf`, `macho`, `math` modules: imports, sections, entry point, machine/type, subsystem, entropy (`debug/pe`, `debug/elf`, `debug/macho`). Reads are capped at 32 MB and parser panics are recovered | Exports (`pe.exports`) need our own export-directory parser (small). No unpacking: a packed file is flagged by `packers.yar` (low) for triage. No bytecode, ever (rule 1) |
| File-size limits | `MaxFileSize`, `MaxScanSize`, `MaxScanTime` | `max_file_size_mb`, `max_scan_mb`, `max_duration` | Same, plus `archives.*` limits and the per-file archive time budget | None |
| On-access vs scheduled | clamonacc (fanotify, blocking), clamd scheduled via cron | On-access after write (telemetry events), one scheduled scan | On-access unchanged (detect after write, rule 5). Full `schedule` plus a new `quick_schedule` (drop locations, shallow). Clean files are cached by inode/mtime/size/ctime, and an interrupted scan resumes from a checkpoint | Blocking on-access (fanotify permission events, minifilter, ESF AUTH) needs an architect decision under rule 5 |
| Signature updates | freshclam, signed `.cvd`/`.cld` (RSA), mirrors, incremental diffs | Signed `hash_set` / `yara_set` envelopes (Ed25519) listed in policy | Same envelopes, now verified with Ed25519 **or ES256** (decision 8, HSM keys). Format documented in `rules/prevent-bundles.md` | Core fetcher for `ARTIFACT_KIND_HASH_SET` (proposed in `prevent-policy.md`). No diffs: sets are small enough to replace |
| False-positive allow-listing | `.fp`/`.sfp` (hash), `.ign2` (signature name) | Allow-list by SHA-256 in signed hash sets | Allow by SHA-256/SHA-1/MD5 and `ignore_rules` (by rule name) in signed sets **and** policy `allow_list`. `allow_list.paths` covers narrow paths (two fixed levels before any wildcard); a block-listed hash still flags there | **Signer allow-list** (Authenticode publisher, Apple team ID) is not done: it needs signature verification the stdlib cannot do portably. See "Signer allow-list" below |
| Performance | Hyperscan-free Aho–Corasick + Boyer–Moore, multi-threaded clamd | 151–545 MB/s (rules only) | See "Benchmarks". The cache makes an unchanged rescan about 6× cheaper per file | Profile on the target VMs; bitmap prefilter for crowded atoms |
| Quarantine on detection | `--move`/`--remove` (local, immediate) | Detection only | Detection only. Detections carry `raw_event.recommended_action` (`QUARANTINE_FILE`, path, sha256) so the console can raise the gated command | Automatic quarantine needs a decision like decision 1: `prevent-auto-quarantine.md` |

## What round 4 implemented

1. **Executable-aware rules.**
   - `import "pe" | "elf" | "macho" | "math"` with a closed catalogue of
     members. The full list is in `doc.go` and `rules/prevent-bundles.md`.
   - Typed expressions: integers, floats, text, `+`, `-`, comparisons and
     text operators.
   - Executables are parsed once per file, only when a rule uses a module.
   - Tests use PE32/PE32+, ELF64 and Mach-O fixtures generated in memory,
     with truncation and bit-flip fuzzing of each.
2. **Archive scanning.** zip, gzip and tar, nested. Tests cover:
   - the declared-ratio bomb;
   - a decompressed-ratio bomb (gzip);
   - more than 1000 members;
   - the total-bytes cap;
   - the time budget;
   - depth 6 against the limit of 3;
   - encrypted members;
   - truncated archives;
   - control characters in member names;
   - a block-listed hash of an intermediate tar consumed as a stream.
3. **Allow-listing and hash types.**
   - SHA-1 and MD5 entries;
   - `ignore_rules`;
   - policy `allow_list` (hashes, paths, ignore_rules);
   - ES256 artefact keys.
4. **Scheduled scans.**
   - Full and quick scans.
   - Scan cache (salted, expiring, invalidated by any engine change).
   - Checkpoint and resume after a stop (budget, `max_duration`,
     `max_files`, shutdown).
   - Archive members paced by `rt.Budget()`.
5. **Quarantine path.** Policy does not allow automatic quarantine today
   (`QUARANTINE_FILE` has `NeedsApproval: true`, and `respond` has no
   automatic mode), so the module stays detection-only and emits the
   recommended gated action.
6. **Starter rules.** `rules/yara/packers.yar` (UPX sections, high-entropy
   first section), both low severity.

## Benchmarks

Measured on a shared 2-vCPU Intel Xeon at 2.30 GHz, Go 1.24.7, with
`-benchtime 5x -count 3`. Other build sessions ran on the same host, and
runs of the same benchmark varied by up to about 2×. The ranges below are
min–max across runs. Re-measure on the target VMs (CLAUDE.md definition of
done).

| Benchmark | What | Result |
| --- | --- | --- |
| `BenchmarkScanStarterRules` | rules only, 16 MB mixed content, starter set (5 files) | 190–525 MB/s, 608 B/op |
| `BenchmarkScan1000Rules` | rules only, 1000 generated rules (2000 strings, half with jumps) | 100–158 MB/s (the same host gave 124–137 MB/s before the SR-11 change and 103–124 MB/s after, in an A/B run: about 10–15% for the amortised verifier) |
| `BenchmarkScanFile` | read + SHA-256 + starter rules, 16 MB file on disk | 207–338 MB/s, 3.4 MB/op |
| `BenchmarkScanZip` | 16 × 1 MB deflated members, expand + hash + rules (uncompressed MB/s) | 73–91 MB/s, 3.0 MB/op |
| `BenchmarkScanTreeUncached` | 2000 files of 8 KB | 30–95 µs per file |
| `BenchmarkScanTreeCached` | the same tree, unchanged, answered by the cache | 5–14 µs per file (about 6× less) |
| `BenchmarkScanPEWithModuleRules` | 4 MB PE through starter + pe/elf/macho/math rules | 186–511 MB/s (about the same as the starter rules alone on the same run) |

Memory per scan (`TestScanMemoryPerScan`, heap allocated during one
`ScanFile`):

- **16 MB file:** 16 MB. It was 86 MB before round 4 sized the content
  buffer once.
- **68 MB zip** (16 × 4 MB members plus a nested zip): 40 MB.

The worst case by construction is about 16 MB of content, plus 16 MB for a
member, plus 8 MB per nested zip level. With the default limits that is
under 60 MB, inside the 150 MB budget.

## New policy keys (`prevent` section)

These are for the core lane to copy into CONTRACTS.md. All are optional.
Unknown fields are still refused.

```json
{
  "quick_schedule": { "interval": "4h", "jitter": "30m", "paths": ["/home/*/Downloads"], "max_depth": 4 },
  "archives": { "enabled": true, "max_depth": 3, "max_members": 1000, "max_total_mb": 256,
                "max_member_mb": 64, "max_ratio": 100, "max_time": "30s" },
  "allow_list": { "hashes": ["<sha256|sha1|md5 hex>"], "paths": ["/opt/vendor/bin/*"],
                  "ignore_rules": ["SIQ_PowerShell_Encoded_Hidden"] },
  "cache": { "enabled": true, "max_entries": 200000, "max_age": "168h" }
}
```

| Key | Default | Rules |
| --- | --- | --- |
| `quick_schedule.interval` | none (off) | ≥ 1h |
| `quick_schedule.jitter` | 0 | ≤ interval |
| `quick_schedule.paths` | platform drop locations: Downloads, Desktop, temp, startup folders, LaunchAgents, cron.d | ≤ 256. Absolute and local; globs are expanded at run time; UNC and device paths are refused |
| `quick_schedule.max_depth` | 4 | 0–64 |
| `archives.enabled` | true | `false` hashes archives as plain files |
| `archives.max_depth` | 3 | 0–8 nesting levels |
| `archives.max_members` | 1000 | ≤ 10000 across all levels |
| `archives.max_total_mb` | 256 | ≤ 1024 decompressed |
| `archives.max_member_mb` | 64 | ≤ 1024. Larger members are skipped and counted |
| `archives.max_ratio` | 100 | 10–1000. Exceeding it raises `SIQ.Heuristics.Archive.Bomb` (medium) and stops the expansion |
| `archives.max_time` | 30s | ≤ 10m per file |
| `allow_list.hashes` | none | ≤ 10000; lowercase hex SHA-256 (64), SHA-1 (40) or MD5 (32) |
| `allow_list.paths` | none | ≤ 256. Absolute, local, prefix or glob; at least two fixed directory levels before any wildcard. Rules, heuristics and archive expansion are skipped there; a block-listed hash still flags |
| `allow_list.ignore_rules` | none | ≤ 1000 rule names |
| `cache.enabled` | true | Scheduled scans only; on-access never uses the cache |
| `cache.max_entries` | 200000 | ≤ 1000000 (about 24 bytes per entry on disk) |
| `cache.max_age` | 168h | 1h–720h; older entries are rescanned |

Changed behaviour of existing keys:

- **`schedule`** is the full scan. A full scan that stops early resumes
  from a checkpoint 15 minutes later instead of waiting a whole interval.
- **`limits.max_files`** also counts files answered by the cache.
- **`signing_public_keys`** accepts DER P-256 keys as well as Ed25519.
- **`exclusions`, `hash_sets`, `rule_sets`, `schedule.paths` and
  `canaries.extra_roots`** refuse UNC, device and NT-namespace paths (SR-04).

New event fields (all in `raw_event`):

- `findings[].member`, `findings[].member_sha256` and
  `findings[].hash_algo`;
- `archive {format, members, bytes, encrypted, skipped, incomplete}`;
- `sha1` and `md5` (only while a set uses them);
- `suppressed`;
- `rules_incomplete`;
- `recommended_action` on detections;
- on summaries, `cached`, `scan_kind` (`full` | `quick` | empty) and
  `resumed_after`;
- the trigger `scheduled_quick`.

## Signer allow-list (not implemented, proposed)

The task asked for an allow-list "by hash and signer path". Hash and path
are implemented. Allow-listing by **signer** means trusting a file because a
code signature from a named publisher verifies. That needs signature
verification:

- **Windows:** `WinVerifyTrust` plus `CryptQueryObject` to read the signer
  subject. This is user-mode syscalls, about 150 lines of unsafe code. It
  can only be validated on a Windows VM.
- **macOS:** `SecStaticCodeCheckValidity` needs cgo, which the build does
  not use. Alternatively the ES sensor's `team_id`, once the entitlement
  exists.
- **Linux:** no platform signer.

Proposal:

- The windows lane adds a `SignerOf(path) (subject string, ok bool)`
  helper under `internal/sensors/etw/` (or core adds it in
  `internal/platform`).
- `prevent` accepts `allow_list.signers: ["CN=..., O=..."]`, used only
  when that helper reports a verified chain.
- Until then the key is not accepted, so nobody configures an allow-list
  that silently does nothing.

## Security review follow-up (2026-12-10)

| Finding | Status in prevent | Notes |
| --- | --- | --- |
| **SR-04** (High) UNC, device and network paths | **Fixed** for prevent; inventory has no path keys | Applies to every policy path, SCAN_PATH (checked in `Execute`, since the core verifier still accepts UNC), on-access events, followed symlinks, canary roots (fixed drives only on Windows) and old canary records. `localAbs` in `pathsafe.go` is a stand-in for the core lane's shared validator, with the same rules; switch to it once merged. The core lane still needs to fix `command.go` (`abs_path`) and the server catalogue mirror. |
| **SR-11** (Medium) padding blinds jump strings | **Fixed** | Amortised per-fragment index; the review's PoC is `TestJumpBudgetEvasion` (256 KiB and 4 MiB of padding); a brute-force differential test; budget exhaustion becomes `SIQ.Heuristics.Scan.Incomplete` (suspicious); jumps up to the 4096 compile-time limit match. |
| **SR-14** (Low) adopting a user-created canary folder | **Fixed**; the Windows part is untested on a real machine | Owner must be root/SYSTEM/Administrators (or the agent account), and the folder must not be group- or world-writable on Unix. Windows gets a protected DACL (SYSTEM and Administrators full, Users read) inherited by the canaries. `TestCanaryFolderProtectedDACL` compiles but has not run on Windows. Trade-off: with Users read-only, canaries trip only for elevated processes (as on Linux, where canaries are root-owned 0644). Ransomware running as a standard user is left to the mass-modification heuristic. |
