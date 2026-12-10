# prevent: CONTRACTS.md text for pushed sets and pathsafe (round 5)

**Status:** PROPOSED by the prevent lane, 10 Dec 2026. Documentation only;
no contract code changes.

The prevent lane now reads `ARTIFACT_KIND_HASH_SET` and
`ARTIFACT_KIND_YARA_SET` through `module.VerifiedArtefacts` and validates
paths with `internal/command/pathsafe`. Please update `CONTRACTS.md`:

1. `### prevent`, `signing_public_keys`: replace the rule with
   "0–8 base64 keys: Ed25519 (32 bytes) or ECDSA P-256 DER (decision 8).
   Required when `hash_sets` or `rule_sets` lists a file. When set, pushed
   sets must also carry an envelope signature from one of them (publisher
   pinning)." The current text says Ed25519 only and that no key means
   every scan is refused; pushed sets now load without policy keys,
   because the agent has verified them with the command key.
2. Paragraph after the table ("Pushed sets arrive as ..."): "the module
   still checks its own envelope signature" becomes "the module checks the
   envelope structure and kind, and its signature when
   `signing_public_keys` is set. It polls for a new version every 5
   minutes. A runtime without the capability, or a set that does not
   verify, refuses the engine update and keeps the previous engine."
3. `exclusions`: add "entries starting with `/`, `\\` or a drive letter
   follow `pathsafe.LocalAbs`" (implemented this round).
4. `### inventory`, `max_changes`: the code accepts 0 as "default 500";
   write "0–5000 (0 = 500)".

## pathsafe gaps (for the core lane)

- `pathsafe.LocalAbs` accepts `/??\UNC\host\x` as a POSIX path (`Local`
  refuses it on every OS because of the backslash or the missing drive).
  prevent refuses every mixed-slash spelling of `\??\` itself; core may
  want the same in `LocalAbs`.
- There is no validator for patterns (exclusions, globs) that are compared
  as strings and never opened; prevent keeps a local `checkPatternSafe`.
- Canary folders need a fixed drive, stricter than `Local` (fixed or
  removable), so prevent keeps a local `GetDriveTypeW == DRIVE_FIXED`
  check. Mapped network drives are now refused by `pathsafe.Local`.
