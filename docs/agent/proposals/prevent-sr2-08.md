# Proposal (prevent → core): archive "incomplete" verdict and `archives.unscannable` (SR2-08)

Security review 2, SR2-08: an archive whose content sat past a limit, or was
encrypted, was reported clean. The prevent lane fixed this on `lane/prevent`.
Core is asked to copy the following into `docs/agent/CONTRACTS.md`
(`TestPolicyKeysDocumented` fails until it does).

## New policy key (prevent section, after `archives.max_time`)

| Key | Default | Rule |
| --- | --- | --- |
| `archives.unscannable` | `report` | `report` or `ignore`. When part of an archive could not be inspected, `report` raises `SIQ.Heuristics.Archive.Incomplete` (low) and/or `SIQ.Heuristics.Archive.Encrypted` (low; medium when an encrypted member has an executable or script extension) and emits a `scan_result`. `ignore` raises neither and emits nothing, but the verdict is still `incomplete` and the file is never cached as clean. Any other value refuses the policy. |

## New verdict and raw fields

- `raw_event.verdict` may now be `incomplete`: nothing was detected, but the
  file was not fully inspected. A detection elsewhere in the same file still
  makes it `suspicious` or `malicious`. The SR-11 rule budget is unchanged
  (`SIQ.Heuristics.Scan.Incomplete`, suspicious).
- `raw_event.archive.reasons`: list of `size`, `ratio`, `depth`, `time`,
  `members`, `encrypted`, `corrupt`, `budget`.
- `raw_event.archive.encrypted_names`: up to 8 encrypted member names.
- Scan summaries carry `incomplete` (count of files with that verdict); the
  summary severity is low when it is non-zero.

The control plane should accept `incomplete` wherever it lists verdicts and
validate `archives.unscannable` against the two values when publishing policy.
