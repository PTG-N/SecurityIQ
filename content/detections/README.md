# SecurityIQ detection library

Sigma-style behaviour rules (`securityiq.detection-rule/v1`) and their test
cases. Format, semantics, lifecycle and distribution:
`docs/agent/DETECTION-CONTENT.md`.

- `rules/<platform>/<id>.json`: one rule per file. Data only.
- `tests/<id>.json`: the rule's test case: event sequences that must fire it
  exactly once (`fire`) and sequences that must not (`benign`).
- `library.json`: library version and the SHA-256 of every file, written by
  `node tools/detection-content/manifest.mjs`.

CI runs every test case through the device evaluator (Go,
`internal/detrules`) and the server evaluator (TypeScript,
`modules/detection-content/engine.ts`) and fails on a missing test, a
misfire, a disagreement between the two, or a stale manifest.

Rules arrive in a tenant as `draft`. A rule is only evaluated after a
detection engineer moves it to `shadow`, and only raises alerts after a
second detection engineer approves `active`.

## Rules by tactic

<!-- counts:begin -->
| Tactic | windows | linux |
| --- | --- | --- |
| execution | 10 | 2 |
| persistence | 11 | 3 |
| privilege_escalation | 5 | 1 |
| defense_evasion | 18 | 2 |
| credential_access | 11 | 2 |
| discovery | 4 | 1 |
| lateral_movement | 8 | 0 |
| command_and_control | 4 | 0 |
| impact | 6 | 0 |
| **total** | 77 | 11 |
<!-- counts:end -->
