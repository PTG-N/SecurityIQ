# Proposal (collect lane): faster and wider shared command-line redaction

Status: proposed, 10 Dec 2026. Owner of the change: core (`internal/events/redact.go`).

**Status (core round 7, 10 Dec 2026):** item 1 APPLIED, item 3 APPLIED,
item 2 PARTLY APPLIED.

- Item 1: `RedactCommandLine` finds every rule's literal keywords in one
  pass over the value (a bigram table, then a check per candidate) and
  runs only the expressions whose keywords occur. Values with a non-ASCII
  byte take the full path, because Go's `(?i)` folds the Kelvin sign and
  the long s to `k` and `s`. Output is unchanged:
  `TestRedactMatchesReference` compares it with the round 6 redactor on
  8,000 generated lines plus hand-written ones (Unicode look-alikes,
  every SR-10 form, 32 KB values). `isCommandKey` no longer uses a regexp.
- Item 3: `BenchmarkRedactCommandLine` and `BenchmarkRedactReference`.
  Measured on the 2-vCPU sandbox without `-race`: 32 KB of plain text
  80 µs (was 16.7 ms), a 32 KB Java command line 122 µs (was 18 ms), 2 KB
  3 µs (was 0.9 ms). `TestRedactPlainValueIsFast` fails if the 32 KB case
  is not at least 20 times faster than the reference on the same machine
  (an absolute limit would be flaky under `-race`). A value that does
  contain a keyword still pays for its expression (a 32 KB line ending in
  `--password=x` takes about 9 ms).
- Item 2: the SR-10 forms (URL userinfo, `Authorization`/`Bearer`,
  `-u user:pass`, `mysql -p`, `sshpass -p`, `az -p`, `/pass:`, `/p:`,
  `/rp`, positional `net use` passwords, JWT, GitHub, Slack and AWS key
  formats) were already in `events` since core round 6. NOT moved: the
  collect lane's high-entropy token scanner and its `net user` rule. They
  would change what every telemetry event carries, which this round was
  asked not to do (identical output). The collect lane keeps its copy;
  adopting them in `events` is a separate, output-changing change.

## Why

1. **Cost.** `events.RedactCommandLine` runs on every event, in
   `agentrt` and in `moduletest.Runtime.Emit`. Its pattern starts with
   `\b[\w.-]*`, so the regexp engine scans long word runs from many start
   positions. Measured on 9 Dec 2026 (Go 1.24, 2 vCPU, no `-race`):

   | Input | Time per call |
   | --- | --- |
   | 2,000 × `B` | 0.43 ms |
   | 32,000 × `B` | 6.2 ms |
   | 32 KB realistic Java command line | 6.1 ms |

   That is about 0.2 µs per byte, and several times more under `-race`.
   Tests that emit many process events with long command lines spend
   seconds in it on a busy machine. This may contribute to the timeouts that
   other lanes see under load (prevent reported `internal/sensors/linux`),
   but that is not proven. The collect lane's own timeouts had other causes
   (see the lane/collect commit history).

2. **Coverage (SR-10).** The shared pattern misses the forms that the
   10 Dec review lists: URL userinfo, `Authorization`/`Bearer`, `-u user:pass`,
   `mysql -pX`, `sshpass -p`, `az login -p`, `/pass:`, `/p:`, `schtasks /rp`,
   positional `net use` and `net user` passwords, JWTs and high-entropy tokens.

## What collect already does (lane-local, `internal/modules/collect/redact.go`)

- A keyword prefilter: the shared regexp runs only when the lower-cased
  value contains `token`, `secret`, `password`, `passwd`, `pwd`, `apikey`,
  `api_key`, `api-key`, `credential` or `private`. Every match of the shared
  pattern contains one of these, so the prefilter is exact.
  `TestSharedKeywordsCoverSharedRedactor` keeps the two in step.
- Extra rules for the SR-10 forms, each with its own literal prefilter.
- A linear scanner for high-entropy tokens: 32 or more characters that mix
  upper case, lower case and digits. Hex digests, GUIDs, paths and
  PowerShell `-EncodedCommand` payloads are kept.
- The result is about 11 µs per 2 KB value with nothing to redact. Before,
  the shared pattern alone took 0.43 ms.

## Proposed core change

1. Add the same keyword prefilter inside `RedactCommandLine`.
2. Move the collect rules into `events` (or call one shared function), so
   telemetry events get the SR-10 coverage too. Collect then drops its copy.
3. Add a benchmark to `internal/events` that fails review if a 32 KB value
   takes more than about 100 µs.

No contract or wire change. The redaction output format (`[REDACTED]`, with
argument names kept) stays the same.
