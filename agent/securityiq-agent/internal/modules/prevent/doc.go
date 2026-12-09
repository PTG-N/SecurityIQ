// Package prevent is the agent's prevention module ("prevent"). It replaces
// ClamAV-style signature scanning and adds ransomware detection, using only
// the Go standard library.
//
// # Signature sets
//
// Every verdict comes from a signed artefact (see Artefact): a hash_set
// (SHA-256 blocklist and allowlist, JSON) or a yara_set (rule source text).
// Each artefact is verified with Ed25519 against the public keys in the
// "prevent" policy section before use. Missing keys, unsigned sets, tampered
// payloads, wrong kinds or rules that fail to compile refuse the whole policy
// update and keep the previously verified engine; with no verified engine at
// all, scans are refused (fail closed). Allowlisted hashes are never flagged.
//
// # Supported YARA subset
//
// Rule structure:
//   - rule NAME [: tag1 tag2 ...] { [meta:] [strings:] condition: }
//   - Comments: // line and /* block */ (also inside hex strings).
//   - Not supported: import, include, private and global rules, external
//     variables, rule references in conditions.
//
// meta: key = "text" | integer | true | false. Keys with meaning to the agent:
// description, severity (critical|high|medium|low|info, default high),
// mitre_technique or mitre (T1234 or T1234.001), mitre_tactic. A rule of
// severity high or critical makes a file malicious; lower ones make it
// suspicious (scan_result only, no detection event).
//
// strings:
//   - Text: $id = "..." with escapes \" \\ \n \r \t \xHH and modifiers
//     ascii, wide (UTF-16LE of ASCII text), nocase (ASCII case folding), in
//     any combination; the default is ascii.
//   - Hex: $id = { 4D 5A ?? 00 [4] 50 45 [2-8] 00 00 } with byte pairs, ??
//     full-byte wildcards and bounded jumps [n] / [n-m] (m <= 4096). A hex
//     string cannot start or end with a wildcard or a jump.
//   - Not supported: regular expressions, nibble wildcards (4?), alternatives
//     ( AA | BB ), negation (~), unbounded jumps [n-], anonymous strings ($),
//     and the fullword, xor, base64, base64wide and private modifiers.
//   - Every string needs at least two consecutive fixed bytes, and must be
//     used by the condition.
//
// condition: boolean expressions over
//   - $id (the string occurs anywhere in the scanned content);
//   - any of them, all of them, none of them, N of them, and the same with an
//     explicit set: any of ($a, $b, $c*) where $c* matches by prefix;
//   - filesize <, <=, >, >=, ==, != N with optional KB or MB suffix
//     (filesize is the real file size, even when content was truncated);
//   - true, false, and, or, not, parentheses (precedence: not > and > or).
//   - Not supported: #count, @offset, !length, "at" and "in", for..of loops,
//     arithmetic, module functions such as pe.* or math.entropy.
//
// Errors carry source:line:col and a description of what was expected.
//
// # Matching
//
// All strings of all rules are reduced to an atom (the longest run of up to
// 16 fixed bytes) and inserted into a single Aho–Corasick automaton that runs
// over ASCII case-folded input, with bytes mapped to equivalence classes to
// keep the dense transition table small. Each atom hit is verified exactly
// (case, wildcards, jumps; backtracking is bounded). Matching stops early
// once every string has been found. Rules see at most limits.max_scan_mb of
// each file (default 16 MB); the whole file is still hashed up to
// limits.max_file_size_mb.
//
// # Scans
//
// SCAN_PATH (on demand), a scheduled scan from policy, and on-access scans
// fed by OnFileEvent share one walker: symlinks are not followed unless
// limits.follow_symlinks is set, and then each directory is visited once
// (by resolved path), which breaks loops; depth, file count, file size,
// duration and finding counts are capped; rt.Budget().Allow() is checked
// before every file. Flagged files produce scan_result events; malicious
// files also produce a detection event with severity high or critical and
// the file hash. The module never moves or deletes files: quarantine is the
// respond module's job.
//
// # Ransomware
//
// Canaries (decision 2): decoy files placed only in agent-owned hidden
// folders, one per fixed drive or volume (`X:\$SecurityIQ-Canary\` on
// Windows, /var/lib/securityiq/canary on Linux and macOS, plus one folder in
// each canaries.extra_roots entry), never in users' own folders. On by
// default; created on start and policy change, re-armed after a trip,
// removed on stop or when policy switches them off. Tracked in
// StateDir/canaries.json; AgentCanaryFolders lets inventory report them.
// A modified, deleted, renamed or replaced canary raises a critical
// detection (T1486), checked periodically and immediately when a file event
// touches a canary, and paired with the mass-modification heuristic (each
// event names the other when both fire within five minutes). Mass modification: a per-process
// sliding window counts distinct files changed; crossing the threshold
// raises a detection (T1486), critical when many renames change the
// extension.
package prevent
