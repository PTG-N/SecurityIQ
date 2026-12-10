// Package prevent is the agent's prevention module ("prevent"). It replaces
// ClamAV-style signature scanning and adds ransomware detection, using only
// the Go standard library.
//
// # Signature sets
//
// Every verdict comes from a signed artefact (see Artefact): a hash_set
// (SHA-256, SHA-1 or MD5 blocklist and allowlist, and ignore_rules, JSON)
// or a yara_set (rule source text). Each artefact is verified with Ed25519
// or ECDSA P-256 (decision 8) against the public keys in the "prevent"
// policy section before use. Missing keys, unsigned sets, tampered
// payloads, wrong kinds or rules that fail to compile refuse the whole policy
// update and keep the previously verified engine; with no verified engine at
// all, scans are refused (fail closed). Allowlisted hashes are never flagged.
//
// # Supported YARA subset
//
// Rule structure:
//   - import "pe" | "elf" | "macho" | "math" (top level; nothing else);
//     rule NAME [: tag1 tag2 ...] { [meta:] [strings:] condition: }
//   - Comments: // line and /* block */ (also inside hex strings).
//   - Not supported: include, private and global rules, external variables,
//     rule references in conditions, any other module.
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
//     used by the condition. The strings section is optional.
//
// condition: boolean expressions over
//   - $id (the string occurs anywhere in the scanned content);
//   - any of them, all of them, none of them, N of them, and the same with an
//     explicit set: any of ($a, $b, $c*) where $c* matches by prefix;
//   - integers, floats (7.5) and "text"; filesize (the real file size, even
//     when content was truncated); uint8, uint16, uint32 (little endian),
//     uint16be, uint32be (offset); + and - on numbers;
//   - comparisons <, <=, >, >=, ==, != on numbers; == and != on text, and
//     contains, icontains, startswith, endswith, iequals;
//   - module members (after the matching import):
//     pe: is_pe, is_dll(), is_32bit(), is_64bit(), machine, characteristics,
//     subsystem, timestamp, entry_point (file offset), entry_point_raw (RVA),
//     number_of_sections, number_of_imports, number_of_imported_functions,
//     imports(dll) (count) and imports(dll, function) (both case-insensitive),
//     section_index(name), sections[i].name / virtual_address / virtual_size
//     / raw_data_offset / raw_data_size / characteristics, and the constants
//     MACHINE_I386, MACHINE_AMD64, MACHINE_ARM, MACHINE_ARM64, DLL,
//     EXECUTABLE_IMAGE, SUBSYSTEM_NATIVE, SUBSYSTEM_WINDOWS_GUI,
//     SUBSYSTEM_WINDOWS_CUI, SECTION_CNT_CODE, SECTION_MEM_EXECUTE,
//     SECTION_MEM_WRITE, SECTION_MEM_READ;
//     elf: type, machine, entry_point (file offset), number_of_sections,
//     number_of_segments, sections[i].name / size / offset / address / type,
//     ET_REL, ET_EXEC, ET_DYN, EM_386, EM_X86_64, EM_ARM, EM_AARCH64, and the
//     SecurityIQ extensions section_index(name), imports(symbol),
//     has_library(soname);
//     macho (thin binaries): cputype, filetype, entry_point (file offset),
//     number_of_segments, has_import(symbol), has_dylib(path),
//     CPU_TYPE_X86, CPU_TYPE_X86_64, CPU_TYPE_ARM, CPU_TYPE_ARM64,
//     MH_EXECUTE, MH_DYLIB, MH_BUNDLE;
//     math: entropy(offset, size) (bits per byte, 0 to 8);
//   - true, false, and, or, not, parentheses (precedence: not > and > or).
//   - A value that does not exist (a pe field of a file that is not a PE,
//     a read past the end, an index out of range) makes every comparison
//     with it false. Unlike YARA, "not" of such a comparison is true, so
//     guard negations with pe.is_pe and the like.
//   - Not supported: #count, @offset, !length, "at" and "in", for..of loops,
//     matches, multiplication and division, other module members.
//
// Executables are parsed only when a rule uses a module member, at most
// once per file, through a reader capped at 32 MB of reads (tables over
// 16 MB are skipped, so imports become undefined) and with panics in the
// parser recovered. math.entropy reads at most 1 MB + 4 x filesize bytes
// per file across all rules.
//
// Errors carry source:line:col and a description of what was expected.
//
// # Matching
//
// Strings with jumps are verified through a per-fragment index of match
// positions that only moves forward, so each byte is tested at most once
// per fragment and padding cannot exhaust the budget (SR-11).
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
// SCAN_PATH (on demand), scheduled full and quick scans from policy, and
// on-access scans fed by OnFileEvent share one walker: symlinks are not
// followed unless limits.follow_symlinks is set, and then each directory is
// visited once (by resolved path), which breaks loops, and a link to a share
// is never followed; depth, file count, file size, duration and finding
// counts are capped; rt.Budget().Allow() is checked before every file and
// every archive member. Every path the module opens must be local and
// absolute: UNC, device and NT-namespace paths and (on Windows) mapped
// network drives are refused everywhere (security review SR-04).
//
// Archives: zip, gzip and tar members are expanded with the standard
// library, nested up to archives.max_depth (3), within a member count, a
// total and per-member decompressed size, a ratio to the size on disk (a
// larger ratio raises SIQ.Heuristics.Archive.Bomb, medium) and a time
// budget per file. Encrypted zip members are counted, not opened. An
// archive that could not be fully inspected (a limit hit, a member skipped
// for size, corruption or depth, or an encrypted member) is never reported
// clean (SR2-08): its verdict is "incomplete" with archive.reasons (size,
// ratio, depth, time, members, encrypted, corrupt, budget), unless a
// detection makes it suspicious or malicious. With archives.unscannable
// "report" (default) it carries SIQ.Heuristics.Archive.Incomplete (low)
// and/or SIQ.Heuristics.Archive.Encrypted (low; medium when an encrypted
// member has an executable or script extension) and a scan_result event is
// emitted; "ignore" drops those findings and the event, but the verdict stays
// "incomplete" and the file is never cached as clean.
//
// Scheduled scans: schedule is the full scan; quick_schedule scans the
// platform's drop locations (downloads, desktop, temp, startup folders) to
// a shallow depth. Clean files are cached by device, inode/file index,
// size, mtime and ctime (salted, expiring, dropped when the engine
// changes) and skipped while unchanged. A scan stopped by the budget,
// max_duration, max_files or shutdown checkpoints its position and resumes
// later. On-access scans never use the cache.
//
// Allow-listing: hashes (SHA-256, SHA-1 or MD5) and ignore_rules from
// signed hash sets or policy; allow_list.paths in policy skip rules,
// heuristics and archive expansion for narrow paths, but a block-listed
// hash still flags the file.
//
// Verdicts: flagged files produce scan_result events; malicious files
// also produce a detection event with severity high or critical, the file
// hash, and raw_event.recommended_action (QUARANTINE_FILE with path and
// sha256) for the console to raise through the decision gates. If rule
// verification runs out of budget the file is reported suspicious with
// SIQ.Heuristics.Scan.Incomplete rather than clean (SR-11). The module
// never moves or deletes files: quarantine is the respond module's job.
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
