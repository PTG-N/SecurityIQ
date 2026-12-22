package prevent

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

// Verdict is the outcome for one file.
type Verdict string

const (
	VerdictClean      Verdict = "clean"
	VerdictAllowed    Verdict = "allowlisted"
	VerdictSuspicious Verdict = "suspicious" // matched a rule below high severity
	VerdictMalicious  Verdict = "malicious"  // blocklisted hash or rule of high/critical severity
	// VerdictIncomplete: nothing was detected, but part of the file (an
	// archive member past a limit, or an encrypted member) could not be
	// inspected, so the file is not reported clean (SR2-08). The reasons are
	// in FileResult.Archive.Reasons.
	VerdictIncomplete Verdict = "incomplete"
	VerdictSkipped    Verdict = "skipped"
	VerdictError      Verdict = "error"
)

// Finding is one reason for a verdict.
type Finding struct {
	Source      string          `json:"source"` // "hash" or "yara"
	Rule        string          `json:"rule"`
	Description string          `json:"description,omitempty"`
	Severity    events.Severity `json:"severity"`
	Technique   string          `json:"mitre_technique,omitempty"`
	Tactic      string          `json:"mitre_tactic,omitempty"`
	Strings     []string        `json:"strings,omitempty"`
	// Member is set when the finding is inside an archive: the path of the
	// member, nested levels separated by '!'.
	Member       string `json:"member,omitempty"`
	HashAlgo     string `json:"hash_algo,omitempty"` // hash findings: sha256, sha1 or md5
	MemberSHA256 string `json:"member_sha256,omitempty"`
	// ThreatIntel is set for indicator-set hash findings (indicators.go).
	ThreatIntel *tiFinding `json:"threat_intel,omitempty"`
}

// FileResult is the outcome of scanning one file.
type FileResult struct {
	Path     string          `json:"path"`
	SHA256   string          `json:"sha256,omitempty"`
	Size     int64           `json:"size"`
	Verdict  Verdict         `json:"verdict"`
	Severity events.Severity `json:"severity,omitempty"`
	Findings []Finding       `json:"findings,omitempty"`
	// ContentTruncated: rules saw only the first Limits.MaxScanBytes bytes.
	ContentTruncated bool         `json:"content_truncated,omitempty"`
	Reason           string       `json:"reason,omitempty"` // why skipped or errored
	Archive          *ArchiveInfo `json:"archive,omitempty"`
	SHA1             string       `json:"sha1,omitempty"` // only while a hash set uses SHA-1
	MD5              string       `json:"md5,omitempty"`  // only while a hash set uses MD5
	// RulesIncomplete: the pattern-verification budget ran out while a
	// string was unverified, so a rule may have been missed (SR-11). The
	// file is reported suspicious with RuleScanIncomplete.
	RulesIncomplete bool `json:"rules_incomplete,omitempty"`
	// Suppressed counts findings dropped by ignore_rules.
	Suppressed int `json:"suppressed,omitempty"`
	// Cached: the verdict came from the scan cache (file unchanged since a
	// clean scan with the same engine).
	Cached bool `json:"cached,omitempty"`
}

// RuleScanIncomplete is the finding raised when rule matching could not
// finish within its budget (security review SR-11): the file is reported
// suspicious instead of clean.
const RuleScanIncomplete = "SIQ.Heuristics.Scan.Incomplete"

// Engine is an immutable pair of verified signature sets. A nil *Engine
// means nothing verified is loaded, and every scan is refused.
type Engine struct {
	Rules    *RuleSet
	Hashes   *HashSet
	Versions []string // artefact versions, for reporting
	// TIErr is why the newest indicator set was refused (the last good one,
	// if any, is in use); empty when it loaded.
	TIErr string
	// AllowPaths are policy allow-list paths (globs or prefixes, matched
	// like exclusions). Files there are hashed and still flagged by a
	// block-listed hash, but rules, heuristics and archive expansion are
	// skipped.
	AllowPaths []string
	// now is the clock the archive time budget reads; nil means time.Now.
	// Tests set it so the budget expires deterministically: a wall-clock
	// test with a 1 ns budget passes or fails with the platform's timer
	// resolution (coarse on Windows).
	now func() time.Time
}

func (e *Engine) clock() func() time.Time {
	if e.now != nil {
		return e.now
	}
	return time.Now
}

// Limits bound one scan. Zero values are replaced by DefaultLimits.
type Limits struct {
	MaxFiles       int
	MaxDepth       int
	MaxFileSize    int64 // larger files are skipped (not even hashed)
	MaxScanBytes   int64 // content inspected by rules per file
	MaxDuration    time.Duration
	MaxFindings    int           // per-file events emitted per scan
	BudgetWait     time.Duration // how long to wait for the governor before giving up
	FollowSymlinks bool
	Exclusions     []string
	Archive        ArchiveLimits
}

// DefaultLimits are used for any zero field.
var DefaultLimits = Limits{
	MaxFiles:     200000,
	MaxDepth:     64,
	MaxFileSize:  256 << 20,
	MaxScanBytes: 16 << 20,
	MaxDuration:  2 * time.Hour,
	MaxFindings:  500,
	BudgetWait:   5 * time.Minute,
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits
	if l.MaxFiles <= 0 {
		l.MaxFiles = d.MaxFiles
	}
	if l.MaxDepth <= 0 {
		l.MaxDepth = d.MaxDepth
	}
	if l.MaxFileSize <= 0 {
		l.MaxFileSize = d.MaxFileSize
	}
	if l.MaxScanBytes <= 0 {
		l.MaxScanBytes = d.MaxScanBytes
	}
	if l.MaxScanBytes > l.MaxFileSize {
		l.MaxScanBytes = l.MaxFileSize
	}
	if l.MaxDuration <= 0 {
		l.MaxDuration = d.MaxDuration
	}
	if l.MaxFindings <= 0 {
		l.MaxFindings = d.MaxFindings
	}
	if l.BudgetWait <= 0 {
		l.BudgetWait = d.BudgetWait
	}
	l.Archive = l.Archive.withDefaults()
	return l
}

// systemExclusions are pseudo file systems that must never be walked.
func systemExclusions() []string {
	switch runtime.GOOS {
	case "linux":
		return []string{"/proc", "/sys", "/dev"}
	case "darwin":
		return []string{"/dev", "/System/Volumes/Data/.Spotlight-V100"}
	}
	return nil
}

// excluded reports whether path matches an exclusion. Entries containing a
// glob meta character are matched with filepath.Match against the base name
// and the full path; other entries are path prefixes.
func excluded(path string, exclusions []string) bool {
	norm := func(s string) string {
		s = filepath.Clean(s)
		if runtime.GOOS == "windows" {
			s = strings.ToLower(s)
		}
		return s
	}
	p := norm(path)
	base := filepath.Base(p)
	for _, ex := range exclusions {
		if ex == "" {
			continue
		}
		if strings.ContainsAny(ex, "*?[") {
			pat := ex
			if runtime.GOOS == "windows" {
				pat = strings.ToLower(pat)
			}
			if ok, _ := filepath.Match(pat, base); ok {
				return true
			}
			if ok, _ := filepath.Match(pat, p); ok {
				return true
			}
			continue
		}
		e := norm(ex)
		if p == e || strings.HasPrefix(p, strings.TrimSuffix(e, string(filepath.Separator))+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// scanBuffer is reused across files of one scan to avoid re-allocating up to
// MaxScanBytes per file.
type scanBuffer struct {
	content []byte
	chunk   []byte
	member  []byte // archive member content
	mchunk  []byte
	// pace, when set, is asked before each archive member; false stops
	// the expansion (resource governor).
	pace func() bool
	// cache, when set, lets unchanged files that were clean skip the scan.
	cache *ScanCache
}

func (sb *scanBuffer) memberChunk() []byte {
	if sb.mchunk == nil {
		sb.mchunk = make([]byte, 64<<10)
	}
	return sb.mchunk
}

// ScanFile hashes and inspects one regular file.
func (e *Engine) ScanFile(path string, lim Limits, sb *scanBuffer) FileResult {
	lim = lim.withDefaults()
	if sb == nil {
		sb = &scanBuffer{}
	}
	res := FileResult{Path: path}
	f, err := openRegular(path)
	if err != nil {
		res.Verdict, res.Reason = VerdictError, err.Error()
		if errors.Is(err, errNotRegular) {
			res.Verdict = VerdictSkipped
		}
		return res
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		res.Verdict, res.Reason = VerdictError, err.Error()
		return res
	}
	res.Size = fi.Size()
	var id fileID
	idOK := false
	if sb.cache != nil {
		if id, idOK = fileIdentity(f, fi); idOK && sb.cache.Hit(path, id) {
			res.Verdict, res.Cached = VerdictClean, true
			return res
		}
	}
	if res.Size > lim.MaxFileSize {
		res.Verdict, res.Reason = VerdictSkipped, fmt.Sprintf("larger than max_file_size (%d bytes)", lim.MaxFileSize)
		return res
	}
	if sb.chunk == nil {
		sb.chunk = make([]byte, 256<<10)
	}
	sb.content = sb.content[:0]
	if want := min(res.Size, lim.MaxScanBytes); int64(cap(sb.content)) < want {
		sb.content = make([]byte, 0, want) // one allocation instead of doubling
	}
	h := e.Hashes.newDigester()
	var total int64
	for {
		n, rerr := f.Read(sb.chunk)
		if n > 0 {
			h.Write(sb.chunk[:n])
			if room := lim.MaxScanBytes - int64(len(sb.content)); room > 0 {
				take := int64(n)
				if take > room {
					take = room
					res.ContentTruncated = true
				}
				sb.content = append(sb.content, sb.chunk[:take]...)
			} else {
				res.ContentTruncated = true
			}
			total += int64(n)
			if total > lim.MaxFileSize {
				res.Verdict, res.Reason = VerdictSkipped, "file grew beyond max_file_size while reading"
				return res
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			res.Verdict, res.Reason = VerdictError, rerr.Error()
			return res
		}
	}
	res.Size = total
	pathAllowed := len(e.AllowPaths) > 0 && excluded(path, e.AllowPaths)
	if e.collect(&res, h.sum(), sb.content, f, !pathAllowed) {
		return res
	}
	if pathAllowed {
		if len(res.Findings) == 0 {
			res.Verdict, res.Reason = VerdictAllowed, "path allow-listed"
			return res
		}
		e.finalize(&res) // a block-listed hash still counts
		return res
	}
	if !lim.Archive.Disabled {
		if af := archiveFormat(sb.content); af != "" {
			var ra io.ReaderAt = f
			if !res.ContentTruncated {
				ra = bytes.NewReader(sb.content) // already in memory
			}
			e.scanArchive(&res, af, ra, res.Size, lim, sb)
		}
	}
	e.finalize(&res)
	if idOK && res.Verdict == VerdictClean && !res.RulesIncomplete && (res.Archive == nil || res.Archive.Incomplete == "") {
		sb.cache.Put(path, id)
	}
	return res
}

// ScanBytes inspects an in-memory buffer as if it were a file of that size.
func (e *Engine) ScanBytes(name string, data []byte) FileResult {
	res := FileResult{Path: name, Size: int64(len(data))}
	e.judge(&res, digestBytes(e.Hashes, data), data, nil)
	return res
}

func (e *Engine) judge(res *FileResult, d digests, content []byte, ra io.ReaderAt) {
	if e.collect(res, d, content, ra, true) {
		return
	}
	e.finalize(res)
}

func blockFinding(b *blockInfo) Finding {
	name := b.name
	if name == "" {
		name = "blocklisted hash"
	}
	return Finding{Source: "hash", Rule: b.source, Description: name, Severity: b.severity, HashAlgo: b.algo, ThreatIntel: b.ti}
}

// collect adds hash and (when rules is true) rule findings for one file or
// member. It returns true, with the verdict set, when the content is
// allow-listed by hash.
func (e *Engine) collect(res *FileResult, d digests, content []byte, ra io.ReaderAt, rules bool) bool {
	res.SHA256 = hex.EncodeToString(d.sha256[:])
	if d.hasSHA1 {
		res.SHA1 = hex.EncodeToString(d.sha1[:])
	}
	if d.hasMD5 {
		res.MD5 = hex.EncodeToString(d.md5[:])
	}
	allowed, blocked := e.Hashes.LookupDigests(d)
	if allowed {
		res.Verdict = VerdictAllowed
		return true
	}
	if blocked != nil {
		res.Findings = append(res.Findings, blockFinding(blocked))
	}
	if rules && e.Rules != nil {
		ms, incomplete := e.Rules.ScanDetail(content, res.Size, ra)
		if incomplete {
			res.RulesIncomplete = true
			res.Findings = append(res.Findings, Finding{Source: "heuristic", Rule: RuleScanIncomplete,
				Description: "pattern verification budget exhausted; rules may have been missed", Severity: events.SevMedium})
		}
		for _, m := range ms {
			res.Findings = append(res.Findings, Finding{Source: "yara", Rule: m.Rule.Name,
				Description: m.Rule.Description, Severity: m.Rule.Severity,
				Technique: m.Rule.Technique, Tactic: m.Rule.Tactic, Strings: m.Strings})
		}
	}
	return false
}

// finalize drops ignored rules and derives the verdict and severity from
// the remaining findings.
func (e *Engine) finalize(res *FileResult) {
	kept := res.Findings[:0]
	for _, f := range res.Findings {
		if f.Source != "hash" && e.Hashes.ignored(f.Rule) {
			res.Suppressed++
			continue
		}
		kept = append(kept, f)
	}
	res.Findings = kept
	res.Verdict = VerdictClean
	res.Severity = ""
	detection := false
	for _, f := range res.Findings {
		if sevRank(f.Severity) > sevRank(res.Severity) {
			res.Severity = f.Severity
		}
		if !unscannableRule(f.Rule) {
			detection = true
		}
	}
	switch {
	case sevRank(res.Severity) >= sevRank(events.SevHigh):
		res.Verdict = VerdictMalicious
	case detection:
		res.Verdict = VerdictSuspicious
	case len(res.Findings) > 0 || (res.Archive != nil && len(res.Archive.Reasons) > 0):
		// Only "could not inspect" findings, or none because the policy
		// ignores them or ignore_rules dropped them: never clean (SR2-08).
		res.Verdict = VerdictIncomplete
	}
}

// Flagged reports whether a result is reported as a scan_result event: a
// detection, or an incomplete inspection with a finding (archives.unscannable
// "report").
func (r FileResult) Flagged() bool {
	switch r.Verdict {
	case VerdictMalicious, VerdictSuspicious:
		return true
	case VerdictIncomplete:
		return len(r.Findings) > 0
	}
	return false
}

// Summary describes one completed (or stopped) scan.
type Summary struct {
	Root         string        `json:"root"`
	FilesScanned int           `json:"files_scanned"`
	FilesSkipped int           `json:"files_skipped"`
	DirsSkipped  int           `json:"dirs_skipped"`
	Errors       int           `json:"errors"`
	BytesScanned int64         `json:"bytes_scanned"`
	Malicious    int           `json:"malicious"`
	Suspicious   int           `json:"suspicious"`
	Allowlisted  int           `json:"allowlisted"`
	Incomplete   int           `json:"incomplete"` // not fully inspected, nothing detected (SR2-08)
	Cached       int           `json:"cached"`     // unchanged since a clean scan; not read
	ResumedAfter string        `json:"resumed_after,omitempty"`
	LastPath     string        `json:"-"` // last file handled, for checkpoints
	Truncated    bool          `json:"truncated"`
	StopReason   string        `json:"stop_reason,omitempty"`
	Duration     time.Duration `json:"-"`
	Findings     []FileResult  `json:"-"` // malicious and suspicious files, capped at MaxFindings
}

var errStop = errors.New("scan stopped")

type walker struct {
	ctx      context.Context
	eng      *Engine
	lim      Limits
	budget   module.Budget
	deadline time.Time
	sum      *Summary
	visited  map[string]bool
	sb       scanBuffer
	onFile   func(FileResult)
	sleep    func(time.Duration)
	opts     ScanOptions
	resume   []string // components of the checkpoint path below root
	resuming bool
}

// ScanOptions are the optional parts of a tree scan.
type ScanOptions struct {
	// Cache lets unchanged clean files skip the scan (scheduled scans).
	Cache *ScanCache
	// ResumeAfter is the last file a previous, interrupted scan of the
	// same root handled: files up to it in walk order are skipped.
	ResumeAfter string
	// Progress is called after each file with the running summary.
	Progress func(s *Summary)
}

// ScanTree walks root (a file or a directory) and scans every regular file
// within the limits. onFinding is called for each malicious or suspicious
// file, up to lim.MaxFindings. The scan never mutates the files it reads.
func (e *Engine) ScanTree(ctx context.Context, root string, lim Limits, budget module.Budget, onFinding func(FileResult)) Summary {
	return e.ScanTreeOpts(ctx, root, lim, budget, onFinding, ScanOptions{})
}

// ScanTreeOpts is ScanTree with a cache, resumption and progress callback.
func (e *Engine) ScanTreeOpts(ctx context.Context, root string, lim Limits, budget module.Budget, onFinding func(FileResult), opts ScanOptions) Summary {
	lim = lim.withDefaults()
	start := time.Now()
	sum := Summary{Root: root}
	w := &walker{ctx: ctx, eng: e, lim: lim, budget: budget, sum: &sum,
		deadline: start.Add(lim.MaxDuration), visited: map[string]bool{}, onFile: onFinding,
		sleep: time.Sleep, opts: opts}
	w.sb.cache = opts.Cache
	w.sb.pace = func() bool { return w.waitBudget() == nil }
	if opts.ResumeAfter != "" {
		if rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(opts.ResumeAfter)); err == nil && rel != "." && !strings.HasPrefix(rel, "..") {
			w.resume = strings.Split(rel, string(filepath.Separator))
			w.resuming = true
			sum.ResumedAfter = opts.ResumeAfter
		}
	}
	excl := append(append([]string(nil), lim.Exclusions...), systemExclusions()...)
	w.lim.Exclusions = excl

	root = filepath.Clean(root)
	fi, err := os.Stat(root) // the root itself is followed even if it is a link
	switch {
	case err != nil:
		sum.Errors++
		sum.StopReason = "cannot stat root: " + err.Error()
	case excluded(root, excl):
		sum.StopReason = "root is excluded by policy"
	case fi.IsDir():
		if real, err := filepath.EvalSymlinks(root); err == nil {
			w.visited[real] = true
		}
		if err := w.walkDir(root, 0); err != nil && !errors.Is(err, errStop) {
			sum.StopReason = err.Error()
		}
	default:
		_ = w.file(root)
	}
	sum.Duration = time.Since(start)
	return sum
}

func (w *walker) stop(reason string) error {
	w.sum.Truncated = true
	if w.sum.StopReason == "" {
		w.sum.StopReason = reason
	}
	return errStop
}

// gate runs before every file: cancellation, deadline, file cap, and the
// resource governor.
func (w *walker) gate() error {
	if err := w.ctx.Err(); err != nil {
		return w.stop("cancelled")
	}
	if time.Now().After(w.deadline) {
		return w.stop("max_duration reached")
	}
	if w.sum.FilesScanned+w.sum.FilesSkipped+w.sum.Errors+w.sum.Cached >= w.lim.MaxFiles {
		return w.stop("max_files reached")
	}
	return w.waitBudget()
}

// waitBudget waits for the resource governor, up to BudgetWait.
func (w *walker) waitBudget() error {
	if w.budget == nil || w.budget.Allow() {
		return nil
	}
	waitUntil := time.Now().Add(w.lim.BudgetWait)
	backoff := 50 * time.Millisecond
	for !w.budget.Allow() {
		if time.Now().After(waitUntil) {
			return w.stop("resource budget unavailable")
		}
		if err := w.ctx.Err(); err != nil {
			return w.stop("cancelled")
		}
		w.sleep(backoff)
		if backoff < time.Second {
			backoff *= 2
		}
	}
	return nil
}

func (w *walker) walkDir(dir string, depth int) error {
	if depth > w.lim.MaxDepth {
		w.sum.DirsSkipped++
		return nil
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		w.sum.Errors++
		if len(ents) == 0 {
			return nil
		}
	}
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
	for _, ent := range ents {
		p := filepath.Join(dir, ent.Name())
		if w.resuming && depth < len(w.resume) {
			// Skip what the interrupted scan already did. Entries sort by
			// name, so everything before the checkpoint's component at
			// this depth is done; the component itself is a directory to
			// enter or the last file handled.
			switch c := w.resume[depth]; {
			case ent.Name() < c:
				continue
			case ent.Name() == c && depth == len(w.resume)-1:
				w.resuming = false
				continue
			case ent.Name() == c && ent.IsDir():
				// descend below, still resuming
			default:
				w.resuming = false
			}
		}
		if excluded(p, w.lim.Exclusions) {
			if ent.IsDir() {
				w.sum.DirsSkipped++
			} else {
				w.sum.FilesSkipped++
			}
			continue
		}
		mode := ent.Type()
		if mode&os.ModeSymlink != 0 {
			if !w.lim.FollowSymlinks {
				w.sum.FilesSkipped++
				continue
			}
			// Never follow a link to a share or device (SR-04): stat on
			// it would already authenticate to the remote host.
			if target, err := os.Readlink(p); err != nil || remotePrefix(target) || driveIsRemote(target) {
				w.sum.FilesSkipped++
				continue
			}
			fi, err := os.Stat(p)
			if err != nil {
				w.sum.Errors++ // dangling link or loop
				continue
			}
			mode = fi.Mode().Type()
		}
		switch {
		case mode.IsDir():
			real, err := filepath.EvalSymlinks(p)
			if err != nil {
				w.sum.Errors++
				continue
			}
			if w.visited[real] {
				w.sum.DirsSkipped++ // symlink loop or second path to the same directory
				continue
			}
			w.visited[real] = true
			if err := w.walkDir(p, depth+1); err != nil {
				return err
			}
		case mode.IsRegular():
			if err := w.file(p); err != nil {
				return err
			}
		default:
			w.sum.FilesSkipped++ // devices, sockets, fifos
		}
	}
	return nil
}

func (w *walker) file(p string) error {
	if err := w.gate(); err != nil {
		return err
	}
	r := w.eng.ScanFile(p, w.lim, &w.sb)
	w.sum.LastPath = p
	if w.opts.Progress != nil {
		defer w.opts.Progress(w.sum)
	}
	switch r.Verdict {
	case VerdictSkipped:
		w.sum.FilesSkipped++
		return nil
	case VerdictError:
		w.sum.Errors++
		return nil
	}
	if r.Cached {
		w.sum.Cached++
		return nil
	}
	w.sum.FilesScanned++
	w.sum.BytesScanned += r.Size
	switch r.Verdict {
	case VerdictAllowed:
		w.sum.Allowlisted++
	case VerdictMalicious:
		w.sum.Malicious++
	case VerdictSuspicious:
		w.sum.Suspicious++
	case VerdictIncomplete:
		w.sum.Incomplete++
	}
	if r.Flagged() {
		if len(w.sum.Findings) < w.lim.MaxFindings {
			w.sum.Findings = append(w.sum.Findings, r)
			if w.onFile != nil {
				w.onFile(r)
			}
		} else {
			w.sum.Truncated = true
		}
	}
	return nil
}
