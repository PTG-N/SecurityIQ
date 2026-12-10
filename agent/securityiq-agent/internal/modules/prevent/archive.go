package prevent

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"

	"github.com/securityiq/agent/internal/events"
)

// Archive scanning: zip, gzip and tar members are decompressed as streams
// (zip through a ReaderAt) and each member is hashed and matched like a
// file. Nested archives are followed up to ArchiveLimits.MaxDepth. Every
// byte decompressed counts against a total cap, a ratio to the size of the
// file on disk (zip bombs), and a per-file time budget; members are paced
// with the resource governor. When a limit is hit, or a member is skipped
// (too large, corrupt, encrypted, nested too deep), what was scanned so far
// still counts but the file is never reported clean (SR2-08): the verdict is
// "incomplete" unless a detection makes it suspicious or malicious, and
// ArchiveInfo.Reasons says why. With archives.unscannable "report" (the
// default) a SIQ.Heuristics.Archive.Incomplete (low) and/or
// SIQ.Heuristics.Archive.Encrypted (low, medium for an executable or script
// member) finding is raised; "ignore" raises neither but keeps the verdict.

// RuleArchiveBomb is the finding raised when an archive expands past
// ArchiveLimits.MaxRatio times its size on disk.
const RuleArchiveBomb = "SIQ.Heuristics.Archive.Bomb"

// RuleArchiveIncomplete is raised when a limit or a skipped member left part
// of an archive uninspected (SR2-08).
const RuleArchiveIncomplete = "SIQ.Heuristics.Archive.Incomplete"

// RuleArchiveEncrypted is raised when an archive holds encrypted members,
// which cannot be inspected (SR2-08).
const RuleArchiveEncrypted = "SIQ.Heuristics.Archive.Encrypted"

// Reasons an archive could not be fully inspected (ArchiveInfo.Reasons).
const (
	ReasonSize      = "size"      // total or per-member decompressed size, or a nested zip too large to expand
	ReasonRatio     = "ratio"     // expansion ratio (also raises RuleArchiveBomb)
	ReasonDepth     = "depth"     // nesting deeper than max_depth
	ReasonTime      = "time"      // per-file time budget
	ReasonMembers   = "members"   // member count
	ReasonEncrypted = "encrypted" // encrypted member
	ReasonCorrupt   = "corrupt"   // unreadable container or member
	ReasonBudget    = "budget"    // resource governor refused
)

// unscannableRule reports whether rule is one of the findings that only
// say an archive was not fully inspected.
func unscannableRule(rule string) bool {
	return rule == RuleArchiveIncomplete || rule == RuleArchiveEncrypted
}

// ArchiveLimits bound the expansion of one file on disk.
type ArchiveLimits struct {
	Disabled    bool
	MaxDepth    int           // nesting levels followed (1 = members of the file itself)
	MaxMembers  int           // members across all levels
	MaxTotal    int64         // decompressed bytes across all members
	MaxMember   int64         // larger members are skipped
	MaxRatio    int64         // decompressed bytes / bytes on disk
	MaxDuration time.Duration // per file on disk
	// IgnoreUnscannable (archives.unscannable "ignore") suppresses the
	// Incomplete and Encrypted findings; the verdict is still incomplete.
	IgnoreUnscannable bool
}

// DefaultArchiveLimits fill zero fields.
var DefaultArchiveLimits = ArchiveLimits{
	MaxDepth:    3,
	MaxMembers:  1000,
	MaxTotal:    256 << 20,
	MaxMember:   64 << 20,
	MaxRatio:    100,
	MaxDuration: 30 * time.Second,
}

func (a ArchiveLimits) withDefaults() ArchiveLimits {
	d := DefaultArchiveLimits
	if a.MaxDepth <= 0 {
		a.MaxDepth = d.MaxDepth
	}
	if a.MaxMembers <= 0 {
		a.MaxMembers = d.MaxMembers
	}
	if a.MaxTotal <= 0 {
		a.MaxTotal = d.MaxTotal
	}
	if a.MaxMember <= 0 {
		a.MaxMember = d.MaxMember
	}
	if a.MaxRatio <= 0 {
		a.MaxRatio = d.MaxRatio
	}
	if a.MaxDuration <= 0 {
		a.MaxDuration = d.MaxDuration
	}
	return a
}

// ratioSlack lets small archives of highly compressible text (a 2 KB zip
// of a 1 MB log) expand without tripping the ratio check.
const ratioSlack = 1 << 20

// nestedZipCap is the largest nested zip held in memory to be expanded
// (zip needs random access). Larger nested zips are scanned as plain
// members: hashed and matched, not expanded.
const nestedZipCap = 8 << 20

// ArchiveInfo summarises the expansion of one file.
type ArchiveInfo struct {
	Format     string `json:"format"`
	Members    int    `json:"members"`
	Bytes      int64  `json:"bytes"`
	Encrypted  int    `json:"encrypted,omitempty"`
	Skipped    int    `json:"skipped,omitempty"`
	Incomplete string `json:"incomplete,omitempty"` // first limit hit or member skipped, in words
	// Reasons lists, once each and in order of occurrence, why part of the
	// archive was not inspected (Reason* constants). Empty means complete.
	Reasons []string `json:"reasons,omitempty"`
	// EncryptedNames are the first encrypted member names, for reporting.
	EncryptedNames []string `json:"encrypted_names,omitempty"`
}

// maxEncryptedNames caps ArchiveInfo.EncryptedNames.
const maxEncryptedNames = 8

// executableExt are member extensions that run or script when opened.
var executableExt = map[string]bool{
	".exe": true, ".dll": true, ".scr": true, ".com": true, ".pif": true, ".cpl": true, ".sys": true,
	".msi": true, ".msp": true, ".bat": true, ".cmd": true, ".ps1": true, ".psm1": true, ".vbs": true,
	".vbe": true, ".js": true, ".jse": true, ".wsf": true, ".wsh": true, ".hta": true, ".lnk": true,
	".jar": true, ".sh": true, ".py": true, ".pl": true, ".app": true, ".dmg": true, ".pkg": true,
	".iso": true, ".img": true, ".docm": true, ".xlsm": true, ".pptm": true, ".elf": true, ".so": true,
	".dylib": true,
}

func executableName(name string) bool {
	i := strings.LastIndexByte(name, '.')
	if i < 0 || strings.ContainsAny(name[i:], "/\\") {
		return false
	}
	return executableExt[strings.ToLower(name[i:])]
}

var errArchStop = errors.New("archive limit")

type archScan struct {
	e        *Engine
	lim      Limits
	al       ArchiveLimits
	sb       *scanBuffer
	outer    string
	onDisk   int64
	deadline time.Time
	now      func() time.Time
	info     *ArchiveInfo
	findings []Finding
	halt     bool // a limit stopped the expansion
}

// note records that part of the archive was not inspected.
func (s *archScan) note(code, detail string) {
	if s.info.Incomplete == "" {
		s.info.Incomplete = detail
	}
	for _, r := range s.info.Reasons {
		if r == code {
			return
		}
	}
	s.info.Reasons = append(s.info.Reasons, code)
}

// stop halts the expansion; only the first limit is recorded, as later
// stops are its consequences.
func (s *archScan) stop(code, detail string) error {
	if !s.halt {
		s.halt = true
		s.note(code, detail)
	}
	return errArchStop
}

func (s *archScan) bomb(detail string) error {
	if !s.halt {
		s.findings = append(s.findings, Finding{Source: "heuristic", Rule: RuleArchiveBomb,
			Description: "archive expands beyond its limits: " + detail, Severity: events.SevMedium,
			Technique: "T1499", Tactic: "impact"})
	}
	return s.stop(ReasonRatio, detail)
}

// encrypted records an encrypted member, which cannot be inspected.
func (s *archScan) encrypted(name string) {
	s.info.Encrypted++
	if len(s.info.EncryptedNames) < maxEncryptedNames {
		s.info.EncryptedNames = append(s.info.EncryptedNames, name)
	}
	s.note(ReasonEncrypted, "encrypted member "+name)
}

// unscannableFindings returns the findings that say the archive was not
// fully inspected; none when complete or when the policy ignores them.
func (s *archScan) unscannableFindings() []Finding {
	if len(s.info.Reasons) == 0 || s.al.IgnoreUnscannable {
		return nil
	}
	var out []Finding
	var other []string
	for _, r := range s.info.Reasons {
		// A ratio stop already raised RuleArchiveBomb; encrypted members
		// get their own finding.
		if r != ReasonRatio && r != ReasonEncrypted {
			other = append(other, r)
		}
	}
	if len(other) > 0 {
		out = append(out, Finding{Source: "heuristic", Rule: RuleArchiveIncomplete,
			Description: fmt.Sprintf("archive not fully inspected (%s): %s", strings.Join(other, ", "), s.info.Incomplete),
			Severity:    events.SevLow, Technique: "T1027", Tactic: "defense-evasion"})
	}
	if s.info.Encrypted > 0 {
		sev, first := events.SevLow, s.info.EncryptedNames[0]
		for _, n := range s.info.EncryptedNames {
			if executableName(n) {
				sev, first = events.SevMedium, n
				break
			}
		}
		out = append(out, Finding{Source: "heuristic", Rule: RuleArchiveEncrypted,
			Description: fmt.Sprintf("%d encrypted archive member(s) could not be inspected", s.info.Encrypted),
			Severity:    sev, Member: first, Technique: "T1027.013", Tactic: "defense-evasion"})
	}
	return out
}

// countReader charges every decompressed byte to the scan and enforces the
// total, ratio and time limits as data flows.
type countReader struct {
	r io.Reader
	s *archScan
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	s := c.s
	s.info.Bytes += int64(n)
	if s.info.Bytes > s.al.MaxRatio*s.onDisk+ratioSlack {
		return n, s.bomb(fmt.Sprintf("expanded more than %dx its %d bytes on disk", s.al.MaxRatio, s.onDisk))
	}
	if s.info.Bytes > s.al.MaxTotal {
		return n, s.stop(ReasonSize, fmt.Sprintf("more than %d decompressed bytes", s.al.MaxTotal))
	}
	if s.now().After(s.deadline) {
		return n, s.stop(ReasonTime, "archive time budget spent")
	}
	return n, err
}

func archiveFormat(head []byte) string {
	switch {
	case len(head) >= 4 && (bytes.HasPrefix(head, []byte("PK\x03\x04")) || bytes.HasPrefix(head, []byte("PK\x05\x06"))):
		return "zip"
	case len(head) >= 3 && head[0] == 0x1f && head[1] == 0x8b && head[2] == 8:
		return "gzip"
	case len(head) >= 262 && bytes.Equal(head[257:262], []byte("ustar")):
		return "tar"
	}
	return ""
}

// cleanMemberName makes an untrusted member name safe to report.
func cleanMemberName(n string) string {
	n = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return '?'
		}
		return r
	}, n)
	if len(n) > 256 {
		n = n[:256] + "..."
	}
	if n == "" {
		n = "?"
	}
	return n
}

// scanArchive expands the file behind ra (size bytes, format f) and merges
// member findings into res.
func (e *Engine) scanArchive(res *FileResult, f string, ra io.ReaderAt, size int64, lim Limits, sb *scanBuffer) {
	al := lim.Archive.withDefaults()
	s := &archScan{e: e, lim: lim, al: al, sb: sb, outer: res.Path, onDisk: size,
		now: e.clock(), info: &ArchiveInfo{Format: f}}
	s.deadline = s.now().Add(al.MaxDuration)
	_ = s.container(f, ra, io.NewSectionReader(ra, 0, size), size, "", 1)
	res.Archive = s.info
	res.Findings = dropContainerEchoes(append(append(res.Findings, s.findings...), s.unscannableFindings()...))
}

// dropContainerEchoes removes a rule finding on a container (the file
// itself, Member "", or a nested archive member) when the same rule also
// matched a member inside that container. A stored (uncompressed) member
// leaves its bytes readable in the container, so the container's raw scan
// repeats the member's match; whether a writer stores or deflates a member
// is its own choice (Go 1.27's deflate stores small inputs that Go 1.24
// compresses). Reporting the match once, on the most specific member, keeps
// the result independent of that choice. A rule that matches the container
// but no member inside it (e.g. data appended after the archive) is kept,
// and hash findings are never dropped: they identify distinct content.
func dropContainerEchoes(fs []Finding) []Finding {
	inside := func(member, container string) bool {
		if container == "" {
			return member != ""
		}
		return strings.HasPrefix(member, container+"!")
	}
	kept := make([]Finding, 0, len(fs))
	for i, f := range fs {
		echo := false
		if f.Source == "yara" {
			for j, g := range fs {
				if j != i && g.Source == "yara" && g.Rule == f.Rule && inside(g.Member, f.Member) {
					echo = true
					break
				}
			}
		}
		if !echo {
			kept = append(kept, f)
		}
	}
	return kept
}

// container expands one archive at nesting level depth. ra is set for zip.
func (s *archScan) container(f string, ra io.ReaderAt, r io.Reader, size int64, prefix string, depth int) error {
	switch f {
	case "zip":
		zr, err := zip.NewReader(ra, size)
		// ErrInsecurePath (GODEBUG zipinsecurepath=0) comes with a usable
		// reader: names that escape a folder are a reason to look, not to
		// skip. Member names are only reported, never used as paths.
		if err != nil && !(errors.Is(err, zip.ErrInsecurePath) && zr != nil) {
			s.info.Skipped++
			s.note(ReasonCorrupt, "unreadable zip "+displayContainer(prefix))
			return nil
		}
		for _, zf := range zr.File {
			if zf.FileInfo().IsDir() {
				continue
			}
			name := prefix + cleanMemberName(zf.Name)
			if zf.Flags&1 != 0 {
				s.encrypted(name)
				continue
			}
			if zf.CompressedSize64 > 0 && zf.UncompressedSize64/zf.CompressedSize64 > uint64(s.al.MaxRatio) &&
				zf.UncompressedSize64 > ratioSlack {
				return s.bomb(fmt.Sprintf("member %s declares a %dx ratio", name, zf.UncompressedSize64/zf.CompressedSize64))
			}
			if zf.UncompressedSize64 > uint64(s.al.MaxMember) {
				s.info.Skipped++
				s.note(ReasonSize, fmt.Sprintf("member %s larger than %d bytes", name, s.al.MaxMember))
				continue
			}
			rc, err := zf.Open()
			if err != nil {
				s.info.Skipped++
				s.note(ReasonCorrupt, "unreadable member "+name)
				continue
			}
			err = s.member(rc, name, depth)
			rc.Close()
			if err != nil || s.halt {
				return errArchStop
			}
		}
	case "gzip":
		gz, err := gzip.NewReader(r)
		if err != nil {
			s.info.Skipped++
			s.note(ReasonCorrupt, "unreadable gzip "+displayContainer(prefix))
			return nil
		}
		defer gz.Close()
		gz.Multistream(false)
		inner := gz.Name
		if inner == "" {
			inner = "gunzip"
		}
		return s.member(gz, prefix+cleanMemberName(inner), depth)
	case "tar":
		tr := tar.NewReader(r)
		for {
			h, err := tr.Next()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				if s.halt {
					return errArchStop
				}
				s.info.Skipped++
				s.note(ReasonCorrupt, "unreadable tar "+displayContainer(prefix))
				return nil
			}
			if h.Typeflag != tar.TypeReg {
				continue
			}
			if h.Size > s.al.MaxMember {
				s.info.Skipped++
				s.note(ReasonSize, fmt.Sprintf("member %s larger than %d bytes", prefix+cleanMemberName(h.Name), s.al.MaxMember))
				continue
			}
			if err := s.member(tr, prefix+cleanMemberName(h.Name), depth); err != nil {
				return err
			}
		}
	}
	return nil
}

// displayContainer names a container for a message: the file itself or a
// nested member (prefix ends with '!').
func displayContainer(prefix string) string {
	if prefix == "" {
		return "file"
	}
	return strings.TrimSuffix(prefix, "!")
}

// member scans one decompressed member: hash, rules, and expansion when
// it is itself an archive.
func (s *archScan) member(r io.Reader, name string, depth int) error {
	s.info.Members++
	if s.info.Members > s.al.MaxMembers {
		return s.stop(ReasonMembers, fmt.Sprintf("more than %d members", s.al.MaxMembers))
	}
	if s.now().After(s.deadline) {
		return s.stop(ReasonTime, "archive time budget spent")
	}
	if s.sb.pace != nil && !s.sb.pace() {
		return s.stop(ReasonBudget, "resource budget unavailable")
	}
	br := bufio.NewReaderSize(&countReader{r: r, s: s}, 4096)
	head, _ := br.Peek(512)
	if s.halt {
		return errArchStop
	}
	inner := archiveFormat(head)
	if inner != "" && depth >= s.al.MaxDepth {
		s.info.Skipped++
		s.note(ReasonDepth, fmt.Sprintf("nesting deeper than %d", s.al.MaxDepth))
		inner = ""
	}
	switch inner {
	case "gzip", "tar":
		// Hash the member's own bytes while the nested reader consumes them.
		h := s.e.Hashes.newDigester()
		tee := io.TeeReader(br, h)
		if err := s.container(inner, nil, tee, 0, name+"!", depth+1); err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, tee)
		if s.halt {
			return errArchStop
		}
		s.judgeMember(name, h.sum(), nil, 0, true)
		return nil
	}
	// A leaf member, or a zip we may expand from memory.
	limit := s.lim.MaxScanBytes
	if inner == "zip" && limit < nestedZipCap {
		limit = nestedZipCap
	}
	h := s.e.Hashes.newDigester()
	buf := s.sb.member[:0]
	var total int64
	chunk := s.sb.memberChunk()
	for {
		n, err := br.Read(chunk)
		if n > 0 {
			h.Write(chunk[:n])
			if room := limit - int64(len(buf)); room > 0 {
				take := int64(n)
				if take > room {
					take = room
				}
				buf = append(buf, chunk[:take]...)
			}
			total += int64(n)
			if total > s.al.MaxMember {
				s.info.Skipped++
				s.note(ReasonSize, fmt.Sprintf("member %s larger than %d bytes", name, s.al.MaxMember))
				s.sb.member = buf[:0]
				return nil
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			s.sb.member = buf[:0]
			if s.halt {
				return errArchStop
			}
			s.info.Skipped++ // corrupt member: what was read is not judged
			s.note(ReasonCorrupt, "unreadable member "+name)
			return nil
		}
	}
	sum := h.sum()
	if inner == "zip" && total <= int64(len(buf)) {
		// Expand the nested zip from a private copy: buf is reused below.
		z := append([]byte(nil), buf...)
		s.sb.member = buf[:0]
		s.judgeMember(name, sum, z, total, false)
		return s.container("zip", bytes.NewReader(z), nil, int64(len(z)), name+"!", depth+1)
	}
	if inner == "zip" {
		s.info.Skipped++ // too large to expand in memory; scanned as a member
		s.note(ReasonSize, fmt.Sprintf("nested zip %s larger than %d bytes, not expanded", name, nestedZipCap))
	}
	content := buf
	if int64(len(content)) > s.lim.MaxScanBytes {
		content = content[:s.lim.MaxScanBytes]
	}
	s.judgeMember(name, sum, content, total, false)
	s.sb.member = buf[:0]
	return nil
}

// judgeMember applies hashes (and rules unless hashOnly) to one member.
func (s *archScan) judgeMember(name string, sum digests, content []byte, size int64, hashOnly bool) {
	r := FileResult{Path: s.outer + "!" + name, Size: size}
	if hashOnly {
		if allowed, b := s.e.Hashes.LookupDigests(sum); !allowed && b != nil {
			r.Findings = append(r.Findings, blockFinding(b))
		}
	} else {
		s.e.collect(&r, sum, content, nil, true)
	}
	for _, f := range r.Findings {
		f.Member = name
		f.MemberSHA256 = hex.EncodeToString(sum.sha256[:])
		s.findings = append(s.findings, f)
	}
}
