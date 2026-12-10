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
// with the resource governor. When a limit is hit the archive is reported
// as incomplete and what was scanned so far still counts.

// RuleArchiveBomb is the finding raised when an archive expands past
// ArchiveLimits.MaxRatio times its size on disk.
const RuleArchiveBomb = "SIQ.Heuristics.Archive.Bomb"

// ArchiveLimits bound the expansion of one file on disk.
type ArchiveLimits struct {
	Disabled    bool
	MaxDepth    int           // nesting levels followed (1 = members of the file itself)
	MaxMembers  int           // members across all levels
	MaxTotal    int64         // decompressed bytes across all members
	MaxMember   int64         // larger members are skipped
	MaxRatio    int64         // decompressed bytes / bytes on disk
	MaxDuration time.Duration // per file on disk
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
	Incomplete string `json:"incomplete,omitempty"` // first limit hit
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

func (s *archScan) stop(reason string) error {
	if !s.halt {
		s.halt = true
		s.info.Incomplete = reason
	}
	return errArchStop
}

func (s *archScan) bomb(detail string) error {
	s.findings = append(s.findings, Finding{Source: "heuristic", Rule: RuleArchiveBomb,
		Description: "archive expands beyond its limits: " + detail, Severity: events.SevMedium,
		Technique: "T1499", Tactic: "impact"})
	return s.stop(detail)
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
		return n, s.stop(fmt.Sprintf("more than %d decompressed bytes", s.al.MaxTotal))
	}
	if s.now().After(s.deadline) {
		return n, s.stop("archive time budget spent")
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
	res.Findings = dropContainerEchoes(append(res.Findings, s.findings...))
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
			return nil
		}
		for _, zf := range zr.File {
			if zf.FileInfo().IsDir() {
				continue
			}
			name := prefix + cleanMemberName(zf.Name)
			if zf.Flags&1 != 0 {
				s.info.Encrypted++
				continue
			}
			if zf.CompressedSize64 > 0 && zf.UncompressedSize64/zf.CompressedSize64 > uint64(s.al.MaxRatio) &&
				zf.UncompressedSize64 > ratioSlack {
				return s.bomb(fmt.Sprintf("member %s declares a %dx ratio", name, zf.UncompressedSize64/zf.CompressedSize64))
			}
			if zf.UncompressedSize64 > uint64(s.al.MaxMember) {
				s.info.Skipped++
				continue
			}
			rc, err := zf.Open()
			if err != nil {
				s.info.Skipped++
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
				return nil
			}
			if h.Typeflag != tar.TypeReg {
				continue
			}
			if h.Size > s.al.MaxMember {
				s.info.Skipped++
				continue
			}
			if err := s.member(tr, prefix+cleanMemberName(h.Name), depth); err != nil {
				return err
			}
		}
	}
	return nil
}

// member scans one decompressed member: hash, rules, and expansion when
// it is itself an archive.
func (s *archScan) member(r io.Reader, name string, depth int) error {
	s.info.Members++
	if s.info.Members > s.al.MaxMembers {
		return s.stop(fmt.Sprintf("more than %d members", s.al.MaxMembers))
	}
	if s.now().After(s.deadline) {
		return s.stop("archive time budget spent")
	}
	if s.sb.pace != nil && !s.sb.pace() {
		return s.stop("resource budget unavailable")
	}
	br := bufio.NewReaderSize(&countReader{r: r, s: s}, 4096)
	head, _ := br.Peek(512)
	if s.halt {
		return errArchStop
	}
	inner := archiveFormat(head)
	if inner != "" && depth >= s.al.MaxDepth {
		s.info.Skipped++
		if s.info.Incomplete == "" {
			s.info.Incomplete = fmt.Sprintf("nesting deeper than %d", s.al.MaxDepth)
		}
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
