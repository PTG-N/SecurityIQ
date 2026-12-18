// Package tiset parses and queries the threat-intelligence indicator set
// (ARTIFACT_KIND_INDICATOR_SET, format securityiq.indicator-set/v1;
// docs/agent/THREAT-INTEL.md 3.1, docs/agent/CONTRACTS.md "Indicator set").
//
// The set is read only through module.VerifiedArtefacts (the command-key
// signature is checked on every read). Parsing is strict and bounded: one
// malformed line, a count that does not match the header or a cap exceeded
// refuses the whole set. Memory is compact: hashes in sorted fixed-size
// arrays, domains in a sorted slice, addresses in sorted slices grouped by
// prefix length, so lookups are binary searches and nothing is a map of
// strings. One parsed copy per version is shared by every module (Shared).
package tiset

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/module"
)

// Format is the first line of every indicator set.
const Format = "securityiq.indicator-set/v1"

// Modes of a layer.
const (
	ModeOff   = "off"
	ModeAudit = "audit"
	ModeBlock = "block"
)

// Caps. A set over any cap is refused.
const (
	MaxSHA256   = 500_000
	MaxSHA1     = 100_000
	MaxMD5      = 100_000
	MaxDomains  = 200_000
	MaxIPs      = 100_000
	MaxAllow    = 10_000 // per allow type
	MaxBytes    = 48 << 20
	maxLineLen  = 512
	maxHeaderLn = 8192
)

// Layer is one protection layer's switch.
type Layer struct {
	Mode          string `json:"mode"`
	MinConfidence int    `json:"min_confidence"`
}

// Active reports whether the layer does anything.
func (l Layer) Active() bool { return l.Mode == ModeAudit || l.Mode == ModeBlock }

// Block reports whether the layer blocks (otherwise it audits or is off).
func (l Layer) Block() bool { return l.Mode == ModeBlock }

// Layers holds the three layers' switches.
type Layers struct {
	Hash   Layer `json:"hash"`
	Domain Layer `json:"domain"`
	IP     Layer `json:"ip"`
}

// Header is the second line of the set.
type Header struct {
	Version  string         `json:"version"`
	IssuedAt string         `json:"issued_at"`
	Layers   Layers         `json:"layers"`
	Counts   map[string]int `json:"counts"`
}

// Line types.
var lineTypes = []string{"sha256", "sha1", "md5", "domain", "ip",
	"allow-sha256", "allow-sha1", "allow-md5", "allow-domain", "allow-ip"}

type h32 struct {
	k [32]byte
	s uint8
}
type h20 struct {
	k [20]byte
	s uint8
}
type h16 struct {
	k [16]byte
	s uint8
}
type dom struct {
	n string
	s uint8
}
type addr struct {
	a netip.Addr
	s uint8
}

// prefixes holds addresses grouped by prefix length; each group is sorted
// by the masked address, so a lookup masks the address once per length and
// binary-searches.
type prefixes struct {
	bits  []int // distinct prefix lengths, IPv4 lengths for 4-byte addrs and IPv6 lengths for 16-byte ones
	v4    map[int][]addr
	v6    map[int][]addr
	count int
}

func newPrefixes() *prefixes { return &prefixes{v4: map[int][]addr{}, v6: map[int][]addr{}} }

func (p *prefixes) add(pf netip.Prefix, s uint8) {
	pf = pf.Masked()
	m := p.v6
	if pf.Addr().Is4() {
		m = p.v4
	}
	m[pf.Bits()] = append(m[pf.Bits()], addr{pf.Addr(), s})
	p.count++
}

func (p *prefixes) finish() {
	for _, m := range []map[int][]addr{p.v4, p.v6} {
		for b, l := range m {
			sort.Slice(l, func(i, j int) bool { return l[i].a.Less(l[j].a) })
			// De-duplicate, keeping the highest score.
			out := l[:0]
			for _, x := range l {
				if n := len(out); n > 0 && out[n-1].a == x.a {
					if x.s > out[n-1].s {
						out[n-1].s = x.s
					}
					continue
				}
				out = append(out, x)
			}
			m[b] = out
		}
	}
}

// match returns the most specific prefix covering a, with its score.
func (p *prefixes) match(a netip.Addr) (netip.Prefix, uint8, bool) {
	if p == nil || !a.IsValid() {
		return netip.Prefix{}, 0, false
	}
	a = a.Unmap()
	m, max := p.v6, 128
	if a.Is4() {
		m, max = p.v4, 32
	}
	for b := max; b >= 0; b-- {
		l := m[b]
		if len(l) == 0 {
			continue
		}
		pf, err := a.Prefix(b)
		if err != nil {
			continue
		}
		k := pf.Addr()
		i := sort.Search(len(l), func(i int) bool { return !l[i].a.Less(k) })
		if i < len(l) && l[i].a == k {
			return pf, l[i].s, true
		}
	}
	return netip.Prefix{}, 0, false
}

// all returns every prefix with a score at or above min.
func (p *prefixes) all(min int) []netip.Prefix {
	var out []netip.Prefix
	for _, m := range []map[int][]addr{p.v4, p.v6} {
		bits := make([]int, 0, len(m))
		for b := range m {
			bits = append(bits, b)
		}
		sort.Ints(bits)
		for _, b := range bits {
			for _, x := range m[b] {
				if int(x.s) >= min {
					out = append(out, netip.PrefixFrom(x.a, b))
				}
			}
		}
	}
	return out
}

// Set is one parsed indicator set.
type Set struct {
	Header
	sha256, allow256 []h32
	sha1, allow1     []h20
	md5, allow5      []h16
	domains, allowD  []dom
	ips, allowIP     *prefixes
}

// Version returns the set version ("" for nil).
func (s *Set) Version() string {
	if s == nil {
		return ""
	}
	return s.Header.Version
}

// Count returns the number of indicators (not allow entries) of a line type.
func (s *Set) Count(t string) int {
	if s == nil {
		return 0
	}
	switch t {
	case "sha256":
		return len(s.sha256)
	case "sha1":
		return len(s.sha1)
	case "md5":
		return len(s.md5)
	case "domain":
		return len(s.domains)
	case "ip":
		return s.ips.count
	}
	return 0
}

// Summary is a short description for health details.
func (s *Set) Summary() string {
	if s == nil {
		return "no indicator set"
	}
	return fmt.Sprintf("indicators:%s (%d hashes, %d domains, %d ips)", s.Header.Version,
		len(s.sha256)+len(s.sha1)+len(s.md5), len(s.domains), s.ips.count)
}

func validLayer(l Layer, name string) error {
	switch l.Mode {
	case ModeOff, ModeAudit, ModeBlock:
	default:
		return fmt.Errorf("layer %s: mode %q must be off, audit or block", name, l.Mode)
	}
	if l.MinConfidence < 0 || l.MinConfidence > 100 {
		return fmt.Errorf("layer %s: min_confidence must be 0-100", name)
	}
	return nil
}

var domainLabelOK = func(l string) bool {
	if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// ValidDomain reports whether d is a lowercase domain name of at least two labels.
func ValidDomain(d string) bool {
	if len(d) == 0 || len(d) > 253 || !strings.Contains(d, ".") {
		return false
	}
	for _, l := range strings.Split(d, ".") {
		if !domainLabelOK(l) {
			return false
		}
	}
	return true
}

// ParsePrefix parses an address or CIDR block within the set's limits
// (IPv4 at least /8, IPv6 at least /16).
func ParsePrefix(v string) (netip.Prefix, error) {
	var pf netip.Prefix
	if strings.Contains(v, "/") {
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return pf, fmt.Errorf("%q is not a CIDR block", v)
		}
		pf = p
	} else {
		a, err := netip.ParseAddr(v)
		if err != nil || a.Zone() != "" {
			return pf, fmt.Errorf("%q is not an IP address", v)
		}
		a = a.Unmap()
		pf = netip.PrefixFrom(a, a.BitLen())
	}
	if pf.Addr().Zone() != "" {
		return pf, fmt.Errorf("%q has a zone", v)
	}
	if pf.Addr().Is4In6() {
		pf = netip.PrefixFrom(pf.Addr().Unmap(), pf.Bits()-96)
	}
	if pf.Addr().Is4() && pf.Bits() < 8 || pf.Addr().Is6() && pf.Bits() < 16 {
		return pf, fmt.Errorf("%q is wider than allowed (IPv4 /8, IPv6 /16)", v)
	}
	if pf != pf.Masked() {
		return pf, fmt.Errorf("%q has host bits set", v)
	}
	return pf, nil
}

func decodeHex(v string, n int) ([]byte, error) {
	if len(v) != n*2 {
		return nil, fmt.Errorf("%q is not %d hex bytes", v, n)
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return nil, fmt.Errorf("%q is not lowercase hex", v)
		}
	}
	return hex.DecodeString(v)
}

// Parse reads a set. version is the artefact version the agent installed; it
// must equal the header's version.
func Parse(data []byte, version string) (*Set, error) {
	if len(data) > MaxBytes {
		return nil, fmt.Errorf("indicator set: larger than %d bytes", MaxBytes)
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 4096), maxHeaderLn)
	line := 0
	next := func() (string, bool) {
		if !sc.Scan() {
			return "", false
		}
		line++
		return sc.Text(), true
	}
	first, ok := next()
	if !ok || first != Format {
		return nil, fmt.Errorf("indicator set: first line must be %q", Format)
	}
	hdrLine, ok := next()
	if !ok {
		return nil, errors.New("indicator set: no header")
	}
	s := &Set{ips: newPrefixes(), allowIP: newPrefixes()}
	dec := json.NewDecoder(strings.NewReader(hdrLine))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s.Header); err != nil {
		return nil, fmt.Errorf("indicator set: header: %v", err)
	}
	if s.Header.Version == "" || (version != "" && s.Header.Version != version) {
		return nil, fmt.Errorf("indicator set: header version %q does not match the artefact version %q", s.Header.Version, version)
	}
	if _, err := time.Parse(time.RFC3339, s.Header.IssuedAt); err != nil {
		return nil, errors.New("indicator set: issued_at must be RFC 3339")
	}
	for name, l := range map[string]Layer{"hash": s.Layers.Hash, "domain": s.Layers.Domain, "ip": s.Layers.IP} {
		if err := validLayer(l, name); err != nil {
			return nil, fmt.Errorf("indicator set: %v", err)
		}
	}
	for k := range s.Header.Counts {
		known := false
		for _, t := range lineTypes {
			known = known || k == t
		}
		if !known {
			return nil, fmt.Errorf("indicator set: counts has unknown type %q", k)
		}
	}
	got := map[string]int{}
	limit := map[string]int{"sha256": MaxSHA256, "sha1": MaxSHA1, "md5": MaxMD5, "domain": MaxDomains, "ip": MaxIPs}
	for {
		ln, ok := next()
		if !ok {
			break
		}
		if len(ln) > maxLineLen {
			return nil, fmt.Errorf("indicator set: line %d longer than %d bytes", line, maxLineLen)
		}
		if ln == "" {
			continue
		}
		f := strings.Split(ln, " ")
		t := f[0]
		allow := strings.HasPrefix(t, "allow-")
		want := 3
		if allow {
			want = 2
		}
		if len(f) != want {
			return nil, fmt.Errorf("indicator set: line %d: want %d fields", line, want)
		}
		var score uint8
		if !allow {
			n, err := strconv.Atoi(f[2])
			if err != nil || n < 0 || n > 100 {
				return nil, fmt.Errorf("indicator set: line %d: score must be 0-100", line)
			}
			score = uint8(n)
		}
		got[t]++
		if allow && got[t] > MaxAllow {
			return nil, fmt.Errorf("indicator set: more than %d %s entries", MaxAllow, t)
		}
		if !allow && limit[t] > 0 && got[t] > limit[t] {
			return nil, fmt.Errorf("indicator set: more than %d %s indicators", limit[t], t)
		}
		v := f[1]
		bad := func(err error) (*Set, error) {
			return nil, fmt.Errorf("indicator set: line %d (%s): %v", line, t, err)
		}
		switch strings.TrimPrefix(t, "allow-") {
		case "sha256":
			b, err := decodeHex(v, 32)
			if err != nil {
				return bad(err)
			}
			var e h32
			copy(e.k[:], b)
			e.s = score
			if allow {
				s.allow256 = append(s.allow256, e)
			} else {
				s.sha256 = append(s.sha256, e)
			}
		case "sha1":
			b, err := decodeHex(v, 20)
			if err != nil {
				return bad(err)
			}
			var e h20
			copy(e.k[:], b)
			e.s = score
			if allow {
				s.allow1 = append(s.allow1, e)
			} else {
				s.sha1 = append(s.sha1, e)
			}
		case "md5":
			b, err := decodeHex(v, 16)
			if err != nil {
				return bad(err)
			}
			var e h16
			copy(e.k[:], b)
			e.s = score
			if allow {
				s.allow5 = append(s.allow5, e)
			} else {
				s.md5 = append(s.md5, e)
			}
		case "domain":
			if !ValidDomain(v) {
				return bad(fmt.Errorf("%q is not a lowercase domain name", v))
			}
			if allow {
				s.allowD = append(s.allowD, dom{v, 0})
			} else {
				s.domains = append(s.domains, dom{v, score})
			}
		case "ip":
			pf, err := ParsePrefix(v)
			if err != nil {
				return bad(err)
			}
			if allow {
				s.allowIP.add(pf, 0)
			} else {
				s.ips.add(pf, score)
			}
		default:
			return nil, fmt.Errorf("indicator set: line %d: unknown type %q", line, t)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("indicator set: line %d: %v", line+1, err)
	}
	for _, t := range lineTypes {
		if got[t] != s.Header.Counts[t] {
			return nil, fmt.Errorf("indicator set: %d %s lines, header counts %d", got[t], t, s.Header.Counts[t])
		}
	}
	sort.Slice(s.sha256, func(i, j int) bool { return bytes.Compare(s.sha256[i].k[:], s.sha256[j].k[:]) < 0 })
	sort.Slice(s.allow256, func(i, j int) bool { return bytes.Compare(s.allow256[i].k[:], s.allow256[j].k[:]) < 0 })
	sort.Slice(s.sha1, func(i, j int) bool { return bytes.Compare(s.sha1[i].k[:], s.sha1[j].k[:]) < 0 })
	sort.Slice(s.allow1, func(i, j int) bool { return bytes.Compare(s.allow1[i].k[:], s.allow1[j].k[:]) < 0 })
	sort.Slice(s.md5, func(i, j int) bool { return bytes.Compare(s.md5[i].k[:], s.md5[j].k[:]) < 0 })
	sort.Slice(s.allow5, func(i, j int) bool { return bytes.Compare(s.allow5[i].k[:], s.allow5[j].k[:]) < 0 })
	sort.Slice(s.domains, func(i, j int) bool { return s.domains[i].n < s.domains[j].n })
	sort.Slice(s.allowD, func(i, j int) bool { return s.allowD[i].n < s.allowD[j].n })
	s.ips.finish()
	s.allowIP.finish()
	return s, nil
}

func find32(l []h32, k [32]byte) (uint8, bool) {
	i := sort.Search(len(l), func(i int) bool { return bytes.Compare(l[i].k[:], k[:]) >= 0 })
	if i < len(l) && l[i].k == k {
		return l[i].s, true
	}
	return 0, false
}

func find20(l []h20, k [20]byte) (uint8, bool) {
	i := sort.Search(len(l), func(i int) bool { return bytes.Compare(l[i].k[:], k[:]) >= 0 })
	if i < len(l) && l[i].k == k {
		return l[i].s, true
	}
	return 0, false
}

func find16(l []h16, k [16]byte) (uint8, bool) {
	i := sort.Search(len(l), func(i int) bool { return bytes.Compare(l[i].k[:], k[:]) >= 0 })
	if i < len(l) && l[i].k == k {
		return l[i].s, true
	}
	return 0, false
}

func findDomain(l []dom, name string) (string, uint8, bool) {
	for n := name; n != ""; {
		i := sort.Search(len(l), func(i int) bool { return l[i].n >= n })
		if i < len(l) && l[i].n == n {
			return n, l[i].s, true
		}
		j := strings.IndexByte(n, '.')
		if j < 0 {
			break
		}
		n = n[j+1:]
	}
	return "", 0, false
}

// HasSHA1 and HasMD5 report whether the set holds indicators or allow
// entries of that type, i.e. whether a scanner should compute the digest.
func (s *Set) HasSHA1() bool { return s != nil && len(s.sha1)+len(s.allow1) > 0 }
func (s *Set) HasMD5() bool  { return s != nil && len(s.md5)+len(s.allow5) > 0 }

// Hit is one indicator match.
type Hit struct {
	Type  string // sha256, sha1, md5, domain, ip
	Value string // the indicator as listed (domain or prefix for parents and blocks)
	Score int
}

// HashDigests are the digests a caller has; zero arrays with Has* false are skipped.
type HashDigests struct {
	SHA256          [32]byte
	SHA1            [20]byte
	MD5             [16]byte
	HasSHA1, HasMD5 bool
}

// LookupHash returns the hash indicator a file matches. allowed is true when
// any digest is allow-listed (allow wins; hit is then nil).
func (s *Set) LookupHash(d HashDigests) (allowed bool, hit *Hit) {
	if s == nil {
		return false, nil
	}
	if _, ok := find32(s.allow256, d.SHA256); ok {
		return true, nil
	}
	if d.HasSHA1 {
		if _, ok := find20(s.allow1, d.SHA1); ok {
			return true, nil
		}
	}
	if d.HasMD5 {
		if _, ok := find16(s.allow5, d.MD5); ok {
			return true, nil
		}
	}
	if sc, ok := find32(s.sha256, d.SHA256); ok {
		return false, &Hit{"sha256", hex.EncodeToString(d.SHA256[:]), int(sc)}
	}
	if d.HasSHA1 {
		if sc, ok := find20(s.sha1, d.SHA1); ok {
			return false, &Hit{"sha1", hex.EncodeToString(d.SHA1[:]), int(sc)}
		}
	}
	if d.HasMD5 {
		if sc, ok := find16(s.md5, d.MD5); ok {
			return false, &Hit{"md5", hex.EncodeToString(d.MD5[:]), int(sc)}
		}
	}
	return false, nil
}

// LookupDomain matches a name and its parents on label boundaries.
func (s *Set) LookupDomain(name string) (allowed bool, hit *Hit) {
	if s == nil {
		return false, nil
	}
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if _, _, ok := findDomain(s.allowD, name); ok {
		return true, nil
	}
	if n, sc, ok := findDomain(s.domains, name); ok {
		return false, &Hit{"domain", n, int(sc)}
	}
	return false, nil
}

// LookupIP matches an address against indicator addresses and blocks.
func (s *Set) LookupIP(a netip.Addr) (allowed bool, hit *Hit) {
	if s == nil {
		return false, nil
	}
	if _, _, ok := s.allowIP.match(a); ok {
		return true, nil
	}
	if pf, sc, ok := s.ips.match(a); ok {
		v := pf.Addr().String()
		if pf.Bits() != pf.Addr().BitLen() {
			v = pf.String()
		}
		return false, &Hit{"ip", v, int(sc)}
	}
	return false, nil
}

// IPPrefixes returns indicator addresses and blocks with a score at or above
// min, minus every one an allow entry covers or overlaps, sorted, at most max.
func (s *Set) IPPrefixes(min, max int) (out []netip.Prefix, dropped int) {
	if s == nil {
		return nil, 0
	}
	allow := s.allowIP.all(0)
	for _, p := range s.ips.all(min) {
		skip := false
		for _, a := range allow {
			if a.Overlaps(p) {
				skip = true
				break
			}
		}
		if skip {
			dropped++
			continue
		}
		if len(out) >= max {
			dropped++
			continue
		}
		out = append(out, p)
	}
	return out, dropped
}

// Cache holds the parsed set of the newest version that verified and parsed.
type Cache struct {
	mu        sync.Mutex
	cur       *Set
	failedVer string
	failedErr error
}

// Shared is the process-wide cache every module uses, so one copy of a set
// is in memory whatever the number of readers.
var Shared = &Cache{}

// Load reads the current artefact through module.VerifiedArtefacts and
// returns the parsed set. (nil, nil) means no set is installed. On an error
// (no capability, a set that does not verify or parse) the error is
// returned together with the last good set, which callers keep using.
func (c *Cache) Load(rt module.Runtime) (*Set, error) {
	va, ok := rt.(module.VerifiedArtefacts)
	if !ok {
		return c.current(), errors.New("indicator set: the runtime cannot serve verified artefacts")
	}
	data, version, err := va.ReadVerifiedArtefact(module.ArtefactIndicatorSet)
	if errors.Is(err, module.ErrNoArtefact) {
		return nil, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		return c.cur, fmt.Errorf("indicator set: %v", err)
	}
	if c.cur != nil && c.cur.Header.Version == version {
		return c.cur, nil
	}
	if c.failedVer == version && c.failedErr != nil {
		return c.cur, c.failedErr
	}
	s, err := Parse(data, version)
	if err != nil {
		c.failedVer, c.failedErr = version, err
		return c.cur, err
	}
	c.cur, c.failedVer, c.failedErr = s, "", nil
	return s, nil
}

func (c *Cache) current() *Set {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cur
}
