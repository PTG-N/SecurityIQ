package prevent

import (
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/securityiq/agent/internal/events"
)

// maxAtomLen caps the literal inserted into the automaton per string. Longer
// strings are verified in full after the atom hits.
const maxAtomLen = 16

// maxVerifySteps bounds the backtracking work for one candidate hit of a hex
// string with several jumps, so a hostile rule cannot stall a scan.
const maxVerifySteps = 1 << 12

// Jump verification work per buffer is capped at verifyBase + verifyPerByte
// per scanned byte. Past the cap, strings with jumps are no longer verified
// in that buffer (they count as not found), which keeps scanning linear.
const (
	verifyBase    = 1 << 20
	verifyPerByte = 16
)

var mitreRe = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)

// RuleSource is one named rule text, typically one .yar file or the payload
// of one signed yara_set artefact.
type RuleSource struct {
	Name string
	Text string
}

// RuleInfo is the public description of a compiled rule.
type RuleInfo struct {
	Name        string
	Tags        []string
	Meta        map[string]interface{}
	Description string
	Severity    events.Severity
	Technique   string
	Tactic      string
}

type compiledRule struct {
	RuleInfo
	cond    condNode
	strBase int
	nStr    int
	ids     []string
}

// variant is one concrete byte pattern for a string (ascii or wide).
type variant struct {
	str      int // global string index
	frags    []hexFrag
	jumps    []jumpRange
	nocase   bool
	atomFrag int
	atomOff  int
	atomLen  int
}

// RuleSet is a compiled, immutable set of rules. It is safe for concurrent
// use; per-scan state lives in a Matcher.
type RuleSet struct {
	rules    []*compiledRule
	nStrings int
	variants []variant
	ac       *automaton
}

// Rules returns the rules in the set, in source order.
func (rs *RuleSet) Rules() []RuleInfo {
	out := make([]RuleInfo, len(rs.rules))
	for i, r := range rs.rules {
		out[i] = r.RuleInfo
	}
	return out
}

// Len is the number of rules.
func (rs *RuleSet) Len() int { return len(rs.rules) }

// CompileRules parses and compiles rule sources into one RuleSet. Rule names
// must be unique across all sources. The first error aborts compilation.
func CompileRules(sources ...RuleSource) (*RuleSet, error) {
	rs := &RuleSet{}
	names := map[string]string{}
	for _, src := range sources {
		parsed, err := parseRules(src.Name, src.Text)
		if err != nil {
			return nil, err
		}
		for _, pr := range parsed {
			if prev, dup := names[pr.name]; dup {
				return nil, &SyntaxError{Source: src.Name, Line: pr.line, Col: 1,
					Msg: fmt.Sprintf("duplicate rule name %q (first defined in %s)", pr.name, prev)}
			}
			names[pr.name] = src.Name
			cr, err := compileRule(src.Name, pr, rs.nStrings)
			if err != nil {
				return nil, err
			}
			for i, s := range pr.strs {
				vs, err := buildVariants(s, rs.nStrings+i)
				if err != nil {
					return nil, &SyntaxError{Source: src.Name, Line: s.line, Col: s.col, Msg: err.Error()}
				}
				rs.variants = append(rs.variants, vs...)
			}
			rs.nStrings += len(pr.strs)
			rs.rules = append(rs.rules, cr)
		}
	}
	if len(rs.rules) == 0 {
		return nil, fmt.Errorf("rule set contains no rules")
	}
	spreadAtoms(rs.variants)
	atoms := make([][]byte, len(rs.variants))
	for i, v := range rs.variants {
		atoms[i] = atomBytes(v)
	}
	rs.ac = buildAutomaton(atoms)
	return rs, nil
}

func compileRule(srcName string, pr *parsedRule, base int) (*compiledRule, error) {
	cr := &compiledRule{cond: pr.cond, strBase: base, nStr: len(pr.strs)}
	cr.Name = pr.name
	cr.Tags = pr.tags
	cr.Meta = pr.meta
	cr.Severity = events.SevHigh
	bad := func(format string, a ...interface{}) error {
		return &SyntaxError{Source: srcName, Line: pr.line, Col: 1, Msg: fmt.Sprintf("rule %q: ", pr.name) + fmt.Sprintf(format, a...)}
	}
	metaStr := func(k string) (string, bool, error) {
		v, ok := pr.meta[k]
		if !ok {
			return "", false, nil
		}
		s, isStr := v.(string)
		if !isStr {
			return "", true, bad("meta %q must be a text string", k)
		}
		return s, true, nil
	}
	if d, ok, err := metaStr("description"); err != nil {
		return nil, err
	} else if ok {
		cr.Description = d
	}
	if s, ok, err := metaStr("severity"); err != nil {
		return nil, err
	} else if ok {
		switch sev := events.Severity(strings.ToLower(s)); sev {
		case events.SevCritical, events.SevHigh, events.SevMedium, events.SevLow, events.SevInfo:
			cr.Severity = sev
		default:
			return nil, bad("meta severity %q must be critical, high, medium, low or info", s)
		}
	}
	for _, k := range []string{"mitre_technique", "mitre"} {
		if s, ok, err := metaStr(k); err != nil {
			return nil, err
		} else if ok {
			if !mitreRe.MatchString(s) {
				return nil, bad("meta %s %q must look like T1059 or T1059.001", k, s)
			}
			cr.Technique = s
		}
	}
	if s, ok, err := metaStr("mitre_tactic"); err != nil {
		return nil, err
	} else if ok {
		cr.Tactic = s
	}
	for _, s := range pr.strs {
		cr.ids = append(cr.ids, s.id)
	}
	return cr, nil
}

func buildVariants(s *strDef, idx int) ([]variant, error) {
	var vs []variant
	if s.isHex {
		vs = append(vs, variant{str: idx, frags: s.frags, jumps: s.jumps})
	} else {
		if s.ascii {
			vs = append(vs, variant{str: idx, nocase: s.nocase,
				frags: []hexFrag{{b: s.text, wild: make([]bool, len(s.text))}}})
		}
		if s.wide {
			w := make([]byte, 0, 2*len(s.text))
			for _, c := range s.text {
				w = append(w, c, 0)
			}
			vs = append(vs, variant{str: idx, nocase: s.nocase,
				frags: []hexFrag{{b: w, wild: make([]bool, len(w))}}})
		}
	}
	for i := range vs {
		if err := chooseAtom(&vs[i]); err != nil {
			return nil, fmt.Errorf("string %s: %v", s.id, err)
		}
	}
	return vs, nil
}

// atomCand is a candidate literal for the automaton.
type atomCand struct {
	frag, off, n int
	quality      int
}

// atomQuality scores a literal: every byte counts, bytes that are common in
// files (00, 20, FF, CC, 90, CR, LF) count less, and distinct bytes count
// more, the same idea as YARA's atom quality.
func atomQuality(b []byte) int {
	q := 0
	var seen [256]bool
	distinct := 0
	for _, c := range b {
		switch c {
		case 0x00, 0x20, 0xFF, 0xCC, 0x90, 0x0A, 0x0D:
			q += 1
		default:
			q += 3
		}
		if !seen[c] {
			seen[c] = true
			distinct++
		}
	}
	return q + distinct
}

// candidates lists literal windows (up to maxAtomLen bytes) inside the
// runs of fixed bytes of a variant, best quality first.
func candidates(v *variant) []atomCand {
	var out []atomCand
	for fi, f := range v.frags {
		run := 0
		for i := 0; i <= len(f.b); i++ {
			if i < len(f.b) && !f.wild[i] {
				run++
				continue
			}
			if run >= minAtomLen {
				start := i - run
				n := run
				if n > maxAtomLen {
					n = maxAtomLen
				}
				for off := start; off+n <= i; off += 4 {
					fb := make([]byte, n)
					for k := range fb {
						fb[k] = foldTable[f.b[off+k]]
					}
					out = append(out, atomCand{frag: fi, off: off, n: n, quality: atomQuality(fb)})
					if off+n == i {
						break
					}
					if off+4+n > i {
						off = i - n - 4 // make the last window end at the run end
					}
				}
			}
			run = 0
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].quality > out[j].quality })
	return out
}

// chooseAtom picks the best-quality literal window as the atom.
func chooseAtom(v *variant) error {
	c := candidates(v)
	if len(c) == 0 {
		return fmt.Errorf("needs at least %d consecutive non-wildcard bytes to scan efficiently", minAtomLen)
	}
	v.atomFrag, v.atomOff, v.atomLen = c[0].frag, c[0].off, c[0].n
	return nil
}

// maxAtomShare is how many variants may share one atom before the compiler
// looks for a less crowded alternative. A crowded atom (say, "MZ" in a
// thousand PE rules) means every hit verifies every one of those strings.
const maxAtomShare = 4

// spreadAtoms moves variants off crowded atoms onto their next-best
// candidate when that candidate is less crowded and not much worse.
func spreadAtoms(vs []variant) {
	key := func(v *variant) string { return string(atomBytes(*v)) }
	count := map[string]int{}
	for i := range vs {
		count[key(&vs[i])]++
	}
	for i := range vs {
		v := &vs[i]
		cur := key(v)
		if count[cur] <= maxAtomShare || len(v.frags) == 0 {
			continue
		}
		best := -1
		bestCount := count[cur]
		curQ := atomQuality([]byte(cur))
		for ci, c := range candidates(v) {
			if c.quality*2 < curQ {
				continue // far worse literal: more automaton hits than it saves
			}
			fb := make([]byte, c.n)
			for k := range fb {
				fb[k] = foldTable[v.frags[c.frag].b[c.off+k]]
			}
			if n := count[string(fb)] + 1; n < bestCount {
				best, bestCount = ci, n
			}
		}
		if best < 0 {
			continue
		}
		c := candidates(v)[best]
		count[cur]--
		v.atomFrag, v.atomOff, v.atomLen = c.frag, c.off, c.n
		count[key(v)]++
	}
}

func atomBytes(v variant) []byte {
	f := v.frags[v.atomFrag]
	a := make([]byte, v.atomLen)
	for i := range a {
		a[i] = foldTable[f.b[v.atomOff+i]]
	}
	return a
}

// foldTable maps ASCII upper case to lower case and leaves other bytes alone.
var foldTable = func() (t [256]byte) {
	for i := range t {
		c := byte(i)
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		t[i] = c
	}
	return
}()

// ---- Aho–Corasick automaton ---------------------------------------------------
//
// The automaton runs over case-folded input so that nocase strings need no
// extra pass; every hit is then verified exactly, which restores case
// sensitivity for strings without nocase. Bytes are mapped to equivalence
// classes (bytes that never appear in an atom share class 0), which keeps
// the dense transition table small.

type automaton struct {
	cls   [256]uint16
	nc    int
	trans []int32 // state*nc + class -> next state
	outs  [][]int32
	hot   []int32 // encoded transitions used while scanning
}

func buildAutomaton(atoms [][]byte) *automaton {
	a := &automaton{}
	classOf := map[byte]uint16{}
	for _, at := range atoms {
		for _, b := range at {
			if _, ok := classOf[b]; !ok {
				classOf[b] = uint16(len(classOf) + 1)
			}
		}
	}
	a.nc = len(classOf) + 1
	for i := 0; i < 256; i++ {
		a.cls[i] = classOf[foldTable[i]]
	}
	newState := func() int32 {
		for i := 0; i < a.nc; i++ {
			a.trans = append(a.trans, -1)
		}
		a.outs = append(a.outs, nil)
		return int32(len(a.outs) - 1)
	}
	newState() // root
	for vi, at := range atoms {
		s := int32(0)
		for _, b := range at {
			c := int32(classOf[b])
			nx := a.trans[s*int32(a.nc)+c]
			if nx < 0 {
				nx = newState()
				a.trans[s*int32(a.nc)+c] = nx
			}
			s = nx
		}
		a.outs[s] = append(a.outs[s], int32(vi))
	}
	// BFS: compute failure links and complete the transition function.
	n := len(a.outs)
	fail := make([]int32, n)
	queue := make([]int32, 0, n)
	for c := 0; c < a.nc; c++ {
		nx := a.trans[c]
		if nx < 0 {
			a.trans[c] = 0
		} else {
			fail[nx] = 0
			queue = append(queue, nx)
		}
	}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		a.outs[s] = append(a.outs[s], a.outs[fail[s]]...)
		for c := int32(0); c < int32(a.nc); c++ {
			idx := s*int32(a.nc) + c
			nx := a.trans[idx]
			if nx < 0 {
				a.trans[idx] = a.trans[fail[s]*int32(a.nc)+c]
				continue
			}
			fail[nx] = a.trans[fail[s]*int32(a.nc)+c]
			queue = append(queue, nx)
		}
	}
	// Encode the table for the hot loop: each entry holds next*nc (so no
	// multiply per byte), negated minus one when the next state has outputs.
	a.hot = make([]int32, len(a.trans))
	for i, nx := range a.trans {
		v := nx * int32(a.nc)
		if len(a.outs[nx]) > 0 {
			v = -v - 1
		}
		a.hot[i] = v
	}
	a.trans = nil
	return a
}

// ---- matching -----------------------------------------------------------------

// Match is one rule that matched a buffer.
type Match struct {
	Rule    RuleInfo
	Strings []string // identifiers of the strings that matched
}

// Scan runs every rule against buf. filesize is the real size of the file,
// which may exceed len(buf) when content was truncated at the scan cap.
func (rs *RuleSet) Scan(buf []byte, filesize int64) []Match {
	return rs.ScanAt(buf, filesize, nil)
}

// ScanAt is Scan with access to the whole file through ra, for conditions
// that read past the scanned content (module fields of large executables,
// uintN at far offsets, math.entropy). ra may be nil.
func (rs *RuleSet) ScanAt(buf []byte, filesize int64, ra io.ReaderAt) []Match {
	found := make([]bool, rs.nStrings)
	rs.findStrings(buf, found)
	var out []Match
	ctx := newEvalCtx(buf, filesize, ra) // shared: executables are parsed once per file
	for _, r := range rs.rules {
		ctx.found = found[r.strBase : r.strBase+r.nStr]
		if r.cond.eval(ctx) {
			m := Match{Rule: r.RuleInfo}
			for i, f := range ctx.found {
				if f {
					m.Strings = append(m.Strings, r.ids[i])
				}
			}
			out = append(out, m)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return sevRank(out[i].Rule.Severity) > sevRank(out[j].Rule.Severity) })
	return out
}

func (rs *RuleSet) findStrings(buf []byte, found []bool) {
	if rs.nStrings == 0 {
		return
	}
	a := rs.ac
	remaining := rs.nStrings
	budget := verifyBase + verifyPerByte*len(buf)
	hot, cls, nc := a.hot, &a.cls, int32(a.nc)
	s := int32(0)
	for i, c := range buf {
		v := hot[s+int32(cls[c])]
		if v >= 0 {
			s = v
			continue
		}
		s = -v - 1
		for _, vi := range a.outs[s/nc] {
			v := &rs.variants[vi]
			if found[v.str] {
				continue
			}
			atomStart := i - v.atomLen + 1
			if len(v.frags) > 1 && budget <= 0 {
				continue
			}
			if rs.verify(buf, v, atomStart-v.atomOff, &budget) {
				found[v.str] = true
				remaining--
				if remaining == 0 {
					return
				}
			}
		}
	}
}

func matchFrag(buf []byte, p int, f *hexFrag, nocase bool) bool {
	if p < 0 || p+len(f.b) > len(buf) {
		return false
	}
	seg := buf[p : p+len(f.b)]
	if nocase {
		for i, b := range f.b {
			if !f.wild[i] && foldTable[seg[i]] != foldTable[b] {
				return false
			}
		}
		return true
	}
	for i, b := range f.b {
		if !f.wild[i] && seg[i] != b {
			return false
		}
	}
	return true
}

// verify checks a full variant given that its atom fragment starts at p.
func (rs *RuleSet) verify(buf []byte, v *variant, p int, budget *int) bool {
	k := v.atomFrag
	if !matchFrag(buf, p, &v.frags[k], v.nocase) {
		return false
	}
	if len(v.frags) == 1 {
		return true
	}
	steps := 0
	ok := verifyFwd(buf, v, k+1, p+len(v.frags[k].b), &steps) &&
		verifyBwd(buf, v, k-1, p, &steps)
	*budget -= steps
	return ok
}

// verifyFwd matches fragments k.. given the previous fragment ended at end.
func verifyFwd(buf []byte, v *variant, k, end int, steps *int) bool {
	if k >= len(v.frags) {
		return true
	}
	j := v.jumps[k-1]
	f := &v.frags[k]
	for gap := j.min; gap <= j.max; gap++ {
		*steps++
		if *steps > maxVerifySteps {
			return false
		}
		q := end + gap
		if q+len(f.b) > len(buf) {
			return false
		}
		if matchFrag(buf, q, f, v.nocase) && verifyFwd(buf, v, k+1, q+len(f.b), steps) {
			return true
		}
	}
	return false
}

// verifyBwd matches fragments ..k given the next fragment starts at start.
func verifyBwd(buf []byte, v *variant, k, start int, steps *int) bool {
	if k < 0 {
		return true
	}
	j := v.jumps[k]
	f := &v.frags[k]
	for gap := j.min; gap <= j.max; gap++ {
		*steps++
		if *steps > maxVerifySteps {
			return false
		}
		q := start - gap - len(f.b)
		if q < 0 {
			return false
		}
		if matchFrag(buf, q, f, v.nocase) && verifyBwd(buf, v, k-1, q, steps) {
			return true
		}
	}
	return false
}

func sevRank(s events.Severity) int {
	switch s {
	case events.SevCritical:
		return 5
	case events.SevHigh:
		return 4
	case events.SevMedium:
		return 3
	case events.SevLow:
		return 2
	case events.SevInfo:
		return 1
	}
	return 0
}
