package prevent

import (
	"fmt"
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
const maxVerifySteps = 1 << 14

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
	var atoms [][]byte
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
				for _, v := range vs {
					rs.variants = append(rs.variants, v)
					a := atomBytes(v)
					atoms = append(atoms, a)
				}
			}
			rs.nStrings += len(pr.strs)
			rs.rules = append(rs.rules, cr)
		}
	}
	if len(rs.rules) == 0 {
		return nil, fmt.Errorf("rule set contains no rules")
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

// chooseAtom picks the longest run of fixed bytes (capped at maxAtomLen) as
// the literal the automaton looks for.
func chooseAtom(v *variant) error {
	best, bestFrag, bestOff := 0, 0, 0
	for fi, f := range v.frags {
		run := 0
		for i := 0; i <= len(f.b); i++ {
			if i < len(f.b) && !f.wild[i] {
				run++
				continue
			}
			if run > best {
				best, bestFrag, bestOff = run, fi, i-run
			}
			run = 0
		}
	}
	if best < minAtomLen {
		return fmt.Errorf("needs at least %d consecutive non-wildcard bytes to scan efficiently", minAtomLen)
	}
	if best > maxAtomLen {
		best = maxAtomLen
	}
	v.atomFrag, v.atomOff, v.atomLen = bestFrag, bestOff, best
	return nil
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
	cls    [256]uint16
	nc     int
	trans  []int32 // state*nc + class -> next state
	outs   [][]int32
	hasOut []bool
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
	a.hasOut = make([]bool, n)
	for i, o := range a.outs {
		a.hasOut[i] = len(o) > 0
	}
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
	found := make([]bool, rs.nStrings)
	rs.findStrings(buf, found)
	var out []Match
	for _, r := range rs.rules {
		ctx := &evalCtx{found: found[r.strBase : r.strBase+r.nStr], filesize: filesize}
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
	nc := int32(a.nc)
	trans, cls, hasOut := a.trans, &a.cls, a.hasOut
	s := int32(0)
	for i := 0; i < len(buf); i++ {
		s = trans[s*nc+int32(cls[buf[i]])]
		if !hasOut[s] {
			continue
		}
		for _, vi := range a.outs[s] {
			v := &rs.variants[vi]
			if found[v.str] {
				continue
			}
			atomStart := i - v.atomLen + 1
			if rs.verify(buf, v, atomStart-v.atomOff) {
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
func (rs *RuleSet) verify(buf []byte, v *variant, p int) bool {
	k := v.atomFrag
	if !matchFrag(buf, p, &v.frags[k], v.nocase) {
		return false
	}
	if len(v.frags) == 1 {
		return true
	}
	steps := 0
	return verifyFwd(buf, v, k+1, p+len(v.frags[k].b), &steps) &&
		verifyBwd(buf, v, k-1, p, &steps)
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
