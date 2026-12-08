package prevent

import (
	"fmt"
	"strings"
)

// Limits on rule sources. They bound memory and verification cost on every
// endpoint; a rule set that exceeds them is refused, never truncated.
const (
	maxRulesPerSet    = 5000
	maxStringsPerRule = 256
	maxStringBytes    = 4096 // longest text or hex string, after expansion
	maxJump           = 4096 // largest [n-m] jump in a hex string
	minAtomLen        = 2    // a string needs at least this many fixed bytes in a row
	maxCondDepth      = 64
)

var yaraKeywords = map[string]bool{
	"rule": true, "meta": true, "strings": true, "condition": true,
	"and": true, "or": true, "not": true, "any": true, "all": true, "none": true,
	"of": true, "them": true, "filesize": true, "true": true, "false": true,
	"private": true, "global": true, "import": true, "include": true,
	"ascii": true, "wide": true, "nocase": true, "fullword": true, "xor": true,
	"base64": true, "base64wide": true, "at": true, "in": true, "for": true,
	"entrypoint": true, "matches": true, "contains": true,
}

// hexFrag is a run of bytes in a hex string with no jumps inside it.
// wild[i] means byte i matches anything (??).
type hexFrag struct {
	b    []byte
	wild []bool
}

type jumpRange struct{ min, max int }

// strDef is one entry of a rule's strings: section.
type strDef struct {
	id     string // "$name"
	isHex  bool
	text   []byte
	frags  []hexFrag
	jumps  []jumpRange // len(frags)-1 entries
	ascii  bool
	wide   bool
	nocase bool
	used   bool
	line   int
	col    int
}

// condNode is the condition AST.
type condNode interface{ eval(c *evalCtx) bool }

type (
	condOr   struct{ a, b condNode }
	condAnd  struct{ a, b condNode }
	condNot  struct{ x condNode }
	condBool struct{ v bool }
	condStr  struct{ idx int } // index into rule's strings
	condOf   struct {
		min, max int // inclusive bounds on how many of set must match
		set      []int
	}
	condSize struct {
		op tokKind
		n  int64
	}
)

type parsedRule struct {
	name    string
	tags    []string
	meta    map[string]interface{}
	metaOrd []string
	strs    []*strDef
	cond    condNode
	line    int
}

type parser struct {
	lx    *lexer
	depth int
}

// parseRules parses one rule source into rules. All errors are *SyntaxError.
func parseRules(name, src string) ([]*parsedRule, error) {
	p := &parser{lx: newLexer(name, src)}
	var out []*parsedRule
	for {
		t, err := p.lx.peek()
		if err != nil {
			return nil, err
		}
		if t.kind == tEOF {
			return out, nil
		}
		r, err := p.parseRule()
		if err != nil {
			return nil, err
		}
		out = append(out, r)
		if len(out) > maxRulesPerSet {
			return nil, p.errTok(t, "more than %d rules in one source", maxRulesPerSet)
		}
	}
}

func (p *parser) errTok(t token, format string, a ...interface{}) error {
	return p.lx.errAt(t.line, t.col, format, a...)
}

func (p *parser) expect(k tokKind, what string) (token, error) {
	t, err := p.lx.next()
	if err != nil {
		return t, err
	}
	if t.kind != k {
		return t, p.errTok(t, "expected %s %s, found %s", k, what, t.describe())
	}
	return t, nil
}

func (p *parser) expectKeyword(kw, what string) (token, error) {
	t, err := p.lx.next()
	if err != nil {
		return t, err
	}
	if t.kind != tIdent || t.text != kw {
		return t, p.errTok(t, "expected '%s' %s, found %s", kw, what, t.describe())
	}
	return t, nil
}

func (p *parser) parseRule() (*parsedRule, error) {
	t, err := p.lx.next()
	if err != nil {
		return nil, err
	}
	if t.kind == tIdent {
		switch t.text {
		case "import", "include":
			return nil, p.errTok(t, "'%s' is not supported: modules and includes are outside the supported subset", t.text)
		case "private", "global":
			return nil, p.errTok(t, "'%s' rules are not supported", t.text)
		}
	}
	if t.kind != tIdent || t.text != "rule" {
		return nil, p.errTok(t, "expected 'rule', found %s", t.describe())
	}
	nameTok, err := p.expect(tIdent, "(rule name)")
	if err != nil {
		return nil, err
	}
	if yaraKeywords[nameTok.text] {
		return nil, p.errTok(nameTok, "rule name %q is a reserved keyword", nameTok.text)
	}
	r := &parsedRule{name: nameTok.text, meta: map[string]interface{}{}, line: t.line}
	nt, err := p.lx.next()
	if err != nil {
		return nil, err
	}
	if nt.kind == tColon {
		for {
			tt, err := p.lx.peek()
			if err != nil {
				return nil, err
			}
			if tt.kind != tIdent {
				break
			}
			p.lx.next()
			if yaraKeywords[tt.text] {
				return nil, p.errTok(tt, "tag %q is a reserved keyword", tt.text)
			}
			r.tags = append(r.tags, tt.text)
		}
		if len(r.tags) == 0 {
			return nil, p.errTok(nt, "expected at least one tag after ':'")
		}
		if nt, err = p.lx.next(); err != nil {
			return nil, err
		}
	}
	if nt.kind != tLBrace {
		return nil, p.errTok(nt, "expected '{' after rule name %q, found %s", r.name, nt.describe())
	}

	sawCondition := false
	section := ""
	for !sawCondition {
		st, err := p.lx.next()
		if err != nil {
			return nil, err
		}
		if st.kind == tRBrace {
			return nil, p.errTok(st, "rule %q has no condition section", r.name)
		}
		if st.kind != tIdent || (st.text != "meta" && st.text != "strings" && st.text != "condition") {
			return nil, p.errTok(st, "expected 'meta:', 'strings:' or 'condition:' in rule %q, found %s", r.name, st.describe())
		}
		order := map[string]int{"": 0, "meta": 1, "strings": 2, "condition": 3}
		if order[st.text] <= order[section] {
			return nil, p.errTok(st, "section '%s' is out of order or repeated (order is meta, strings, condition)", st.text)
		}
		section = st.text
		if _, err := p.expect(tColon, "after '"+st.text+"'"); err != nil {
			return nil, err
		}
		switch st.text {
		case "meta":
			if err := p.parseMeta(r); err != nil {
				return nil, err
			}
		case "strings":
			if err := p.parseStrings(r); err != nil {
				return nil, err
			}
		case "condition":
			c, err := p.parseExpr(r)
			if err != nil {
				return nil, err
			}
			r.cond = c
			sawCondition = true
		}
	}
	if _, err := p.expect(tRBrace, "to close rule "+r.name); err != nil {
		return nil, err
	}
	for _, s := range r.strs {
		if !s.used {
			return nil, p.lx.errAt(s.line, s.col, "string %s in rule %q is not used in the condition", s.id, r.name)
		}
	}
	return r, nil
}

func isSectionStart(t token) bool {
	return t.kind == tIdent && (t.text == "strings" || t.text == "condition" || t.text == "meta")
}

func (p *parser) parseMeta(r *parsedRule) error {
	for {
		t, err := p.lx.peek()
		if err != nil {
			return err
		}
		if t.kind != tIdent || isSectionStart(t) {
			if t.kind == tIdent || t.kind == tRBrace {
				return nil
			}
			return p.errTok(t, "expected meta identifier, found %s", t.describe())
		}
		p.lx.next()
		if _, err := p.expect(tAssign, "after meta key "+t.text); err != nil {
			return err
		}
		v, err := p.lx.next()
		if err != nil {
			return err
		}
		var val interface{}
		switch {
		case v.kind == tText:
			val = string(v.raw)
		case v.kind == tNumber:
			val = v.num
		case v.kind == tMinus:
			n, err := p.expect(tNumber, "after '-'")
			if err != nil {
				return err
			}
			val = -n.num
		case v.kind == tIdent && (v.text == "true" || v.text == "false"):
			val = v.text == "true"
		default:
			return p.errTok(v, "meta value for %q must be a text string, number or boolean, found %s", t.text, v.describe())
		}
		if _, dup := r.meta[t.text]; dup {
			return p.errTok(t, "duplicate meta key %q", t.text)
		}
		r.meta[t.text] = val
		r.metaOrd = append(r.metaOrd, t.text)
	}
}

func (p *parser) parseStrings(r *parsedRule) error {
	seen := map[string]bool{}
	for {
		t, err := p.lx.peek()
		if err != nil {
			return err
		}
		if t.kind != tStringID {
			if len(r.strs) == 0 {
				return p.errTok(t, "'strings:' section is empty")
			}
			return nil
		}
		p.lx.next()
		if t.text == "$" {
			return p.errTok(t, "anonymous strings ($) are not supported; give each string a name")
		}
		if strings.HasSuffix(t.text, "*") {
			return p.errTok(t, "string identifier %s cannot contain '*' in a definition", t.text)
		}
		if seen[t.text] {
			return p.errTok(t, "duplicate string identifier %s", t.text)
		}
		seen[t.text] = true
		if _, err := p.expect(tAssign, "after "+t.text); err != nil {
			return err
		}
		v, err := p.lx.next()
		if err != nil {
			return err
		}
		s := &strDef{id: t.text, line: t.line, col: t.col}
		switch v.kind {
		case tText:
			s.text = v.raw
			if err := p.parseModifiers(s); err != nil {
				return err
			}
			if !s.ascii && !s.wide {
				s.ascii = true
			}
			n := len(s.text)
			if s.wide {
				n *= 2
			}
			if len(s.text) == 0 {
				return p.errTok(v, "string %s is empty", s.id)
			}
			if n > maxStringBytes {
				return p.errTok(v, "string %s is longer than %d bytes", s.id, maxStringBytes)
			}
			if len(s.text) < minAtomLen {
				return p.errTok(v, "string %s is too short: at least %d bytes are required to scan efficiently", s.id, minAtomLen)
			}
		case tHex:
			s.isHex = true
			if err := p.parseHex(s, v); err != nil {
				return err
			}
			mt, err := p.lx.peek()
			if err != nil {
				return err
			}
			if mt.kind == tIdent && !isSectionStart(mt) {
				return p.errTok(mt, "modifier %q is not allowed on hex string %s", mt.text, s.id)
			}
		default:
			return p.errTok(v, "expected text string or hex string for %s, found %s", s.id, v.describe())
		}
		r.strs = append(r.strs, s)
		if len(r.strs) > maxStringsPerRule {
			return p.errTok(t, "rule %q has more than %d strings", r.name, maxStringsPerRule)
		}
	}
}

func (p *parser) parseModifiers(s *strDef) error {
	for {
		t, err := p.lx.peek()
		if err != nil {
			return err
		}
		if t.kind != tIdent || isSectionStart(t) {
			return nil
		}
		p.lx.next()
		var flag *bool
		switch t.text {
		case "ascii":
			flag = &s.ascii
		case "wide":
			flag = &s.wide
		case "nocase":
			flag = &s.nocase
		case "fullword", "xor", "base64", "base64wide", "private":
			return p.errTok(t, "string modifier %q is not supported (supported: ascii, wide, nocase)", t.text)
		default:
			return p.errTok(t, "unknown string modifier %q", t.text)
		}
		if *flag {
			return p.errTok(t, "duplicate modifier %q on %s", t.text, s.id)
		}
		*flag = true
	}
}

// parseHex decodes a hex string body: byte pairs, ?? wildcards, and jumps
// [n], [n-m]. Comments are allowed inside the braces.
func (p *parser) parseHex(s *strDef, t token) error {
	body := t.text
	line, col := t.line, t.col
	errHere := func(format string, a ...interface{}) error {
		return p.lx.errAt(line, col, "hex string %s: %s", s.id, fmt.Sprintf(format, a...))
	}
	cur := hexFrag{}
	total := 0
	i := 0
	adv := func(n int) {
		for k := 0; k < n && i < len(body); k++ {
			if body[i] == '\n' {
				line++
				col = 1
			} else {
				col++
			}
			i++
		}
	}
	for i < len(body) {
		c := body[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			adv(1)
		case c == '/' && i+1 < len(body) && body[i+1] == '/':
			for i < len(body) && body[i] != '\n' {
				adv(1)
			}
		case c == '/' && i+1 < len(body) && body[i+1] == '*':
			end := strings.Index(body[i+2:], "*/")
			if end < 0 {
				return errHere("unterminated comment")
			}
			adv(end + 4)
		case c == '?':
			if i+1 >= len(body) || body[i+1] != '?' {
				return errHere("nibble wildcards (e.g. 4? or ?A) are not supported; use ??")
			}
			cur.b = append(cur.b, 0)
			cur.wild = append(cur.wild, true)
			total++
			adv(2)
		case c == '[':
			end := strings.IndexByte(body[i:], ']')
			if end < 0 {
				return errHere("unterminated jump")
			}
			spec := strings.TrimSpace(body[i+1 : i+end])
			j, err := parseJump(spec)
			if err != nil {
				return errHere("%v", err)
			}
			if len(cur.b) == 0 {
				return errHere("a jump cannot start the string or follow another jump")
			}
			s.frags = append(s.frags, cur)
			s.jumps = append(s.jumps, j)
			cur = hexFrag{}
			adv(end + 1)
		case c == '(' || c == '|' || c == ')':
			return errHere("alternatives ( | ) are not supported")
		case c == '~':
			return errHere("negated bytes (~) are not supported")
		default:
			hi, ok1 := hexVal(c)
			if !ok1 {
				return errHere("unexpected character %q", c)
			}
			if i+1 >= len(body) {
				return errHere("odd number of hex digits")
			}
			lo, ok2 := hexVal(body[i+1])
			if !ok2 {
				if body[i+1] == '?' {
					return errHere("nibble wildcards (e.g. 4? or ?A) are not supported; use ??")
				}
				return errHere("odd number of hex digits or bad digit %q", body[i+1])
			}
			cur.b = append(cur.b, hi<<4|lo)
			cur.wild = append(cur.wild, false)
			total++
			adv(2)
		}
	}
	if len(cur.b) == 0 {
		if len(s.frags) == 0 {
			return errHere("empty hex string")
		}
		return errHere("a jump cannot end the string")
	}
	s.frags = append(s.frags, cur)
	if total > maxStringBytes {
		return errHere("longer than %d bytes", maxStringBytes)
	}
	if cur := s.frags[0]; cur.wild[0] {
		return errHere("cannot start with a wildcard")
	}
	if last := s.frags[len(s.frags)-1]; last.wild[len(last.wild)-1] {
		return errHere("cannot end with a wildcard")
	}
	return nil
}

func parseJump(spec string) (jumpRange, error) {
	var j jumpRange
	if spec == "" {
		return j, fmt.Errorf("empty jump []")
	}
	parts := strings.Split(spec, "-")
	if len(parts) > 2 {
		return j, fmt.Errorf("bad jump [%s]", spec)
	}
	num := func(s string) (int, error) {
		s = strings.TrimSpace(s)
		if s == "" {
			return 0, fmt.Errorf("unbounded jumps like [%s] are not supported", spec)
		}
		n := 0
		for _, c := range s {
			if c < '0' || c > '9' {
				return 0, fmt.Errorf("bad jump [%s]", spec)
			}
			n = n*10 + int(c-'0')
			if n > maxJump {
				return 0, fmt.Errorf("jump [%s] exceeds the maximum of %d bytes", spec, maxJump)
			}
		}
		return n, nil
	}
	var err error
	if j.min, err = num(parts[0]); err != nil {
		return j, err
	}
	j.max = j.min
	if len(parts) == 2 {
		if j.max, err = num(parts[1]); err != nil {
			return j, err
		}
	}
	if j.max < j.min {
		return j, fmt.Errorf("jump [%s] has max below min", spec)
	}
	return j, nil
}

// ---- condition ------------------------------------------------------------

func (p *parser) parseExpr(r *parsedRule) (condNode, error) {
	p.depth++
	defer func() { p.depth-- }()
	if p.depth > maxCondDepth {
		t, _ := p.lx.peek()
		return nil, p.errTok(t, "condition nested deeper than %d", maxCondDepth)
	}
	left, err := p.parseAnd(r)
	if err != nil {
		return nil, err
	}
	for {
		t, err := p.lx.peek()
		if err != nil {
			return nil, err
		}
		if t.kind != tIdent || t.text != "or" {
			return left, nil
		}
		p.lx.next()
		right, err := p.parseAnd(r)
		if err != nil {
			return nil, err
		}
		left = condOr{left, right}
	}
}

func (p *parser) parseAnd(r *parsedRule) (condNode, error) {
	left, err := p.parseNot(r)
	if err != nil {
		return nil, err
	}
	for {
		t, err := p.lx.peek()
		if err != nil {
			return nil, err
		}
		if t.kind != tIdent || t.text != "and" {
			return left, nil
		}
		p.lx.next()
		right, err := p.parseNot(r)
		if err != nil {
			return nil, err
		}
		left = condAnd{left, right}
	}
}

func (p *parser) parseNot(r *parsedRule) (condNode, error) {
	t, err := p.lx.peek()
	if err != nil {
		return nil, err
	}
	if t.kind == tIdent && t.text == "not" {
		p.lx.next()
		p.depth++
		defer func() { p.depth-- }()
		if p.depth > maxCondDepth {
			return nil, p.errTok(t, "condition nested deeper than %d", maxCondDepth)
		}
		x, err := p.parseNot(r)
		if err != nil {
			return nil, err
		}
		return condNot{x}, nil
	}
	return p.parsePrimary(r)
}

func (p *parser) lookupString(r *parsedRule, t token) ([]int, error) {
	if t.text == "$" {
		return nil, p.errTok(t, "anonymous string references are not supported")
	}
	var idx []int
	if strings.HasSuffix(t.text, "*") {
		prefix := strings.TrimSuffix(t.text, "*")
		for i, s := range r.strs {
			if strings.HasPrefix(s.id, prefix) {
				idx = append(idx, i)
			}
		}
		if len(idx) == 0 {
			return nil, p.errTok(t, "%s matches no string in rule %q", t.text, r.name)
		}
	} else {
		for i, s := range r.strs {
			if s.id == t.text {
				idx = append(idx, i)
			}
		}
		if len(idx) == 0 {
			return nil, p.errTok(t, "undefined string %s in rule %q", t.text, r.name)
		}
	}
	for _, i := range idx {
		r.strs[i].used = true
	}
	return idx, nil
}

func (p *parser) parsePrimary(r *parsedRule) (condNode, error) {
	t, err := p.lx.next()
	if err != nil {
		return nil, err
	}
	switch t.kind {
	case tLParen:
		x, err := p.parseExpr(r)
		if err != nil {
			return nil, err
		}
		if _, err := p.expect(tRParen, "to close '('"); err != nil {
			return nil, err
		}
		return x, nil
	case tStringID:
		if strings.HasSuffix(t.text, "*") {
			return nil, p.errTok(t, "wildcard %s is only allowed inside an 'of' set", t.text)
		}
		idx, err := p.lookupString(r, t)
		if err != nil {
			return nil, err
		}
		return condStr{idx[0]}, nil
	case tNumber:
		return p.parseOf(r, t, int(t.num), int(t.num), true)
	case tIdent:
		switch t.text {
		case "true", "false":
			return condBool{t.text == "true"}, nil
		case "any":
			return p.parseOf(r, t, 1, -1, false)
		case "all":
			return p.parseOf(r, t, -1, -1, false)
		case "none":
			return p.parseOf(r, t, 0, 0, false)
		case "filesize":
			op, err := p.lx.next()
			if err != nil {
				return nil, err
			}
			switch op.kind {
			case tLT, tLE, tGT, tGE, tEQ, tNE:
			default:
				return nil, p.errTok(op, "expected comparison operator after 'filesize', found %s", op.describe())
			}
			n, err := p.expect(tNumber, "after 'filesize "+op.text+"'")
			if err != nil {
				return nil, err
			}
			return condSize{op: op.kind, n: n.num}, nil
		case "them":
			return nil, p.errTok(t, "'them' must follow 'any of', 'all of', 'none of' or 'N of'")
		}
	}
	return nil, p.errTok(t, "unexpected %s in condition (supported: $id, N/any/all/none of them, filesize, and, or, not, parentheses)", t.describe())
}

// parseOf parses "of them" / "of ($a, $b*)" after the quantifier. min==-1
// means "all of the set". numeric marks an explicit N.
func (p *parser) parseOf(r *parsedRule, q token, min, max int, numeric bool) (condNode, error) {
	if _, err := p.expectKeyword("of", "after quantifier"); err != nil {
		if numeric {
			return nil, p.errTok(q, "a bare number is only valid as 'N of ...' (arithmetic is not supported)")
		}
		return nil, err
	}
	t, err := p.lx.next()
	if err != nil {
		return nil, err
	}
	var set []int
	switch {
	case t.kind == tIdent && t.text == "them":
		if len(r.strs) == 0 {
			return nil, p.errTok(t, "'them' used in rule %q, which has no strings", r.name)
		}
		for i, s := range r.strs {
			s.used = true
			set = append(set, i)
		}
	case t.kind == tLParen:
		seen := map[int]bool{}
		for {
			st, err := p.expect(tStringID, "in string set")
			if err != nil {
				return nil, err
			}
			idx, err := p.lookupString(r, st)
			if err != nil {
				return nil, err
			}
			for _, i := range idx {
				if !seen[i] {
					seen[i] = true
					set = append(set, i)
				}
			}
			sep, err := p.lx.next()
			if err != nil {
				return nil, err
			}
			if sep.kind == tRParen {
				break
			}
			if sep.kind != tComma {
				return nil, p.errTok(sep, "expected ',' or ')' in string set, found %s", sep.describe())
			}
		}
	default:
		return nil, p.errTok(t, "expected 'them' or '(' after 'of', found %s", t.describe())
	}
	if min == -1 {
		min, max = len(set), len(set)
	}
	if max == -1 {
		max = len(set)
	}
	if numeric {
		max = len(set)
		if min > len(set) {
			return nil, p.errTok(q, "%d of a set of %d strings can never match", min, len(set))
		}
	}
	return condOf{min: min, max: max, set: set}, nil
}

// ---- evaluation -------------------------------------------------------------

type evalCtx struct {
	found    []bool // per rule string
	filesize int64
}

func (c condOr) eval(x *evalCtx) bool   { return c.a.eval(x) || c.b.eval(x) }
func (c condAnd) eval(x *evalCtx) bool  { return c.a.eval(x) && c.b.eval(x) }
func (c condNot) eval(x *evalCtx) bool  { return !c.x.eval(x) }
func (c condBool) eval(*evalCtx) bool   { return c.v }
func (c condStr) eval(x *evalCtx) bool  { return x.found[c.idx] }
func (c condSize) eval(x *evalCtx) bool { return compareInt(c.op, x.filesize, c.n) }
func (c condOf) eval(x *evalCtx) bool {
	n := 0
	for _, i := range c.set {
		if x.found[i] {
			n++
		}
	}
	return n >= c.min && n <= c.max
}

func compareInt(op tokKind, a, b int64) bool {
	switch op {
	case tLT:
		return a < b
	case tLE:
		return a <= b
	case tGT:
		return a > b
	case tGE:
		return a >= b
	case tEQ:
		return a == b
	case tNE:
		return a != b
	}
	return false
}
