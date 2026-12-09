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
	"icontains": true, "startswith": true, "endswith": true, "iequals": true,
	"uint8": true, "uint16": true, "uint32": true, "uint16be": true, "uint32be": true,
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
	lx      *lexer
	depth   int
	imports map[string]bool // modules imported by this source
}

// parseRules parses one rule source into rules. All errors are *SyntaxError.
func parseRules(name, src string) ([]*parsedRule, error) {
	p := &parser{lx: newLexer(name, src), imports: map[string]bool{}}
	var out []*parsedRule
	for {
		t, err := p.lx.peek()
		if err != nil {
			return nil, err
		}
		if t.kind == tEOF {
			return out, nil
		}
		if t.kind == tIdent && t.text == "import" {
			if err := p.parseImport(); err != nil {
				return nil, err
			}
			continue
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

// parseImport reads `import "name"`; only the modules in the catalogue
// (pe, elf, macho, math) are accepted.
func (p *parser) parseImport() error {
	p.lx.next()
	t, err := p.expect(tText, "after 'import'")
	if err != nil {
		return err
	}
	name := string(t.raw)
	if _, ok := modules[name]; !ok {
		return p.errTok(t, "module %q is not supported (supported: elf, macho, math, pe)", name)
	}
	p.imports[name] = true
	return nil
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
		case "include":
			return nil, p.errTok(t, "'include' is not supported: each rule set is one self-contained source")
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
//
// Grammar (precedence low to high):
//
//	expr    := and ( "or" and )*
//	and     := not ( "and" not )*
//	not     := "not" not | cmp
//	cmp     := sum [ ("<"|"<="|">"|">="|"=="|"!=") sum | strop sum ]
//	sum     := atom ( ("+"|"-") atom )*
//	atom    := "(" expr ")" | $id | N "of" set | ("any"|"all"|"none") "of" set
//	         | "true" | "false" | number | float | "text" | "filesize"
//	         | uintN "(" sum ")" | module "." name [ "(" args ")" ]
//	         | module "." array "[" sum "]" "." field
//
// Every level returns a typed operand; and, or, not and the rule's
// condition need booleans.

// operand is a parsed sub-expression with its static type.
type operand struct {
	ty      vtype
	b       condNode // tyBool
	v       valNode  // tyInt, tyFloat, tyStr; also tyBool module results
	tok     token    // first token, for errors
	literal bool     // a bare number literal
	call    bool     // a module function result (may be used as a boolean)
}

func boolOp(b condNode, t token) operand { return operand{ty: tyBool, b: b, tok: t} }

// asBool converts an operand for a boolean context.
func (p *parser) asBool(o operand) (condNode, error) {
	switch {
	case o.ty == tyBool && o.b != nil:
		return o.b, nil
	case o.ty == tyBool:
		return condTruthy{o.v}, nil
	case o.call && (o.ty == tyInt || o.ty == tyFloat):
		return condTruthy{o.v}, nil // e.g. pe.imports("kernel32.dll") counts
	case o.literal:
		return nil, p.errTok(o.tok, "a bare number is only valid as 'N of ...' or in a comparison")
	case o.tok.kind == tIdent && o.tok.text == "filesize":
		return nil, p.errTok(o.tok, "expected comparison operator after 'filesize'")
	}
	return nil, p.errTok(o.tok, "expected a boolean condition, found a %s expression; add a comparison operator", o.ty)
}

func (p *parser) parseExpr(r *parsedRule) (condNode, error) {
	o, err := p.parseOr(r)
	if err != nil {
		return nil, err
	}
	return p.asBool(o)
}

func (p *parser) enter(t token) error {
	p.depth++
	if p.depth > maxCondDepth {
		return p.errTok(t, "condition nested deeper than %d", maxCondDepth)
	}
	return nil
}

func (p *parser) parseOr(r *parsedRule) (operand, error) {
	left, err := p.parseAnd(r)
	if err != nil {
		return left, err
	}
	for {
		t, err := p.lx.peek()
		if err != nil {
			return left, err
		}
		if t.kind != tIdent || t.text != "or" {
			return left, nil
		}
		p.lx.next()
		right, err := p.parseAnd(r)
		if err != nil {
			return right, err
		}
		a, err := p.asBool(left)
		if err != nil {
			return left, err
		}
		b, err := p.asBool(right)
		if err != nil {
			return left, err
		}
		left = boolOp(condOr{a, b}, left.tok)
	}
}

func (p *parser) parseAnd(r *parsedRule) (operand, error) {
	left, err := p.parseNot(r)
	if err != nil {
		return left, err
	}
	for {
		t, err := p.lx.peek()
		if err != nil {
			return left, err
		}
		if t.kind != tIdent || t.text != "and" {
			return left, nil
		}
		p.lx.next()
		right, err := p.parseNot(r)
		if err != nil {
			return right, err
		}
		a, err := p.asBool(left)
		if err != nil {
			return left, err
		}
		b, err := p.asBool(right)
		if err != nil {
			return left, err
		}
		left = boolOp(condAnd{a, b}, left.tok)
	}
}

func (p *parser) parseNot(r *parsedRule) (operand, error) {
	t, err := p.lx.peek()
	if err != nil {
		return operand{}, err
	}
	if t.kind == tIdent && t.text == "not" {
		p.lx.next()
		if err := p.enter(t); err != nil {
			return operand{}, err
		}
		defer func() { p.depth-- }()
		x, err := p.parseNot(r)
		if err != nil {
			return x, err
		}
		b, err := p.asBool(x)
		if err != nil {
			return x, err
		}
		return boolOp(condNot{b}, t), nil
	}
	return p.parseCmp(r)
}

func isCmp(k tokKind) bool {
	switch k {
	case tLT, tLE, tGT, tGE, tEQ, tNE:
		return true
	}
	return false
}

func (p *parser) parseCmp(r *parsedRule) (operand, error) {
	left, err := p.parseSum(r)
	if err != nil {
		return left, err
	}
	t, err := p.lx.peek()
	if err != nil {
		return left, err
	}
	switch {
	case isCmp(t.kind):
		p.lx.next()
		right, err := p.parseSum(r)
		if err != nil {
			return right, err
		}
		num := func(o operand) bool { return o.ty == tyInt || o.ty == tyFloat }
		switch {
		case num(left) && num(right):
			return boolOp(condCmp{op: t.kind, a: left.v, b: right.v}, left.tok), nil
		case left.ty == tyStr && right.ty == tyStr:
			if t.kind != tEQ && t.kind != tNE {
				return left, p.errTok(t, "text can only be compared with == and !=")
			}
			return boolOp(condCmp{op: t.kind, a: left.v, b: right.v, str: true}, left.tok), nil
		}
		return left, p.errTok(t, "cannot compare a %s with a %s", left.ty, right.ty)
	case t.kind == tIdent && strOps[t.text]:
		p.lx.next()
		right, err := p.parseSum(r)
		if err != nil {
			return right, err
		}
		if left.ty != tyStr || right.ty != tyStr {
			return left, p.errTok(t, "'%s' needs text on both sides", t.text)
		}
		return boolOp(condStrOp{op: t.text, a: left.v, b: right.v}, left.tok), nil
	case t.kind == tIdent && (t.text == "at" || t.text == "in"):
		return left, p.errTok(t, "expected 'and', 'or' or ')': string offsets ('%s') are not supported", t.text)
	case t.kind == tIdent && t.text == "matches":
		return left, p.errTok(t, "'matches' (regular expressions) is not supported")
	}
	return left, nil
}

func (p *parser) parseSum(r *parsedRule) (operand, error) {
	left, err := p.parseAtom(r)
	if err != nil {
		return left, err
	}
	for {
		t, err := p.lx.peek()
		if err != nil {
			return left, err
		}
		if t.kind != tPlus && t.kind != tMinus {
			return left, nil
		}
		p.lx.next()
		right, err := p.parseAtom(r)
		if err != nil {
			return right, err
		}
		num := func(o operand) bool { return o.ty == tyInt || o.ty == tyFloat }
		if !num(left) || !num(right) {
			return left, p.errTok(t, "'%s' needs numbers on both sides", t.text)
		}
		ty := tyInt
		if left.ty == tyFloat || right.ty == tyFloat {
			ty = tyFloat
		}
		left = operand{ty: ty, v: numArith{op: t.kind, a: left.v, b: right.v}, tok: left.tok}
	}
}

// numArg parses "(" sum ")" for uintN and requires an integer.
func (p *parser) parseArgs(r *parsedRule, fname string, want []vtype, optional int) ([]valNode, error) {
	if _, err := p.expect(tLParen, "after "+fname); err != nil {
		return nil, err
	}
	var out []valNode
	t, err := p.lx.peek()
	if err != nil {
		return nil, err
	}
	if t.kind == tRParen {
		p.lx.next()
	} else {
		for {
			o, err := p.parseSum(r)
			if err != nil {
				return nil, err
			}
			if len(out) >= len(want) {
				return nil, p.errTok(o.tok, "%s takes at most %d arguments", fname, len(want))
			}
			w := want[len(out)]
			if o.ty != w && !(w == tyFloat && o.ty == tyInt) {
				return nil, p.errTok(o.tok, "argument %d of %s must be %s, found %s", len(out)+1, fname, w, o.ty)
			}
			out = append(out, o.v)
			sep, err := p.lx.next()
			if err != nil {
				return nil, err
			}
			if sep.kind == tRParen {
				break
			}
			if sep.kind != tComma {
				return nil, p.errTok(sep, "expected ',' or ')' in arguments of %s, found %s", fname, sep.describe())
			}
		}
	}
	if len(out) < len(want)-optional {
		return nil, p.errTok(t, "%s needs %d arguments, found %d", fname, len(want)-optional, len(out))
	}
	return out, nil
}

func (p *parser) parseModuleRef(r *parsedRule, modTok token, mod *yaraModule) (operand, error) {
	if !p.imports[modTok.text] {
		return operand{}, p.errTok(modTok, "module %q is used but not imported (add: import \"%s\")", modTok.text, modTok.text)
	}
	if _, err := p.expect(tDot, "after module name "+modTok.text); err != nil {
		return operand{}, err
	}
	nameTok, err := p.expect(tIdent, "(module member)")
	if err != nil {
		return operand{}, err
	}
	full := modTok.text + "." + nameTok.text
	if arr, ok := mod.arrays[nameTok.text]; ok {
		if _, err := p.expect(tLBracket, "after "+full); err != nil {
			return operand{}, err
		}
		idx, err := p.parseSum(r)
		if err != nil {
			return idx, err
		}
		if idx.ty != tyInt {
			return idx, p.errTok(idx.tok, "index of %s must be an integer", full)
		}
		if _, err := p.expect(tRBracket, "to close "+full+"["); err != nil {
			return operand{}, err
		}
		if _, err := p.expect(tDot, "after "+full+"[...]"); err != nil {
			return operand{}, err
		}
		ft, err := p.expect(tIdent, "(field of "+full+")")
		if err != nil {
			return operand{}, err
		}
		f, ok := arr.fields[ft.text]
		if !ok {
			return operand{}, p.errTok(ft, "%s[] has no field %q", full, ft.text)
		}
		return operand{ty: f.ty, v: modIndex{arr: arr, idx: idx.v, field: f}, tok: modTok}, nil
	}
	fn, ok := mod.funcs[nameTok.text]
	if !ok {
		return operand{}, p.errTok(nameTok, "%s is not supported (see the package documentation for the supported module members)", full)
	}
	t, err := p.lx.peek()
	if err != nil {
		return operand{}, err
	}
	if fn.args == nil {
		if t.kind == tLParen {
			return operand{}, p.errTok(t, "%s is a field, not a function", full)
		}
		return operand{ty: fn.ty, v: modCall{fn: fn}, tok: modTok}, nil
	}
	if t.kind != tLParen {
		return operand{}, p.errTok(t, "%s is a function: expected '('", full)
	}
	args, err := p.parseArgs(r, full, fn.args, fn.optArgs)
	if err != nil {
		return operand{}, err
	}
	return operand{ty: fn.ty, v: modCall{fn: fn, args: args}, tok: modTok, call: true}, nil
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

func (p *parser) parseAtom(r *parsedRule) (operand, error) {
	t, err := p.lx.next()
	if err != nil {
		return operand{}, err
	}
	switch t.kind {
	case tLParen:
		if err := p.enter(t); err != nil {
			return operand{}, err
		}
		defer func() { p.depth-- }()
		x, err := p.parseOr(r)
		if err != nil {
			return x, err
		}
		if _, err := p.expect(tRParen, "to close '('"); err != nil {
			return x, err
		}
		x.literal = false
		return x, nil
	case tStringID:
		if strings.HasSuffix(t.text, "*") {
			return operand{}, p.errTok(t, "wildcard %s is only allowed inside an 'of' set", t.text)
		}
		idx, err := p.lookupString(r, t)
		if err != nil {
			return operand{}, err
		}
		return boolOp(condStr{idx[0]}, t), nil
	case tNumber:
		nt, err := p.lx.peek()
		if err != nil {
			return operand{}, err
		}
		if nt.kind == tIdent && nt.text == "of" {
			c, err := p.parseOf(r, t, int(t.num), int(t.num), true)
			return boolOp(c, t), err
		}
		return operand{ty: tyInt, v: numLit{vInt(t.num)}, tok: t, literal: true}, nil
	case tFloat:
		return operand{ty: tyFloat, v: numLit{vFloat(t.f)}, tok: t, literal: true}, nil
	case tText:
		return operand{ty: tyStr, v: strLit{string(t.raw)}, tok: t}, nil
	case tIdent:
		switch t.text {
		case "true", "false":
			return boolOp(condBool{t.text == "true"}, t), nil
		case "any":
			c, err := p.parseOf(r, t, 1, -1, false)
			return boolOp(c, t), err
		case "all":
			c, err := p.parseOf(r, t, -1, -1, false)
			return boolOp(c, t), err
		case "none":
			c, err := p.parseOf(r, t, 0, 0, false)
			return boolOp(c, t), err
		case "filesize":
			return operand{ty: tyInt, v: fileSize{}, tok: t}, nil
		case "them":
			return operand{}, p.errTok(t, "'them' must follow 'any of', 'all of', 'none of' or 'N of'")
		}
		if ri, ok := readInts[t.text]; ok {
			args, err := p.parseArgs(r, t.text, []vtype{tyInt}, 0)
			if err != nil {
				return operand{}, err
			}
			return operand{ty: tyInt, v: readInt{n: ri.n, be: ri.be, off: args[0]}, tok: t}, nil
		}
		if mod, ok := modules[t.text]; ok {
			return p.parseModuleRef(r, t, mod)
		}
	}
	return operand{}, p.errTok(t, "unexpected %s in condition (supported: $id, N/any/all/none of them, filesize, uintN(offset), pe/elf/macho/math module members, comparisons, + and -, and, or, not, parentheses)", t.describe())
}

// parseOf parses "of them" / "of ($a, $b*)" after the quantifier. min==-1
// means "all of the set". numeric marks an explicit N.
func (p *parser) parseOf(r *parsedRule, q token, min, max int, numeric bool) (condNode, error) {
	if _, err := p.expectKeyword("of", "after quantifier"); err != nil {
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

func (c condOr) eval(x *evalCtx) bool  { return c.a.eval(x) || c.b.eval(x) }
func (c condAnd) eval(x *evalCtx) bool { return c.a.eval(x) && c.b.eval(x) }
func (c condNot) eval(x *evalCtx) bool { return !c.x.eval(x) }
func (c condBool) eval(*evalCtx) bool  { return c.v }
func (c condStr) eval(x *evalCtx) bool { return x.found[c.idx] }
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
