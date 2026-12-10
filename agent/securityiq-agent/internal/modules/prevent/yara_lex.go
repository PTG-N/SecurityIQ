package prevent

import (
	"fmt"
	"strconv"
	"strings"
)

// tokKind classifies a lexical token of the YARA subset.
type tokKind int

const (
	tEOF      tokKind = iota
	tIdent            // identifiers and keywords
	tStringID         // $name or $name* (text keeps the leading '$')
	tText             // "..." with escapes decoded into tok.raw
	tHex              // { ... } body after '=', text is the raw body
	tNumber           // decimal or 0x hex, KB/MB suffix already applied
	tLBrace           // {
	tRBrace           // }
	tLParen           // (
	tRParen           // )
	tColon            // :
	tAssign           // =
	tComma            // ,
	tMinus            // -
	tLT               // <
	tLE               // <=
	tGT               // >
	tGE               // >=
	tEQ               // ==
	tNE               // !=
	tDot              // .
	tLBracket         // [
	tRBracket         // ]
	tPlus             // +
	tFloat            // decimal with a fraction, e.g. 7.25
)

var tokNames = map[tokKind]string{
	tEOF: "end of file", tIdent: "identifier", tStringID: "string identifier",
	tText: "text string", tHex: "hex string", tNumber: "number",
	tLBrace: "'{'", tRBrace: "'}'", tLParen: "'('", tRParen: "')'",
	tColon: "':'", tAssign: "'='", tComma: "','", tMinus: "'-'",
	tLT: "'<'", tLE: "'<='", tGT: "'>'", tGE: "'>='", tEQ: "'=='", tNE: "'!='",
	tDot: "'.'", tLBracket: "'['", tRBracket: "']'", tPlus: "'+'", tFloat: "number",
}

func (k tokKind) String() string { return tokNames[k] }

type token struct {
	kind tokKind
	text string  // source text (identifier name, string id, hex body)
	raw  []byte  // decoded bytes for tText
	num  int64   // value for tNumber
	f    float64 // value for tFloat
	line int
	col  int
}

func (t token) describe() string {
	switch t.kind {
	case tIdent, tStringID:
		return fmt.Sprintf("%s %q", t.kind, t.text)
	case tNumber:
		return fmt.Sprintf("number %d", t.num)
	case tFloat:
		return fmt.Sprintf("number %g", t.f)
	}
	return t.kind.String()
}

// SyntaxError is returned for any malformed rule source. It carries the
// source name and a 1-based line and column.
type SyntaxError struct {
	Source string
	Line   int
	Col    int
	Msg    string
}

func (e *SyntaxError) Error() string {
	return fmt.Sprintf("%s:%d:%d: %s", e.Source, e.Line, e.Col, e.Msg)
}

type lexer struct {
	src    string
	name   string
	pos    int
	line   int
	col    int
	last   tokKind
	peeked *token
}

func newLexer(name, src string) *lexer {
	return &lexer{src: src, name: name, line: 1, col: 1, last: tEOF}
}

func (l *lexer) errAt(line, col int, format string, a ...interface{}) error {
	return &SyntaxError{Source: l.name, Line: line, Col: col, Msg: fmt.Sprintf(format, a...)}
}

func (l *lexer) advance() byte {
	c := l.src[l.pos]
	l.pos++
	if c == '\n' {
		l.line++
		l.col = 1
	} else {
		l.col++
	}
	return c
}

func (l *lexer) peekByte(off int) byte {
	if l.pos+off < len(l.src) {
		return l.src[l.pos+off]
	}
	return 0
}

// skipSpace skips whitespace and comments.
func (l *lexer) skipSpace() error {
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			l.advance()
		case c == '/' && l.peekByte(1) == '/':
			for l.pos < len(l.src) && l.src[l.pos] != '\n' {
				l.advance()
			}
		case c == '/' && l.peekByte(1) == '*':
			line, col := l.line, l.col
			l.advance()
			l.advance()
			for {
				if l.pos >= len(l.src) {
					return l.errAt(line, col, "unterminated block comment")
				}
				if l.src[l.pos] == '*' && l.peekByte(1) == '/' {
					l.advance()
					l.advance()
					break
				}
				l.advance()
			}
		default:
			return nil
		}
	}
	return nil
}

func (l *lexer) peek() (token, error) {
	if l.peeked != nil {
		return *l.peeked, nil
	}
	t, err := l.lex()
	if err != nil {
		return t, err
	}
	l.peeked = &t
	return t, nil
}

func (l *lexer) next() (token, error) {
	if l.peeked != nil {
		t := *l.peeked
		l.peeked = nil
		return t, nil
	}
	return l.lex()
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isIdentChar(c byte) bool { return isIdentStart(c) || (c >= '0' && c <= '9') }

func (l *lexer) lex() (token, error) {
	t, err := l.lexRaw()
	if err == nil {
		l.last = t.kind
	}
	return t, err
}

func (l *lexer) lexRaw() (token, error) {
	if err := l.skipSpace(); err != nil {
		return token{}, err
	}
	line, col := l.line, l.col
	tok := func(k tokKind, text string) token { return token{kind: k, text: text, line: line, col: col} }
	if l.pos >= len(l.src) {
		return tok(tEOF, ""), nil
	}
	c := l.src[l.pos]
	switch {
	case isIdentStart(c):
		start := l.pos
		for l.pos < len(l.src) && isIdentChar(l.src[l.pos]) {
			l.advance()
		}
		return tok(tIdent, l.src[start:l.pos]), nil
	case c == '$':
		start := l.pos
		l.advance()
		for l.pos < len(l.src) && isIdentChar(l.src[l.pos]) {
			l.advance()
		}
		if l.pos < len(l.src) && l.src[l.pos] == '*' {
			l.advance()
		}
		return tok(tStringID, l.src[start:l.pos]), nil
	case c >= '0' && c <= '9':
		return l.lexNumber(line, col)
	case c == '"':
		return l.lexText(line, col)
	case c == '{':
		l.advance()
		if l.last == tAssign {
			return l.lexHexBody(line, col)
		}
		return tok(tLBrace, "{"), nil
	case c == '#' || c == '@' || c == '!' && l.peekByte(1) != '=':
		return token{}, l.errAt(line, col, "string counts, offsets and lengths (%c) are not supported", c)
	case c == '/':
		return token{}, l.errAt(line, col, "regular expressions are not supported")
	}
	l.advance()
	switch c {
	case '}':
		return tok(tRBrace, "}"), nil
	case '(':
		return tok(tLParen, "("), nil
	case ')':
		return tok(tRParen, ")"), nil
	case ':':
		return tok(tColon, ":"), nil
	case '.':
		return tok(tDot, "."), nil
	case '[':
		return tok(tLBracket, "["), nil
	case ']':
		return tok(tRBracket, "]"), nil
	case '+':
		return tok(tPlus, "+"), nil
	case ',':
		return tok(tComma, ","), nil
	case '-':
		return tok(tMinus, "-"), nil
	case '=':
		if l.peekByte(0) == '=' {
			l.advance()
			return tok(tEQ, "=="), nil
		}
		return tok(tAssign, "="), nil
	case '!':
		l.advance() // '=' guaranteed by the case above
		return tok(tNE, "!="), nil
	case '<':
		if l.peekByte(0) == '=' {
			l.advance()
			return tok(tLE, "<="), nil
		}
		return tok(tLT, "<"), nil
	case '>':
		if l.peekByte(0) == '=' {
			l.advance()
			return tok(tGE, ">="), nil
		}
		return tok(tGT, ">"), nil
	}
	return token{}, l.errAt(line, col, "unexpected character %q", c)
}

func (l *lexer) lexNumber(line, col int) (token, error) {
	start := l.pos
	base := 10
	if l.src[l.pos] == '0' && (l.peekByte(1) == 'x' || l.peekByte(1) == 'X') {
		l.advance()
		l.advance()
		start = l.pos
		base = 16
		for l.pos < len(l.src) && strings.IndexByte("0123456789abcdefABCDEF", l.src[l.pos]) >= 0 {
			l.advance()
		}
	} else {
		for l.pos < len(l.src) && l.src[l.pos] >= '0' && l.src[l.pos] <= '9' {
			l.advance()
		}
	}
	if base == 10 && l.peekByte(0) == '.' && l.peekByte(1) >= '0' && l.peekByte(1) <= '9' {
		l.advance()
		for l.pos < len(l.src) && l.src[l.pos] >= '0' && l.src[l.pos] <= '9' {
			l.advance()
		}
		digits := l.src[start:l.pos]
		f, err := strconv.ParseFloat(digits, 64)
		if err != nil {
			return token{}, l.errAt(line, col, "invalid number %q", digits)
		}
		if l.pos < len(l.src) && isIdentChar(l.src[l.pos]) {
			return token{}, l.errAt(l.line, l.col, "unexpected %q after number", l.src[l.pos])
		}
		return token{kind: tFloat, f: f, text: digits, line: line, col: col}, nil
	}
	digits := l.src[start:l.pos]
	n, err := strconv.ParseInt(digits, base, 64)
	if err != nil || digits == "" {
		return token{}, l.errAt(line, col, "invalid number %q", digits)
	}
	if strings.HasPrefix(l.src[l.pos:], "KB") {
		l.advance()
		l.advance()
		n *= 1024
	} else if strings.HasPrefix(l.src[l.pos:], "MB") {
		l.advance()
		l.advance()
		n *= 1024 * 1024
	}
	if l.pos < len(l.src) && isIdentChar(l.src[l.pos]) {
		return token{}, l.errAt(l.line, l.col, "unexpected %q after number (only KB and MB suffixes are supported)", l.src[l.pos])
	}
	return token{kind: tNumber, num: n, text: digits, line: line, col: col}, nil
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func (l *lexer) lexText(line, col int) (token, error) {
	l.advance() // opening quote
	var out []byte
	for {
		if l.pos >= len(l.src) || l.src[l.pos] == '\n' {
			return token{}, l.errAt(line, col, "unterminated text string")
		}
		c := l.advance()
		if c == '"' {
			break
		}
		if c != '\\' {
			out = append(out, c)
			continue
		}
		if l.pos >= len(l.src) {
			return token{}, l.errAt(line, col, "unterminated text string")
		}
		el, ec := l.line, l.col
		e := l.advance()
		switch e {
		case '"', '\\':
			out = append(out, e)
		case 'n':
			out = append(out, '\n')
		case 't':
			out = append(out, '\t')
		case 'r':
			out = append(out, '\r')
		case 'x':
			if l.pos+1 >= len(l.src) {
				return token{}, l.errAt(el, ec, "\\x needs two hex digits")
			}
			hi, ok1 := hexVal(l.src[l.pos])
			lo, ok2 := hexVal(l.src[l.pos+1])
			if !ok1 || !ok2 {
				return token{}, l.errAt(el, ec, "\\x needs two hex digits")
			}
			l.advance()
			l.advance()
			out = append(out, hi<<4|lo)
		default:
			return token{}, l.errAt(el, ec-1, "unknown escape sequence \\%c", e)
		}
	}
	return token{kind: tText, raw: out, line: line, col: col}, nil
}

// lexHexBody reads a hex string body up to the closing brace. The parser
// decodes it (see parseHex) so it can report positions inside it.
func (l *lexer) lexHexBody(line, col int) (token, error) {
	start := l.pos
	for {
		if l.pos >= len(l.src) {
			return token{}, l.errAt(line, col, "unterminated hex string")
		}
		if l.src[l.pos] == '}' {
			body := l.src[start:l.pos]
			l.advance()
			return token{kind: tHex, text: body, line: line, col: col + 1}, nil
		}
		l.advance()
	}
}
