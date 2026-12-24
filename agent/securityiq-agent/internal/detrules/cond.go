package detrules

import (
	"fmt"
	"strings"
)

// node is a condition AST node. Evaluation takes the per-selection results.
type node struct {
	op       string // and | or | not | sel | any | all
	kids     []*node
	sel      int   // op == sel
	selsOf   []int // op == any | all (pattern expansion)
	original string
}

func (n *node) eval(sel []bool) bool {
	switch n.op {
	case "sel":
		return sel[n.sel]
	case "not":
		return !n.kids[0].eval(sel)
	case "and":
		for _, k := range n.kids {
			if !k.eval(sel) {
				return false
			}
		}
		return true
	case "or":
		for _, k := range n.kids {
			if k.eval(sel) {
				return true
			}
		}
		return false
	case "any":
		for _, i := range n.selsOf {
			if sel[i] {
				return true
			}
		}
		return false
	case "all":
		for _, i := range n.selsOf {
			if !sel[i] {
				return false
			}
		}
		return true
	}
	return false
}

func tokenize(s string) ([]string, error) {
	var out []string
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n':
			i++
		case c == '(' || c == ')':
			out = append(out, string(c))
			i++
		case (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '*':
			j := i
			for j < len(s) && ((s[j] >= 'a' && s[j] <= 'z') || (s[j] >= '0' && s[j] <= '9') || s[j] == '_' || s[j] == '*') {
				j++
			}
			out = append(out, s[i:j])
			i = j
		default:
			return nil, fmt.Errorf("condition: unexpected character %q", c)
		}
	}
	if len(out) > 128 {
		return nil, fmt.Errorf("condition: more than 128 tokens")
	}
	return out, nil
}

type condParser struct {
	toks  []string
	pos   int
	names []string // selection names in sorted order
	index map[string]int
	used  map[int]bool
	depth int
}

// parseCondition parses `condition` against the rule's selection names.
func parseCondition(s string, names []string) (*node, map[int]bool, error) {
	if s == "" || len(s) > MaxCondition {
		return nil, nil, fmt.Errorf("condition must be 1-%d characters", MaxCondition)
	}
	toks, err := tokenize(s)
	if err != nil {
		return nil, nil, err
	}
	p := &condParser{toks: toks, names: names, index: map[string]int{}, used: map[int]bool{}}
	for i, n := range names {
		p.index[n] = i
	}
	n, err := p.or()
	if err != nil {
		return nil, nil, err
	}
	if p.pos != len(p.toks) {
		return nil, nil, fmt.Errorf("condition: unexpected %q", p.toks[p.pos])
	}
	return n, p.used, nil
}

func (p *condParser) peek() string {
	if p.pos < len(p.toks) {
		return p.toks[p.pos]
	}
	return ""
}

func (p *condParser) or() (*node, error) {
	left, err := p.and()
	if err != nil {
		return nil, err
	}
	kids := []*node{left}
	for p.peek() == "or" {
		p.pos++
		r, err := p.and()
		if err != nil {
			return nil, err
		}
		kids = append(kids, r)
	}
	if len(kids) == 1 {
		return left, nil
	}
	return &node{op: "or", kids: kids}, nil
}

func (p *condParser) and() (*node, error) {
	left, err := p.not()
	if err != nil {
		return nil, err
	}
	kids := []*node{left}
	for p.peek() == "and" {
		p.pos++
		r, err := p.not()
		if err != nil {
			return nil, err
		}
		kids = append(kids, r)
	}
	if len(kids) == 1 {
		return left, nil
	}
	return &node{op: "and", kids: kids}, nil
}

func (p *condParser) not() (*node, error) {
	if p.peek() == "not" {
		p.pos++
		p.depth++
		if p.depth > MaxConditionDepth*2 {
			return nil, fmt.Errorf("condition nests too deeply")
		}
		k, err := p.not()
		p.depth--
		if err != nil {
			return nil, err
		}
		return &node{op: "not", kids: []*node{k}}, nil
	}
	return p.atom()
}

func (p *condParser) atom() (*node, error) {
	t := p.peek()
	switch {
	case t == "":
		return nil, fmt.Errorf("condition ends early")
	case t == "(":
		p.pos++
		p.depth++
		if p.depth > MaxConditionDepth {
			return nil, fmt.Errorf("condition nests deeper than %d", MaxConditionDepth)
		}
		n, err := p.or()
		if err != nil {
			return nil, err
		}
		if p.peek() != ")" {
			return nil, fmt.Errorf("condition: missing )")
		}
		p.pos++
		p.depth--
		return n, nil
	case t == "1" || t == "all" || t == "any":
		if p.pos+1 >= len(p.toks) || p.toks[p.pos+1] != "of" || p.pos+2 >= len(p.toks) {
			return nil, fmt.Errorf("condition: %q needs 'of <pattern>'", t)
		}
		pat := p.toks[p.pos+2]
		p.pos += 3
		var sels []int
		for i, n := range p.names {
			if pat == "them" || (strings.HasSuffix(pat, "*") && strings.HasPrefix(n, strings.TrimSuffix(pat, "*"))) || n == pat {
				sels = append(sels, i)
			}
		}
		if len(sels) == 0 {
			return nil, fmt.Errorf("condition: pattern %q matches no selection", pat)
		}
		for _, i := range sels {
			p.used[i] = true
		}
		op := "any"
		if t == "all" {
			op = "all"
		}
		return &node{op: op, selsOf: sels, original: pat}, nil
	case t == ")" || t == "and" || t == "or" || t == "of" || t == "them":
		return nil, fmt.Errorf("condition: unexpected %q", t)
	default:
		if strings.Contains(t, "*") {
			return nil, fmt.Errorf("condition: wildcard %q only after '1 of' or 'all of'", t)
		}
		i, ok := p.index[t]
		if !ok {
			return nil, fmt.Errorf("condition names unknown selection %q", t)
		}
		p.pos++
		p.used[i] = true
		return &node{op: "sel", sel: i}, nil
	}
}
