package detrules

import (
	"fmt"
	"regexp"
	"strconv"
)

// MaxRegex is the longest pattern a rule may hold.
const MaxRegex = 256

// checkPortableRegex accepts only the subset that RE2 and ECMAScript read
// the same way, and refuses quantified groups that contain a quantifier, so
// the server's backtracking engine stays fast (DETECTION-CONTENT.md 2.2).
// The TypeScript validator implements the same scan.
func checkPortableRegex(p string) error {
	if p == "" || len(p) > MaxRegex {
		return fmt.Errorf("regular expression must be 1-%d characters", MaxRegex)
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] > 0x7e {
			return fmt.Errorf("regular expression must be printable ASCII")
		}
	}
	// Stack of "this group contains a quantifier".
	stack := []bool{false}
	inClass := false
	lastAtomGroup := false // the previous atom was a closed group
	lastGroupHasQ := false
	prevQuant := false // previous token was a quantifier
	canQuantify := false
	markQ := func() { stack[len(stack)-1] = true }
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c == '\\' {
			if i+1 >= len(p) {
				return fmt.Errorf("regular expression ends with a backslash")
			}
			n := p[i+1]
			switch {
			case n == 'x':
				if i+3 >= len(p) || !isHex(p[i+2]) || !isHex(p[i+3]) {
					return fmt.Errorf(`\x needs two hex digits`)
				}
				i += 3
			case inClass && (n == 'b' || n == 'B'):
				return fmt.Errorf(`\b inside a character class is not portable`)
			case contains([]string{"d", "D", "w", "W", "s", "S", "b", "B", "t", "n", "r"}, string(n)):
				i++
			case contains([]string{".", "\\", "/", "-", "(", ")", "[", "]", "{", "}", "*", "+", "?", "|", "^", "$"}, string(n)):
				i++
			default:
				return fmt.Errorf(`escape \%c is not allowed (portable subset)`, n)
			}
			if !inClass {
				canQuantify, lastAtomGroup, prevQuant = !(n == 'b' || n == 'B'), false, false
			}
			continue
		}
		if inClass {
			if c == '[' {
				if i+1 < len(p) && (p[i+1] == ':' || p[i+1] == '=' || p[i+1] == '.') {
					return fmt.Errorf("POSIX character classes are not portable")
				}
				return fmt.Errorf("an unescaped [ inside a character class is not portable")
			}
			if c == ']' {
				inClass = false
				canQuantify, lastAtomGroup, prevQuant = true, false, false
			}
			continue
		}
		switch c {
		case '[':
			if i+1 < len(p) && p[i+1] == ']' {
				return fmt.Errorf("empty character class")
			}
			if i+2 < len(p) && p[i+1] == '^' && p[i+2] == ']' {
				return fmt.Errorf("[^] is not portable")
			}
			inClass = true
		case '(':
			if i+1 < len(p) && p[i+1] == '?' {
				if i+2 < len(p) && p[i+2] == ':' {
					i += 2
				} else {
					return fmt.Errorf("only (?: groups are allowed: no flags, look-around or named groups")
				}
			}
			stack = append(stack, false)
			canQuantify, lastAtomGroup, prevQuant = false, false, false
		case ')':
			if len(stack) == 1 {
				return fmt.Errorf("unbalanced )")
			}
			hasQ := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if hasQ {
				markQ()
			}
			canQuantify, lastAtomGroup, lastGroupHasQ, prevQuant = true, true, hasQ, false
		case '*', '+', '?', '{':
			if c == '?' && prevQuant {
				// lazy modifier of the previous quantifier
				prevQuant = false
				continue
			}
			if c == '{' {
				j := i + 1
				for j < len(p) && p[j] != '}' {
					j++
				}
				if j >= len(p) {
					return fmt.Errorf("unterminated {")
				}
				if err := checkRepeat(p[i+1 : j]); err != nil {
					return err
				}
				i = j
			}
			if !canQuantify || prevQuant {
				return fmt.Errorf("quantifier without a quantifiable atom")
			}
			if lastAtomGroup && lastGroupHasQ {
				return fmt.Errorf("a quantified group must not contain a quantifier (nested repetition)")
			}
			markQ()
			prevQuant, canQuantify = true, false
		case '|':
			canQuantify, lastAtomGroup, prevQuant = false, false, false
		case '^', '$':
			canQuantify, lastAtomGroup, prevQuant = false, false, false
		case '}', ']':
			return fmt.Errorf("unescaped %c", c)
		default:
			canQuantify, lastAtomGroup, prevQuant = true, false, false
		}
	}
	if inClass {
		return fmt.Errorf("unterminated character class")
	}
	if len(stack) != 1 {
		return fmt.Errorf("unbalanced (")
	}
	if _, err := regexp.Compile(p); err != nil {
		return fmt.Errorf("regular expression: %v", err)
	}
	return nil
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

var repeatRe = regexp.MustCompile(`^([0-9]{1,3})(,([0-9]{0,3}))?$`)

func checkRepeat(s string) error {
	m := repeatRe.FindStringSubmatch(s)
	if m == nil {
		return fmt.Errorf("repetition {%s} must be {n}, {n,} or {n,m}", s)
	}
	n, _ := strconv.Atoi(m[1])
	if n > 100 {
		return fmt.Errorf("repetition bound above 100")
	}
	if m[3] != "" {
		mm, _ := strconv.Atoi(m[3])
		if mm > 100 || mm < n {
			return fmt.Errorf("repetition {%s}: m must be n-100", s)
		}
	}
	return nil
}
