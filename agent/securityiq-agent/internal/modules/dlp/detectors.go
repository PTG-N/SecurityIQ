package dlp

import (
	"bytes"
	"fmt"
	"math/big"
	"regexp"
	"regexp/syntax"
	"strings"
)

// Detector kinds. A detector is typed data: a built-in classifier by name, a
// keyword list, or one bounded RE2 expression. Nothing in a detector is
// executed; RE2 runs in linear time.
const (
	KindBuiltin  = "builtin"
	KindKeywords = "keywords"
	KindRegex    = "regex"
)

// Built-in classifiers. The server mirrors them for its test endpoint
// (services/security-api/src/modules/perimeter/dlp-detectors.ts); a golden
// sample in both test suites keeps them in step.
const (
	BuiltinCardNumber = "card_number" // 13-19 digits, Luhn
	BuiltinAadhaar    = "aadhaar"     // 12 digits, first 2-9, Verhoeff
	BuiltinPAN        = "pan_india"   // Indian permanent account number
	BuiltinIBAN       = "iban"        // ISO 13616, mod-97
	BuiltinEmail      = "email"
	BuiltinSecretKey  = "secret_key" // cloud keys, tokens, private-key headers
)

// Builtins lists the classifiers in a stable order.
var Builtins = []string{BuiltinCardNumber, BuiltinAadhaar, BuiltinPAN, BuiltinIBAN, BuiltinEmail, BuiltinSecretKey}

// Limits.
const (
	MaxDetectors       = 64
	MaxKeywords        = 256
	MaxKeywordLen      = 128
	MaxPatternLen      = 512
	MaxProgramInsts    = 20000
	MaxMatchesCounted  = 10000
	maxCandidateDigits = 32
)

var (
	reCard    = regexp.MustCompile(`\b(?:\d[ -]?){12,18}\d\b`)
	reAadhaar = regexp.MustCompile(`\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b`)
	rePAN     = regexp.MustCompile(`\b[A-Z]{3}[PCHABGJLFT][A-Z]\d{4}[A-Z]\b`)
	reIBAN    = regexp.MustCompile(`\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}\b`)
	reEmail   = regexp.MustCompile(`\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,24}\b`)
	reSecret  = regexp.MustCompile(`AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----|` +
		`\bgh[pousr]_[A-Za-z0-9]{36}\b|\bxox[baprs]-[A-Za-z0-9-]{10,72}\b|\bsk_live_[A-Za-z0-9]{24,99}\b|\bAIza[0-9A-Za-z_-]{35}\b`)
)

// Detector is one entry of the policy's `detectors` list.
type Detector struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Kind          string   `json:"kind"`
	Builtin       string   `json:"builtin"`
	Keywords      []string `json:"keywords"`
	Pattern       string   `json:"pattern"`
	CaseSensitive bool     `json:"case_sensitive"`
	MinMatches    int      `json:"min_matches"`
	Severity      string   `json:"severity"`
}

// compiledDetector counts matches in text.
type compiledDetector struct {
	d        Detector
	count    func(text []byte) int
	severity string
}

var idRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// CheckPattern refuses an expression that is not RE2, too long, or compiles
// to a program over the bound. Go's regexp has no backreferences or
// lookaround (it refuses them) and caps repetition counts at 1000.
func CheckPattern(p string) (*regexp.Regexp, error) {
	if p == "" || len(p) > MaxPatternLen {
		return nil, fmt.Errorf("pattern must be 1-%d characters", MaxPatternLen)
	}
	re, err := syntax.Parse(p, syntax.Perl)
	if err != nil {
		return nil, fmt.Errorf("pattern: %v", err)
	}
	prog, err := syntax.Compile(re.Simplify())
	if err != nil {
		return nil, fmt.Errorf("pattern: %v", err)
	}
	if len(prog.Inst) > MaxProgramInsts {
		return nil, fmt.Errorf("pattern compiles to %d instructions (at most %d)", len(prog.Inst), MaxProgramInsts)
	}
	return regexp.Compile(p)
}

func compileDetector(d Detector) (*compiledDetector, error) {
	if !idRE.MatchString(d.ID) {
		return nil, fmt.Errorf("detector id %q must match %s", d.ID, idRE)
	}
	if len(d.Name) > 128 {
		return nil, fmt.Errorf("detector %s: name over 128 characters", d.ID)
	}
	if d.MinMatches == 0 {
		d.MinMatches = 1
	}
	if d.MinMatches < 1 || d.MinMatches > 1000 {
		return nil, fmt.Errorf("detector %s: min_matches must be 1-1000", d.ID)
	}
	switch d.Severity {
	case "":
		d.Severity = "medium"
	case "low", "medium", "high", "critical":
	default:
		return nil, fmt.Errorf("detector %s: severity must be low, medium, high or critical", d.ID)
	}
	c := &compiledDetector{d: d, severity: d.Severity}
	switch d.Kind {
	case KindBuiltin:
		if len(d.Keywords) > 0 || d.Pattern != "" {
			return nil, fmt.Errorf("detector %s: a builtin takes no keywords or pattern", d.ID)
		}
		f := builtinCounter(d.Builtin)
		if f == nil {
			return nil, fmt.Errorf("detector %s: unknown builtin %q", d.ID, d.Builtin)
		}
		c.count = f
	case KindKeywords:
		if d.Builtin != "" || d.Pattern != "" || len(d.Keywords) == 0 || len(d.Keywords) > MaxKeywords {
			return nil, fmt.Errorf("detector %s: keywords needs 1-%d keywords and nothing else", d.ID, MaxKeywords)
		}
		kws := make([][]byte, 0, len(d.Keywords))
		for _, k := range d.Keywords {
			k = strings.TrimSpace(k)
			if k == "" || len(k) > MaxKeywordLen {
				return nil, fmt.Errorf("detector %s: keywords must be 1-%d characters", d.ID, MaxKeywordLen)
			}
			if !d.CaseSensitive {
				k = strings.ToLower(k)
			}
			kws = append(kws, []byte(k))
		}
		cs := d.CaseSensitive
		c.count = func(text []byte) int {
			if !cs {
				text = bytes.ToLower(text)
			}
			n := 0
			for _, k := range kws {
				n += bytes.Count(text, k)
				if n >= MaxMatchesCounted {
					return MaxMatchesCounted
				}
			}
			return n
		}
	case KindRegex:
		if d.Builtin != "" || len(d.Keywords) > 0 {
			return nil, fmt.Errorf("detector %s: regex takes only pattern", d.ID)
		}
		p := d.Pattern
		if !d.CaseSensitive && !strings.HasPrefix(p, "(?i)") {
			p = "(?i)" + p
		}
		re, err := CheckPattern(p)
		if err != nil {
			return nil, fmt.Errorf("detector %s: %v", d.ID, err)
		}
		c.count = func(text []byte) int { return len(re.FindAllIndex(text, MaxMatchesCounted)) }
	default:
		return nil, fmt.Errorf("detector %s: kind must be builtin, keywords or regex", d.ID)
	}
	return c, nil
}

func builtinCounter(name string) func([]byte) int {
	switch name {
	case BuiltinCardNumber:
		return validated(reCard, func(m []byte) bool {
			ds := digits(m)
			return len(ds) >= 13 && len(ds) <= 19 && ds[0] >= '2' && ds[0] <= '6' && luhn(ds)
		})
	case BuiltinAadhaar:
		return validated(reAadhaar, func(m []byte) bool { ds := digits(m); return len(ds) == 12 && verhoeff(ds) })
	case BuiltinPAN:
		return validated(rePAN, nil)
	case BuiltinIBAN:
		return validated(reIBAN, func(m []byte) bool { return ibanValid(string(m)) })
	case BuiltinEmail:
		return validated(reEmail, nil)
	case BuiltinSecretKey:
		return validated(reSecret, nil)
	}
	return nil
}

func validated(re *regexp.Regexp, ok func([]byte) bool) func([]byte) int {
	return func(text []byte) int {
		n := 0
		for _, loc := range re.FindAllIndex(text, MaxMatchesCounted) {
			if ok == nil || ok(text[loc[0]:loc[1]]) {
				n++
			}
		}
		return n
	}
}

func digits(b []byte) []byte {
	out := make([]byte, 0, maxCandidateDigits)
	for _, c := range b {
		if c >= '0' && c <= '9' && len(out) < maxCandidateDigits {
			out = append(out, c)
		}
	}
	return out
}

// luhn reports whether the decimal digits pass the Luhn check.
func luhn(ds []byte) bool {
	sum, double := 0, false
	for i := len(ds) - 1; i >= 0; i-- {
		d := int(ds[i] - '0')
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}

var (
	verhoeffD = [10][10]int{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {1, 2, 3, 4, 0, 6, 7, 8, 9, 5}, {2, 3, 4, 0, 1, 7, 8, 9, 5, 6},
		{3, 4, 0, 1, 2, 8, 9, 5, 6, 7}, {4, 0, 1, 2, 3, 9, 5, 6, 7, 8}, {5, 9, 8, 7, 6, 0, 4, 3, 2, 1},
		{6, 5, 9, 8, 7, 1, 0, 4, 3, 2}, {7, 6, 5, 9, 8, 2, 1, 0, 4, 3}, {8, 7, 6, 5, 9, 3, 2, 1, 0, 4},
		{9, 8, 7, 6, 5, 4, 3, 2, 1, 0},
	}
	verhoeffP = [8][10]int{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {1, 5, 7, 6, 2, 8, 3, 0, 9, 4}, {5, 8, 0, 3, 7, 9, 6, 1, 4, 2},
		{8, 9, 1, 6, 0, 4, 3, 5, 2, 7}, {9, 4, 5, 3, 1, 2, 6, 8, 7, 0}, {4, 2, 8, 6, 5, 7, 3, 9, 0, 1},
		{2, 7, 9, 3, 8, 0, 6, 4, 1, 5}, {7, 0, 4, 6, 9, 1, 3, 2, 5, 8},
	}
)

// verhoeff reports whether the digits (check digit last) pass Verhoeff.
func verhoeff(ds []byte) bool {
	c := 0
	for i := 0; i < len(ds); i++ {
		c = verhoeffD[c][verhoeffP[i%8][int(ds[len(ds)-1-i]-'0')]]
	}
	return c == 0
}

var ibanLengths = map[string]int{
	"AD": 24, "AE": 23, "AT": 20, "BE": 16, "BG": 22, "BH": 22, "CH": 21, "CY": 28, "CZ": 24, "DE": 22, "DK": 18,
	"EE": 20, "ES": 24, "FI": 18, "FR": 27, "GB": 22, "GR": 27, "HR": 21, "HU": 28, "IE": 22, "IS": 26, "IT": 27,
	"KW": 30, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "MC": 27, "MT": 31, "NL": 18, "NO": 15, "PL": 28, "PT": 25,
	"QA": 29, "RO": 24, "SA": 24, "SE": 24, "SI": 19, "SK": 24, "TR": 26,
}

// ibanValid: known country length (or 15-34 for others) and mod-97 == 1.
func ibanValid(s string) bool {
	s = strings.ReplaceAll(s, " ", "")
	if len(s) < 15 || len(s) > 34 {
		return false
	}
	if n, ok := ibanLengths[s[:2]]; ok && n != len(s) {
		return false
	}
	r := s[4:] + s[:4]
	var b strings.Builder
	for _, c := range r {
		switch {
		case c >= '0' && c <= '9':
			b.WriteRune(c)
		case c >= 'A' && c <= 'Z':
			fmt.Fprintf(&b, "%d", c-'A'+10)
		default:
			return false
		}
	}
	n, ok := new(big.Int).SetString(b.String(), 10)
	if !ok {
		return false
	}
	return new(big.Int).Mod(n, big.NewInt(97)).Int64() == 1
}

// Result is the outcome for one text: match counts per detector id (only
// detectors at or above their min_matches) and the highest severity.
type Result struct {
	Counts   map[string]int
	Total    int
	Severity string
}

var sevRank = map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}

// Evaluate runs every detector over text.
func Evaluate(ds []*compiledDetector, text []byte) Result {
	r := Result{Counts: map[string]int{}}
	for _, d := range ds {
		n := d.count(text)
		if n >= d.d.MinMatches {
			r.Counts[d.d.ID] = n
			r.Total += n
			if sevRank[d.severity] > sevRank[r.Severity] {
				r.Severity = d.severity
			}
		}
	}
	return r
}
