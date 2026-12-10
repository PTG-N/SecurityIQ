package events

import (
	"regexp"
	"strings"
)

// secretArg matches credentials in command lines: KEY=value pairs and
// --flag value / --flag=value / -Flag value forms whose name suggests a
// secret. Installers pass enrolment tokens this way, and the agent records
// every process's command line.
var secretArg = regexp.MustCompile(
	`(?i)(\b[\w.-]*(?:token|secret|password|passwd|pwd|apikey|api_key|api-key|credential|private[_-]?key)[\w.-]*\s*[=:]\s*|` +
		`(?:^|\s)--?[\w-]*(?:token|secret|password|passwd|apikey|api-key|credential)[\w-]*(?:\s+|=))` +
		`("[^"]*"|'[^']*'|[^\s"']+)`)

// More secret forms (security review SR-10). Each keeps group 1 (and 3 when
// present) and replaces the secret in group 2.
var extraSecrets = []*regexp.Regexp{
	// URL userinfo: scheme://user:SECRET@host
	regexp.MustCompile(`(?i)(\b[a-z][a-z0-9+.-]*://[^\s/:@"']+:)([^\s/@"']+)(@)`),
	// Authorization headers and bare bearer tokens.
	regexp.MustCompile(`(?i)(\bauthorization\s*:\s*(?:bearer|basic|token|digest|negotiate|ntlm)?\s*)([^\s"']+)()`),
	regexp.MustCompile(`(?i)(\bbearer\s+)([^\s"']+)()`),
	// user:SECRET pairs after -u / --user / --proxy-user (curl, az, wget).
	regexp.MustCompile(`(?i)((?:^|\s)(?:-u|--user|--proxy-user|--http-user)[\s=]+["']?[^\s:"']+:)([^\s"']+)()`),
	// Windows /flag:SECRET and /flag SECRET forms (cmdkey /pass:, schtasks
	// /rp, net use /p:, runas-like tools).
	regexp.MustCompile(`(?i)((?:^|\s)/(?:pass|password|pwd|pw|p|rp|sp)(?::|\s+))("[^"]*"|[^\s"/]+)()`),
	// net use \\server\share SECRET /user:...
	regexp.MustCompile(`(?i)(\bnet(?:\.exe)?\s+use\s+(?:[a-z]:\s+)?\\\\\S+\s+)("[^"]*"|[^\s/"*][^\s"]*)()`),
	// Well-known token formats anywhere: JWTs, GitHub, Slack, AWS keys.
	regexp.MustCompile(`()(\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}|\bgh[pousr]_[A-Za-z0-9]{30,}|\bgithub_pat_\w{30,}|\bxox[abposr]-[\w-]{10,}|\bAKIA[0-9A-Z]{16}\b)()`),

	// Security review 2 (SR-10 re-test): eleven more forms. The tool names
	// are case-insensitive; the flags are exact where case changes their
	// meaning (sqlcmd -P is the password, -p is not; ldapsearch -W prompts).
	//
	// sqlcmd / osql / bcp / isql -P SECRET
	regexp.MustCompile(`((?i:\b(?:sqlcmd|osql|bcp|isql)(?:\.exe)?)["']?\s(?:.*?\s)?-P\s*)("[^"]*"|'[^']*'|[^\s"'-][^\s"']*)()`),
	// docker / podman / nerdctl / buildah / skopeo login ... -p SECRET
	regexp.MustCompile(`((?i:\b(?:docker|podman|nerdctl|buildah|skopeo)(?:\.exe)?\s(?:.*?\s)?login)\s(?:.*?\s)?-p\s*)("[^"]*"|'[^']*'|[^\s"'-][^\s"']*)()`),
	// net use \\server\share /user:NAME SECRET
	regexp.MustCompile(`(?i)(\bnet(?:\.exe)?\s+use\s.*?\s/user:\S+\s+)("[^"]*"|[^\s/"*][^\s"]*)()`),
	// Samba-style -U user%SECRET (smbclient, rpcclient, smbcacls, winexe).
	regexp.MustCompile(`(?i)((?:^|\s)(?:-U|--user|--username)[\s=]+["']?[^\s%"']+%)([^\s"']+)()`),
	// impacket targets [domain/]user:SECRET@host, after a .py or
	// impacket-* tool (so image references like repo/img:tag@sha256 are
	// left alone).
	regexp.MustCompile(`(?i)((?:\.py|\bimpacket-[\w-]+)["']?\s(?:.*?\s)?["']?(?:[\w.-]+/)?[\w.$-]+:)([^\s@"']+)(@)`),
	// ldapsearch / ldapmodify / ... -w SECRET
	regexp.MustCompile(`((?i:\bldap\w*(?:\.exe)?)["']?\s(?:.*?\s)?-w\s*)("[^"]*"|'[^']*'|[^\s"'-][^\s"']*)()`),
	// openssl -passin / -passout / -pass / -kpass pass:SECRET
	regexp.MustCompile(`(?i)((?:^|\s)-(?:passin|passout|pass|kpass)\s+["']?pass:)([^\s"']+)()`),
	// 7-Zip and RAR -pSECRET (attached only: a bare -p prompts).
	regexp.MustCompile(`((?i:\b(?:7z[arz]?|7zz|rar|unrar|winrar)(?:\.exe)?)["']?\s(?:.*?\s)?-p)([^\s"']+)()`),
	// PowerShell ConvertTo-SecureString [-String] "SECRET" [-AsPlainText -Force]
	regexp.MustCompile(`(?i)(\bConvertTo-SecureString(?:\s+-(?:AsPlainText|Force)\b)*\s+(?:-String\s+)?)("[^"]*"|'[^']*'|[^\s"'-][^\s"']*)()`),
}

// shortPasswordFlag is -pSECRET / -p SECRET, redacted only for tools where
// -p means a password (for most tools it is a port or a path).
var shortPasswordFlag = regexp.MustCompile(`((?:^|\s)-p)(\s*)("[^"]*"|'[^']*'|[^\s"'-][^\s"']*)`)

var passwordDashP = regexp.MustCompile(`(?i)(?:^|[\s\\/"'])(?:mysql|mysqldump|mysqladmin|mysqlimport|mariadb|mariadb-dump|sshpass|az|az\.cmd|psexec|psexec64|paexec|rdesktop)(?:\.exe)?["']?(?:\s|$)`)

// Keyword prefilters (proposal collect-shared-redaction.md). A rule's
// regular expression runs only when the value contains one of its literal
// keywords, which every match of that expression must contain. The output
// is identical to running every expression (TestRedactMatchesReference
// checks it on a corpus), but a value with nothing secret-looking costs a
// few substring searches instead of a regexp scan from every word start.
//
// Exactness rests on three facts:
//   - Go's (?i) folds ASCII letters only to ASCII, except k (Kelvin sign
//     U+212A) and s (long s U+017F). The prefilter compares ASCII case-
//     insensitively and sends any value with a non-ASCII byte down the
//     full path.
//   - \b, \w and \s are ASCII-only in Go, so they add no other matches.
//   - A replacement writes "[REDACTED]", which contains no keyword and
//     cannot join two pieces of text into one, so keywords found in the
//     original value are a superset of those in any later intermediate.
//     (The keywords are found in one pass over the original value.)
var (
	// secretArg: every match contains one of these (case-insensitive).
	secretArgKeywords = []string{"token", "secret", "password", "passwd", "pwd", "apikey", "api_key", "api-key", "credential", "private"}
	// extraKeywords[i] are the keywords of extraSecrets[i]; one of them is
	// in every match. extraCaseSensitive[i] marks an expression without
	// (?i), whose keywords must match exactly.
	extraKeywords = [][]string{
		{"://"},
		{"authorization"},
		{"bearer"},
		{"-u"},
		{"/p", "/rp", "/sp"},
		{"net"},
		{"eyJ", "gh", "github_pat_", "xox", "AKIA"},
		{"sqlcmd", "osql", "bcp", "isql"},
		{"login"},
		{"net"},
		{"-u"},
		{".py", "impacket-"},
		{"ldap"},
		{"pass:"},
		{"7z", "rar"},
		{"convertto-securestring"},
	}
	extraCaseSensitive = []bool{false, false, false, false, false, false, true, false, false, false, false, false, false, false, false, false}
)

// Rule bits for keywordHits: bit 0 is secretArg, bit 1+i is extraSecrets[i].
type keyword struct {
	word string // lower case unless exact
	bit  uint32
	// exact: compare byte for byte (case-sensitive expression).
	exact bool
}

// keywordsByFirst indexes every keyword by its first byte, lower-cased
// (exact keywords are verified byte for byte after the lookup), and
// keywordBigrams holds the lower-cased first two bytes of every keyword,
// so most positions of a value are skipped after one table lookup. Every
// keyword is at least two bytes long.
var keywordsByFirst, keywordBigrams = func() (t [256][]keyword, bg [1 << 16 / 64]uint64) {
	add := func(w string, bit uint32, exact bool) {
		if !exact {
			w = strings.ToLower(w)
		}
		l := strings.ToLower(w)
		t[l[0]] = append(t[l[0]], keyword{w, bit, exact})
		g := uint16(l[0])<<8 | uint16(l[1])
		bg[g/64] |= 1 << (g % 64)
	}
	for _, w := range secretArgKeywords {
		add(w, 1, false)
	}
	for i, ws := range extraKeywords {
		for _, w := range ws {
			add(w, 1<<(i+1), extraCaseSensitive[i])
		}
	}
	return t, bg
}()

var allKeywordBits = uint32(1)<<(len(extraKeywords)+1) - 1

// lowerASCII lower-cases one ASCII byte.
func lowerASCII(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

// keywordHits returns the rule bits whose keywords occur in an ASCII value.
func keywordHits(s string) uint32 {
	var hits uint32
	for i := 0; i+1 < len(s); i++ {
		lc := lowerASCII(s[i])
		g := uint16(lc)<<8 | uint16(lowerASCII(s[i+1]))
		if keywordBigrams[g/64]&(1<<(g%64)) == 0 {
			continue
		}
		for _, k := range keywordsByFirst[lc] {
			if hits&k.bit != 0 || len(s)-i < len(k.word) {
				continue
			}
			var ok bool
			if k.exact {
				ok = s[i:i+len(k.word)] == k.word
			} else {
				ok = hasPrefixLowerASCII(s[i:], k.word)
			}
			if ok {
				hits |= k.bit
			}
		}
		if hits == allKeywordBits {
			break
		}
	}
	return hits
}

// hasPrefixLowerASCII reports whether s starts with the lower-case word,
// ignoring ASCII case.
func hasPrefixLowerASCII(s, word string) bool {
	for j := 0; j < len(word); j++ {
		c := s[j]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != word[j] {
			return false
		}
	}
	return true
}

// RedactCommandLine replaces secret-looking argument values with
// "[REDACTED]", keeping the argument names so the event stays useful.
func RedactCommandLine(s string) string {
	if s == "" {
		return s
	}
	if !isASCII(s) {
		return redactCommandLineFull(s)
	}
	hits := keywordHits(s)
	if hits&1 != 0 {
		s = secretArg.ReplaceAllString(s, "${1}[REDACTED]")
	}
	for i, re := range extraSecrets {
		if hits&(1<<(i+1)) != 0 {
			s = re.ReplaceAllString(s, "${1}[REDACTED]${3}")
		}
	}
	// shortPasswordFlag is case-sensitive and needs "-p".
	if strings.Contains(s, "-p") {
		s = redactShortPassword(s)
	}
	return s
}

// redactCommandLineFull runs every expression with no prefilter: the
// reference behaviour, used for values with non-ASCII bytes.
func redactCommandLineFull(s string) string {
	if s == "" {
		return s
	}
	s = secretArg.ReplaceAllString(s, "${1}[REDACTED]")
	for _, re := range extraSecrets {
		s = re.ReplaceAllString(s, "${1}[REDACTED]${3}")
	}
	return redactShortPassword(s)
}

func redactShortPassword(s string) string {
	if passwordDashP.MatchString(s) {
		s = shortPasswordFlag.ReplaceAllStringFunc(s, func(m string) string {
			sm := shortPasswordFlag.FindStringSubmatch(m)
			if sm[3] == "[REDACTED]" {
				return m
			}
			return sm[1] + sm[2] + "[REDACTED]"
		})
	}
	return s
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// RedactSecrets redacts the command line and any top-level raw_event string
// field whose name mentions a command line. The runtime calls it on every
// event before validation, so no module can ship an unredacted secret.
func (e *Event) RedactSecrets() {
	if e.Process != nil {
		e.Process.CmdLine = RedactCommandLine(e.Process.CmdLine)
	}
	for k, v := range e.Raw {
		if s, ok := v.(string); ok && isCommandKey(k) {
			e.Raw[k] = RedactCommandLine(s)
		}
	}
}

// isCommandKey is (?i)cmd|command without a regexp. No non-ASCII rune
// folds to or lower-cases to c, m, d, o, a or n, so lower-casing is exact.
func isCommandKey(k string) bool {
	l := strings.ToLower(k)
	return strings.Contains(l, "cmd") || strings.Contains(l, "command")
}
