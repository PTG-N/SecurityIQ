package collect

import (
	"regexp"
	"strings"

	"github.com/securityiq/agent/internal/events"
)

// Redaction of collected values (security review 2026-12-10, SR-10).
//
// The shared events.RedactCommandLine only catches secrets whose argument
// name says so (--password x, TOKEN=x). Command lines, service image paths,
// scheduled-task actions and event-log fields gathered by this module also
// carry credentials in other forms, and a bundle is read by many analysts.
// redactValue runs the shared redactor and then this module's extra rules,
// which cover the forms the review found passing through:
//
//   - URL userinfo:            postgresql://app:PASS@db
//   - Authorization headers:   -H "Authorization: Bearer …", Bearer …
//   - user:pass pairs:         curl -u user:PASS, --user, --proxy-user
//   - short -p flags of tools: mysql -pPASS, sshpass -p PASS, az login -p PASS
//   - Windows flags:           cmdkey /pass:PASS, schtasks /rp PASS, /p:PASS
//   - positional passwords:    net use \\srv\c$ PASS /user:…, net user bob PASS
//   - JWTs and high-entropy tokens (mixed case and digits, 32+ characters),
//     except a PowerShell -EncodedCommand payload, which analysts need.
//
// Every rule keeps the argument name and replaces only the value, so rows
// stay useful for triage. The rules are fixed; nothing here is configurable
// from the server.

const redacted = "[REDACTED]"

// value matches one argument value: a quoted string or a bare word.
const value = `("[^"]*"|'[^']*'|[^\s"']+)`

type redactRule struct {
	// need lists lower-case substrings of which the value must contain at
	// least one for the rule to apply. It is checked first, so the regular
	// expressions run only on the few values that can match: a bundle can
	// hold megabytes of paths and command lines, and the module must stay
	// within the agent's CPU budget.
	need []string
	re   *regexp.Regexp
	repl string
	// only, when set, limits the rule to lines it matches.
	only *regexp.Regexp
}

var (
	reMySQL   = regexp.MustCompile(`(?i)(?:^|[\s\\/"'])(?:mysql|mysqldump|mysqladmin|mysqlimport|mysqlshow|mysqlcheck|mariadb|mariadb-dump)(?:\.exe)?(?:["'\s]|$)`)
	reSSHPass = regexp.MustCompile(`(?i)(?:^|[\s\\/"'])sshpass(?:\.exe)?(?:["'\s]|$)`)
	reAzLogin = regexp.MustCompile(`(?i)(?:^|[\s\\/"'])az(?:\.cmd|\.exe)?["']?\s+login\b`)
	reSchTask = regexp.MustCompile(`(?i)(?:^|[\s\\/"'])schtasks(?:\.exe)?(?:["'\s]|$)`)
	reNetUse  = regexp.MustCompile(`(?i)(?:^|[\s\\/"'])net1?(?:\.exe)?["']?\s+use\s`)
)

var redactRules = []redactRule{
	// scheme://user:pass@host
	{need: []string{"://"}, re: regexp.MustCompile(`(?i)(\b[a-z][a-z0-9+.-]*://[^\s/:@"']*:)[^\s/@"']+@`), repl: "${1}" + redacted + "@"},
	// Authorization: <scheme> <credential>
	{need: []string{"authorization"}, re: regexp.MustCompile(`(?i)(\b(?:proxy-)?authorization\s*:\s*(?:(?:bearer|basic|token|digest|negotiate|ntlm|apikey)\s+)?)[^\s"']+`), repl: "${1}" + redacted},
	{need: []string{"bearer"}, re: regexp.MustCompile(`(?i)(\bbearer\s+)[A-Za-z0-9._~+/=-]{8,}`), repl: "${1}" + redacted},
	// -u user:pass, --user user:pass, --proxy-user=user:pass
	{need: []string{"-u", "-proxy-user"}, re: regexp.MustCompile(`(?i)((?:^|\s)(?:-u\s*|-U\s*|--user(?:\s+|=)|--proxy-user(?:\s+|=))["']?[^\s:"']+:)[^\s"']+`), repl: "${1}" + redacted},
	// mysql -pPASS (attached only: "-p db" means "prompt, then use db")
	{need: []string{"mysql", "mariadb"}, re: regexp.MustCompile(`((?:^|\s)-p)([^\s"']+|"[^"]*"|'[^']*')`), repl: "${1}" + redacted, only: reMySQL},
	// sshpass -p PASS / -pPASS
	{need: []string{"sshpass"}, re: regexp.MustCompile(`((?:^|\s)-p\s*)` + value), repl: "${1}" + redacted, only: reSSHPass},
	// az login -p PASS / --password handled by the shared redactor
	{need: []string{"login"}, re: regexp.MustCompile(`((?:^|\s)-p\s+)` + value), repl: "${1}" + redacted, only: reAzLogin},
	// /pass:PASS, /password:PASS, /p:PASS, /pwd=PASS, /rp:PASS
	{need: []string{"/p", "/rp"}, re: regexp.MustCompile(`(?i)((?:^|\s)/(?:pass|password|passwd|pwd|pw|p|rp)\s*[:=]\s*)` + value), repl: "${1}" + redacted},
	// schtasks /rp PASS, /p PASS
	{need: []string{"schtasks"}, re: regexp.MustCompile(`(?i)((?:^|\s)/(?:rp|p)\s+)` + value), repl: "${1}" + redacted, only: reSchTask},
	// net use [X:|*] \\srv\share PASS ...
	{need: []string{"use"}, re: regexp.MustCompile(`(?i)(\buse\s+(?:(?:[a-z]:|\*)\s+)?\\\\[^\s"']+\s+)([^\s/*"'][^\s"']*|"[^"]*")`), repl: "${1}" + redacted, only: reNetUse},
	// net use ... /user:name PASS
	{need: []string{"/u"}, re: regexp.MustCompile(`(?i)((?:^|\s)/u(?:ser)?:\S+\s+)([^\s/*"'][^\s"']*|"[^"]*")`), repl: "${1}" + redacted, only: reNetUse},
	// net user NAME PASS [/add]
	{need: []string{"user"}, re: regexp.MustCompile(`(?i)(\bnet1?(?:\.exe)?["']?\s+user\s+(?:"[^"]*"|[^\s/"']+)\s+)([^\s/*"'][^\s"']*|"[^"]*")`), repl: "${1}" + redacted},
	// JSON Web Tokens
	{need: []string{"eyj"}, re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`), repl: redacted},
}

// sharedKeywords are the words of which every match of the shared
// events.RedactCommandLine pattern contains one (it is case-insensitive).
// Values without any skip that pattern, whose leading [\w.-]* makes long
// words slow to scan. TestSharedKeywordsCoverSharedRedactor keeps the two
// in step.
var sharedKeywords = []string{"token", "secret", "password", "passwd", "pwd", "apikey", "api_key", "api-key", "credential", "private"}

// minTokenLen is the shortest word redactHighEntropy considers.
const minTokenLen = 32

func tokenByte(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '+' || c == '=' || c == '-'
}

// encodedCommandBefore matches a PowerShell -e/-enc/-EncodedCommand flag
// right before a token.
var encodedCommandBefore = regexp.MustCompile(`(?i)(?:^|\s)[-/]e[a-z]*\s+["']?$`)

// looksSecret reports whether a 32+ character word is likely a key or token:
// it mixes upper case, lower case and digits. Hex digests, GUIDs and words
// do not.
func looksSecret(tok string) bool {
	var up, low, dig bool
	for _, r := range tok {
		switch {
		case r >= 'A' && r <= 'Z':
			up = true
		case r >= 'a' && r <= 'z':
			low = true
		case r >= '0' && r <= '9':
			dig = true
		}
	}
	return up && low && dig
}

// redactHighEntropy replaces whole words of minTokenLen or more token
// characters that look like keys. It is a single linear scan.
func redactHighEntropy(s string) string {
	var b strings.Builder
	last := 0
	for i := 0; i < len(s); {
		if !tokenByte(s[i]) {
			i++
			continue
		}
		start := i
		for i < len(s) && tokenByte(s[i]) {
			i++
		}
		end := i
		if end-start < minTokenLen {
			continue
		}
		// Whole words only: part of a path or a longer identifier is not a token.
		if start > 0 && strings.IndexByte(`/\.`, s[start-1]) >= 0 {
			continue
		}
		if end < len(s) && strings.IndexByte(`/\.`, s[end]) >= 0 {
			continue
		}
		if !looksSecret(s[start:end]) || encodedCommandBefore.MatchString(s[:start]) {
			continue
		}
		b.WriteString(s[last:start])
		b.WriteString(redacted)
		last = end
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// redactValue removes credentials from a collected command line or other
// free-text value.
func redactValue(s string) string {
	if s == "" {
		return s
	}
	lower := strings.ToLower(s)
	if containsAny(lower, sharedKeywords) {
		s = events.RedactCommandLine(s)
		lower = strings.ToLower(s)
	}
	for _, r := range redactRules {
		if !containsAny(lower, r.need) || r.only != nil && !r.only.MatchString(s) {
			continue
		}
		s = r.re.ReplaceAllString(s, r.repl)
		lower = strings.ToLower(s)
	}
	return redactHighEntropy(s)
}

func containsAny(s string, subs []string) bool {
	if len(subs) == 0 {
		return true
	}
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}
