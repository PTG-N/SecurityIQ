package events

import "regexp"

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
}

// shortPasswordFlag is -pSECRET / -p SECRET, redacted only for tools where
// -p means a password (for most tools it is a port or a path).
var shortPasswordFlag = regexp.MustCompile(`((?:^|\s)-p)(\s*)("[^"]*"|'[^']*'|[^\s"'-][^\s"']*)`)

var passwordDashP = regexp.MustCompile(`(?i)(?:^|[\s\\/"'])(?:mysql|mysqldump|mysqladmin|mysqlimport|mariadb|mariadb-dump|sshpass|az|az\.cmd)(?:\.exe)?["']?(?:\s|$)`)

// RedactCommandLine replaces secret-looking argument values with
// "[REDACTED]", keeping the argument names so the event stays useful.
func RedactCommandLine(s string) string {
	if s == "" {
		return s
	}
	s = secretArg.ReplaceAllString(s, "${1}[REDACTED]")
	for _, re := range extraSecrets {
		s = re.ReplaceAllString(s, "${1}[REDACTED]${3}")
	}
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

func isCommandKey(k string) bool {
	return commandKey.MatchString(k)
}

var commandKey = regexp.MustCompile(`(?i)cmd|command`)
