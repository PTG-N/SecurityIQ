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

// RedactCommandLine replaces secret-looking argument values with
// "[REDACTED]", keeping the argument names so the event stays useful.
func RedactCommandLine(s string) string {
	if s == "" {
		return s
	}
	return secretArg.ReplaceAllString(s, "${1}[REDACTED]")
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
