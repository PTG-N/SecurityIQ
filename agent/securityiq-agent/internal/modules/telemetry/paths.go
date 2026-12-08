package telemetry

import (
	"strings"
	"unicode/utf8"
)

// Small, OS-neutral helpers shared by the sensors; unit-tested on every
// runner.

// baseName returns the last element of a Windows or POSIX path.
func baseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// truncate cuts s to at most max bytes on a rune boundary and marks the cut.
func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…[truncated]"
}

// registryHive rewrites kernel registry paths to the familiar hive names:
// \REGISTRY\MACHINE\x → HKLM\x, \REGISTRY\USER\x → HKU\x. Other values
// (relative names) are returned unchanged.
func registryHive(k string) string {
	up := strings.ToUpper(k)
	switch {
	case strings.HasPrefix(up, `\REGISTRY\MACHINE`):
		return "HKLM" + k[len(`\REGISTRY\MACHINE`):]
	case strings.HasPrefix(up, `\REGISTRY\USER`):
		return "HKU" + k[len(`\REGISTRY\USER`):]
	case strings.HasPrefix(up, `\REGISTRY\A\`):
		return "HKA" + k[len(`\REGISTRY\A`):] // app hives
	}
	return k
}
