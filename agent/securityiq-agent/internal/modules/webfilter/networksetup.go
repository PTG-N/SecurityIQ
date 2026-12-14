package webfilter

import (
	"net/netip"
	"strings"
)

// parseServices reads `networksetup -listallnetworkservices`: the first
// line is a note, disabled services start with '*'.
func parseServices(out string) []string {
	var s []string
	for i, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if i == 0 && strings.Contains(line, "asterisk") || line == "" || strings.HasPrefix(line, "*") {
			continue
		}
		s = append(s, line)
	}
	return s
}

// parseDNSServers reads `networksetup -getdnsservers <service>`: one
// address per line, or a sentence when none is set (nil).
func parseDNSServers(out string) []string {
	var s []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if _, err := netip.ParseAddr(line); err == nil {
			s = append(s, line)
		}
	}
	return s
}
