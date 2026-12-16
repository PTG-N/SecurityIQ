package experience

// Parsers for macOS. Platform-neutral so they are unit tested on every OS.

import (
	"encoding/binary"
	"path"
	"regexp"
	"strings"
)

var diagDateRe = regexp.MustCompile(`[-_]\d{4}-\d{2}-\d{2}-\d{6}`)

// diagReportApp extracts the process name from a DiagnosticReports file
// name (Safari-2026-12-14-101010.ips, Mail_2026-12-14-101010_host.crash).
// The host name, date and the file itself are never reported; system
// reports that are not an application crash or hang are skipped.
func diagReportApp(name string) (app string, hang, ok bool) {
	ext := path.Ext(name)
	switch ext {
	case ".ips", ".crash":
	case ".hang", ".spin":
		hang = true
	default:
		return "", false, false
	}
	for _, skip := range []string{"JetsamEvent", "shutdown_stall", "panic", "ResetCounter", "Analytics", "LowBattery", "Kernel"} {
		if strings.HasPrefix(name, skip) {
			return "", false, false
		}
	}
	loc := diagDateRe.FindStringIndex(name)
	if loc == nil || loc[0] == 0 {
		return "", false, false
	}
	if strings.Contains(strings.ToLower(name[loc[1]:]), "hang") {
		hang = true
	}
	return name[:loc[0]], hang, true
}

// darwinLoadavg decodes sysctl vm.loadavg (struct loadavg: three fixpt_t
// uint32 and a long fscale). syscall.Sysctl drops one trailing NUL byte,
// so the input may be one byte short.
func darwinLoadavg(raw []byte) (load1 float64, ok bool) {
	if len(raw) < 12 {
		return 0, false
	}
	b := make([]byte, 24)
	copy(b, raw)
	l := binary.LittleEndian.Uint32(b[0:])
	scale := binary.LittleEndian.Uint64(b[16:])
	if scale == 0 {
		return 0, false
	}
	return float64(l) / float64(scale), true
}
