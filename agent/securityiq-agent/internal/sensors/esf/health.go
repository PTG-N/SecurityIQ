package esf

import (
	"sort"
	"strings"
)

// Unavailable lists the event types the macOS sensor cannot collect in user
// mode without cgo, and what would provide each. Everything else the
// policy can ask for on a Mac is collected.
var Unavailable = map[string]string{
	"image_load": "needs Endpoint Security (ES_EVENT_TYPE_NOTIFY_MMAP)",
	"dns_query":  "needs a Network Extension DNS proxy; macOS has no user-mode DNS query log",
}

// Part is the state of one event source of the macOS sensor.
type Part struct {
	Name    string // "process", "files", "network", "logon"
	Mode    string // "sysctl-poll", "kqueue", "pcblist", "utmpx"
	Problem string // empty when the source works
}

// Summarize turns the sources and the wanted-but-unavailable event types
// into the sensor status. It is degraded only for what is really missing:
// a wanted event type nothing can collect, or a source that is failing,
// each named in the detail. Known limits of polling (a process that lives
// less than one poll interval) are documented, not reported as degraded.
func Summarize(parts []Part, wanted func(string) bool) (mode string, degraded bool, detail string) {
	ps := append([]Part(nil), parts...)
	sort.Slice(ps, func(i, j int) bool { return ps[i].Name < ps[j].Name })
	var modes, problems []string
	for _, p := range ps {
		if p.Mode != "" {
			modes = append(modes, p.Mode)
		}
		if p.Problem != "" {
			problems = append(problems, p.Name+": "+p.Problem)
		}
	}
	var missing []string
	for _, t := range []string{"dns_query", "image_load"} {
		if wanted(t) {
			missing = append(missing, t+" ("+Unavailable[t]+")")
		}
	}
	if len(missing) > 0 {
		problems = append(problems, "not collected on macOS: "+strings.Join(missing, ", "))
	}
	mode = strings.Join(modes, "+")
	if mode == "" {
		mode = "idle"
	}
	return mode, len(problems) > 0, strings.Join(problems, "; ")
}
