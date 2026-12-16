package experience

import (
	"context"
	"sort"
	"strings"
	"time"
	"unicode"
)

// collector reads the platform's counters. It is stateful (CPU and disk
// queue are deltas between calls) and used by one goroutine at a time.
// Every method is read-only: nothing here changes the device.
type collector interface {
	// CPUPercent is whole-machine busy % since the previous call (the
	// first call primes and returns ok=false), or an approximation the
	// collector names in source.
	CPUPercent() (pct float64, source string, ok bool)
	Memory() (usedPct float64, totalMB uint64, ok bool)
	Disk() (usedPct float64, freeMB uint64, ok bool)
	DiskQueue() (q float64, ok bool)
	Battery() (batteryInfo, bool)
	// Boot returns the latest boot measurement, or ok=false when the
	// platform has none. ID changes once per boot; the module reports a
	// measurement only once per ID.
	Boot() (bootInfo, bool)
	// Crashes returns crash and hang records in (since, until].
	Crashes(since, until time.Time) ([]crashRecord, bool)
	Network() netInfo
	Ping(ctx context.Context, n netInfo, count int, timeout time.Duration) (pingStats, bool)
	OSBuild() string
}

type batteryInfo struct {
	ChargePct    float64
	HasCharge    bool
	HealthPct    float64
	HasHealth    bool
	CycleCount   int
	HasCycles    bool
	OnAC         bool
	HasACState   bool
	HealthSource string
}

type bootInfo struct {
	ID         string
	At         time.Time
	BootMs     float64
	LogonMs    float64
	HasLogon   bool
	PostBootMs float64
	HasPost    bool
}

// crashRecord is one crash or hang of one application. App is a program
// name only: never a path, a document or a user.
type crashRecord struct {
	App  string
	Hang bool
	At   time.Time
}

// cleanAppName reduces a program name or path to a bounded base name.
// Paths are cut to their last element; anything unprintable is dropped.
func cleanAppName(s string) string {
	if i := strings.LastIndexAny(s, `/\`); i >= 0 {
		s = s[i+1:]
	}
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		if unicode.IsPrint(r) && r != '"' && r != '\'' {
			b.WriteRune(r)
		}
		if b.Len() >= 64 {
			break
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

// crashTable counts crashes and hangs per application name, bounded.
type crashTable struct {
	byApp          map[string]*appCount
	crashes, hangs int
}

type appCount struct {
	App            string
	Crashes, Hangs int
}

const maxCrashNames = 64
const reportCrashNames = 20

func (t *crashTable) add(r crashRecord) {
	if t.byApp == nil {
		t.byApp = map[string]*appCount{}
	}
	app := cleanAppName(r.App)
	if r.Hang {
		t.hangs++
	} else {
		t.crashes++
	}
	c := t.byApp[app]
	if c == nil {
		if len(t.byApp) >= maxCrashNames {
			app = "other"
			c = t.byApp[app]
		}
		if c == nil {
			c = &appCount{App: app}
			t.byApp[app] = c
		}
	}
	if r.Hang {
		c.Hangs++
	} else {
		c.Crashes++
	}
}

// top returns the 20 names with most events, the rest summed as "other".
func (t *crashTable) top() []map[string]interface{} {
	list := make([]*appCount, 0, len(t.byApp))
	for _, c := range t.byApp {
		list = append(list, c)
	}
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i].Crashes+list[i].Hangs, list[j].Crashes+list[j].Hangs
		if a != b {
			return a > b
		}
		return list[i].App < list[j].App
	})
	var out []map[string]interface{}
	other := appCount{App: "other"}
	for _, c := range list {
		if len(out) >= reportCrashNames || c.App == "other" {
			other.Crashes += c.Crashes
			other.Hangs += c.Hangs
			continue
		}
		out = append(out, map[string]interface{}{"app": c.App, "crashes": c.Crashes, "hangs": c.Hangs})
	}
	if other.Crashes+other.Hangs > 0 {
		out = append(out, map[string]interface{}{"app": "other", "crashes": other.Crashes, "hangs": other.Hangs})
	}
	return out
}
