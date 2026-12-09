//go:build darwin

package collect

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// The macOS collectors use fixed invocations of the system tools below and
// read property lists and crontabs directly.
var (
	invPs        = approve(binPs, 30*time.Second, 16<<20, "-axww", "-o", "pid=,ppid=,uid=,user=,args=")
	invPsComm    = approve(binPs, 30*time.Second, 8<<20, "-axww", "-o", "pid=,comm=")
	invLsofTCPL  = approve(binLsof, 60*time.Second, 8<<20, "-nP", "-iTCP", "-sTCP:LISTEN")
	invLsofUDP   = approve(binLsof, 60*time.Second, 8<<20, "-nP", "-iUDP")
	invLsofEst   = approve(binLsof, 60*time.Second, 16<<20, "-nP", "-iTCP", "-sTCP:ESTABLISHED")
	invWho       = approve(binWho, 10*time.Second, 1<<20)
	invLaunchctl = approve(binLaunchctl, 30*time.Second, 4<<20, "list")
	invDsclUsers = approve(binDscl, 30*time.Second, 4<<20, ".", "-list", "/Users", "UniqueID")
	invDsclAdmin = approve(binDscl, 30*time.Second, 1<<20, ".", "-read", "/Groups/admin", "GroupMembership")
	invKextstat  = approve(binKextstat, 30*time.Second, 4<<20, "-l")
	invSPUSB     = approve(binSystemProfiler, 60*time.Second, 8<<20, "SPUSBDataType", "-json")
)

func platformCollectors() map[string]collectorFunc {
	return map[string]collectorFunc{
		"processes":       func(ctx context.Context, e *env) ([]Row, error) { return runParse(ctx, e, invPs, parsePsAxo) },
		"listening_ports": macListening,
		"network_connections": func(ctx context.Context, e *env) ([]Row, error) {
			return runParse(ctx, e, invLsofEst, func(b []byte) []Row { return parseLsof(b, false) })
		},
		"logged_in_users": func(ctx context.Context, e *env) ([]Row, error) { return runParse(ctx, e, invWho, parseWho) },
		"users": func(ctx context.Context, e *env) ([]Row, error) {
			return runParse(ctx, e, invDsclUsers, parseDsclUsers)
		},
		"local_admins":       macAdmins,
		"installed_software": macSoftware,
		"services": func(ctx context.Context, e *env) ([]Row, error) {
			return runParse(ctx, e, invLaunchctl, parseLaunchctlList)
		},
		"scheduled_tasks":    macScheduled,
		"startup_items":      macStartup,
		"kernel_modules":     func(ctx context.Context, e *env) ([]Row, error) { return runParse(ctx, e, invKextstat, parseKextstat) },
		"usb_devices":        macUSB,
		"browser_extensions": macBrowserExtensions,
		"process_hashes":     macProcessHashes,
	}
}

func runParse(ctx context.Context, e *env, inv invocation, parse func([]byte) []Row) ([]Row, error) {
	out, err := e.runner.Run(ctx, inv)
	if err != nil {
		return nil, err
	}
	return parse(out), nil
}

func macListening(ctx context.Context, e *env) ([]Row, error) {
	tcp, err1 := runParse(ctx, e, invLsofTCPL, func(b []byte) []Row { return parseLsof(b, true) })
	udp, err2 := runParse(ctx, e, invLsofUDP, func(b []byte) []Row { return parseLsof(b, true) })
	if err1 != nil && err2 != nil {
		return nil, err1
	}
	return append(tcp, udp...), nil
}

func macAdmins(ctx context.Context, e *env) ([]Row, error) {
	out, err := e.runner.Run(ctx, invDsclAdmin)
	if err != nil {
		return nil, err
	}
	var rows []Row
	for _, m := range parseDsclMembers(out) {
		rows = append(rows, Row{"username": m, "group": "admin", "source": "dscl"})
	}
	return rows, nil
}

func macSoftware(ctx context.Context, e *env) ([]Row, error) {
	var rows []Row
	for _, dir := range []string{"/Applications", "/Applications/Utilities"} {
		ents, _ := os.ReadDir(dir)
		for _, ent := range ents {
			if !strings.HasSuffix(ent.Name(), ".app") {
				continue
			}
			if !e.allow() {
				return rows, errBudget
			}
			r := Row{"name": strings.TrimSuffix(ent.Name(), ".app"), "path": filepath.Join(dir, ent.Name()), "source": "applications"}
			if data, err := readCapped(filepath.Join(dir, ent.Name(), "Contents", "Info.plist"), 1<<20); err == nil {
				if d, err := parsePlistDict(data); err == nil {
					if v := d["CFBundleShortVersionString"]; v != "" {
						r["version"] = v
					}
					r["bundle_id"] = d["CFBundleIdentifier"]
				}
			}
			rows = append(rows, r)
		}
	}
	return rows, nil
}

// launchdDirs are the launch agent and daemon folders outside /System.
func launchdDirs() []homeDir {
	dirs := []homeDir{{Path: "/Library/LaunchAgents"}, {Path: "/Library/LaunchDaemons"}}
	for _, h := range homesUnder("/Users") {
		dirs = append(dirs, homeDir{User: h.User, Path: filepath.Join(h.Path, "Library", "LaunchAgents")})
	}
	return dirs
}

func launchdItems(match func(map[string]string) bool, source string) []Row {
	var rows []Row
	for _, d := range launchdDirs() {
		ents, _ := os.ReadDir(d.Path)
		sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
		for _, ent := range ents {
			if !strings.HasSuffix(ent.Name(), ".plist") {
				continue
			}
			p := filepath.Join(d.Path, ent.Name())
			r := Row{"source": source, "name": p, "path": p, "user": d.User}
			data, err := readCapped(p, 1<<20)
			if err != nil {
				continue
			}
			pl, err := parsePlistDict(data)
			if err != nil {
				r["parse_error"] = err.Error()
				if match(nil) {
					rows = append(rows, r)
				}
				continue
			}
			if !match(pl) {
				continue
			}
			r["label"] = pl["Label"]
			prog := pl["Program"]
			if prog == "" {
				prog = pl["ProgramArguments"]
			}
			r["program"] = prog
			r["run_at_load"] = pl["RunAtLoad"] == "true"
			r["keep_alive"] = pl["KeepAlive"] != "" && pl["KeepAlive"] != "false"
			r["disabled"] = pl["Disabled"] == "true"
			if v := pl["StartInterval"]; v != "" {
				r["schedule"] = "every " + v + "s"
			} else if pl["StartCalendarInterval"] != "" {
				r["schedule"] = "calendar"
			}
			rows = append(rows, r)
		}
	}
	return rows
}

func macStartup(ctx context.Context, e *env) ([]Row, error) {
	return launchdItems(func(map[string]string) bool { return true }, "launchd"), nil
}

func macScheduled(ctx context.Context, e *env) ([]Row, error) {
	rows := launchdItems(func(p map[string]string) bool {
		return p != nil && (p["StartInterval"] != "" || p["StartCalendarInterval"] != "")
	}, "launchd_calendar")
	if data, err := readCapped("/etc/crontab", 1<<20); err == nil {
		rows = append(rows, parseCron(data, "/etc/crontab", "", true)...)
	}
	ents, _ := os.ReadDir("/usr/lib/cron/tabs")
	for _, ent := range ents {
		p := filepath.Join("/usr/lib/cron/tabs", ent.Name())
		if data, err := readCapped(p, 1<<20); err == nil && ent.Type().IsRegular() {
			rows = append(rows, parseCron(data, p, ent.Name(), false)...)
		}
	}
	return rows, nil
}

func macUSB(ctx context.Context, e *env) ([]Row, error) {
	out, err := e.runner.Run(ctx, invSPUSB)
	if err != nil {
		return nil, err
	}
	return flattenSPUSB(out)
}

var macBrowserRoots = []browserProfileRoot{
	{Browser: "chrome", Rel: "Library/Application Support/Google/Chrome"},
	{Browser: "edge", Rel: "Library/Application Support/Microsoft Edge"},
	{Browser: "brave", Rel: "Library/Application Support/BraveSoftware/Brave-Browser"},
	{Browser: "firefox", Rel: "Library/Application Support/Firefox/Profiles", Firefox: true},
}

func macBrowserExtensions(ctx context.Context, e *env) ([]Row, error) {
	return browserExtensions(ctx, e, homesUnder("/Users"), macBrowserRoots)
}

func macProcessHashes(ctx context.Context, e *env) ([]Row, error) {
	rows, err := runParse(ctx, e, invPs, parsePsAxo)
	if err != nil {
		return nil, err
	}
	if out, err := e.runner.Run(ctx, invPsComm); err == nil {
		paths := parsePsComm(out)
		for _, r := range rows {
			pid, _ := r["pid"].(int64)
			if p := paths[pid]; strings.HasPrefix(p, "/") {
				r["path"] = p
			}
		}
	}
	return addHashes(ctx, e, rows, func(r Row) string { s, _ := r["path"].(string); return s })
}
