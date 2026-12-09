package collect

import (
	"context"
	"errors"
	"time"

	"github.com/securityiq/agent/internal/module"
)

// env is what a collector function may use: the fixed-invocation runner, the
// resource governor and the row limit it should stop at. It carries nothing
// from the command: collectors take no parameters.
type env struct {
	runner Runner
	budget module.Budget
	limit  int
}

func (e *env) allow() bool { return e.budget == nil || e.budget.Allow() }

// collectorFunc is a built-in collector. It is Go code compiled into the
// agent; the catalogue can only switch it on or off.
type collectorFunc func(ctx context.Context, e *env) ([]Row, error)

// errUnsupported marks a collector that does not exist on this platform.
var errUnsupported = errors.New("not supported on this platform")

// errBudget marks work stopped because the resource governor refused it.
var errBudget = errors.New("stopped: agent over resource budget")

// QuerySpec describes one approved query id.
type QuerySpec struct {
	ID          string
	Description string
	// Key lists the fields that identify a row for scheduled diffing.
	Key []string
	// Volatile fields are ignored when deciding whether a row changed.
	Volatile []string
	// DefaultEnabled: enabled when no catalogue is installed.
	DefaultEnabled bool
	DefaultMaxRows int
	// DefaultInterval > 0 schedules the query when no catalogue is installed.
	DefaultInterval time.Duration
}

// querySpecs is the closed list of query ids, the same on every platform so
// "unknown" and "not on this OS" are always told apart.
var querySpecs = []QuerySpec{
	{ID: "processes", Description: "Running processes: pid, parent, user, executable, redacted command line",
		Key: []string{"pid", "path"}, DefaultEnabled: true, DefaultMaxRows: 5000},
	{ID: "listening_ports", Description: "Listening TCP and bound UDP sockets with owning process",
		Key: []string{"protocol", "address", "port"}, Volatile: []string{"pid"}, DefaultEnabled: true, DefaultMaxRows: 2000},
	{ID: "network_connections", Description: "Open TCP connections with owning process",
		Key: []string{"protocol", "local_address", "local_port", "remote_address", "remote_port"}, DefaultEnabled: true, DefaultMaxRows: 5000},
	{ID: "logged_in_users", Description: "Interactive and remote sessions",
		Key: []string{"user", "tty", "host"}, DefaultEnabled: true, DefaultMaxRows: 500},
	{ID: "users", Description: "Local user accounts",
		Key: []string{"username"}, DefaultEnabled: true, DefaultMaxRows: 2000},
	{ID: "local_admins", Description: "Members of the local administrator groups",
		Key: []string{"username", "group"}, DefaultEnabled: true, DefaultMaxRows: 500},
	{ID: "installed_software", Description: "Installed packages and applications",
		Key: []string{"name", "source"}, DefaultEnabled: true, DefaultMaxRows: 10000},
	{ID: "services", Description: "Services and daemons with state and start mode",
		Key: []string{"name"}, Volatile: []string{"state", "pid"}, DefaultEnabled: true, DefaultMaxRows: 5000},
	{ID: "scheduled_tasks", Description: "Task Scheduler tasks, cron entries, systemd timers, launchd calendar jobs",
		Key: []string{"source", "name"}, Volatile: []string{"state"}, DefaultEnabled: true, DefaultMaxRows: 5000,
		DefaultInterval: 6 * time.Hour},
	{ID: "startup_items", Description: "Autostart entries: Run keys and startup folders, systemd wants, XDG autostart, launch agents and daemons",
		Key: []string{"source", "name"}, DefaultEnabled: true, DefaultMaxRows: 5000, DefaultInterval: 6 * time.Hour},
	{ID: "kernel_modules", Description: "Loaded kernel modules, kernel extensions or drivers",
		Key: []string{"name"}, Volatile: []string{"state", "refcount", "size"}, DefaultEnabled: true, DefaultMaxRows: 5000,
		DefaultInterval: 24 * time.Hour},
	{ID: "usb_devices", Description: "Attached USB devices",
		Key: []string{"vendor_id", "product_id", "serial", "name"}, DefaultEnabled: true, DefaultMaxRows: 500},
	{ID: "dns_cache", Description: "Resolver cache entries (Windows only)",
		Key: []string{"name", "type", "data"}, DefaultEnabled: true, DefaultMaxRows: 2000},
	{ID: "browser_extensions", Description: "Chrome, Edge and Firefox extensions per user profile",
		Key: []string{"browser", "user", "profile", "id"}, DefaultEnabled: true, DefaultMaxRows: 5000,
		DefaultInterval: 24 * time.Hour},
}

// ArtefactSpec describes one approved artefact id: a bundle of sections,
// each produced by a built-in collector.
type ArtefactSpec struct {
	ID          string
	Description string
	// Sections name query ids or artefact-only collectors.
	Sections []string
	// DefaultMaxRows bounds each section.
	DefaultMaxRows int
}

var artefactSpecs = []ArtefactSpec{
	{ID: "process_hashes", Description: "Process list with SHA-256 of every executable",
		Sections: []string{"process_hashes"}, DefaultMaxRows: 5000},
	{ID: "autoruns", Description: "Everything that starts automatically",
		Sections: []string{"startup_items", "scheduled_tasks", "services", "kernel_modules", "browser_extensions"}, DefaultMaxRows: 5000},
	{ID: "windows_event_logs", Description: "Recent Security 4624/4625/4688 and System events (Windows)",
		Sections: []string{"eventlog_security", "eventlog_system"}, DefaultMaxRows: 1000},
	{ID: "linux_auth_log", Description: "Tail of /var/log/auth.log or /var/log/secure (Linux)",
		Sections: []string{"auth_log"}, DefaultMaxRows: 2000},
	{ID: "prefetch_listing", Description: "Prefetch file names and times only, no contents (Windows)",
		Sections: []string{"prefetch"}, DefaultMaxRows: 2000},
	{ID: "scheduled_tasks", Description: "Scheduled tasks, cron and timers",
		Sections: []string{"scheduled_tasks"}, DefaultMaxRows: 5000},
	{ID: "network_connections", Description: "Open connections and listening sockets",
		Sections: []string{"network_connections", "listening_ports"}, DefaultMaxRows: 5000},
	{ID: "dns_cache", Description: "Resolver cache (Windows)",
		Sections: []string{"dns_cache"}, DefaultMaxRows: 2000},
	{ID: "triage", Description: "First-response triage: processes with hashes, network, sessions, admins, autoruns",
		Sections: []string{"process_hashes", "network_connections", "listening_ports", "logged_in_users", "local_admins",
			"startup_items", "scheduled_tasks"}, DefaultMaxRows: 5000},
}

// sectionOnly lists the collectors that exist only as artefact sections.
var sectionOnly = []string{"process_hashes", "eventlog_security", "eventlog_system", "auth_log", "prefetch"}

func lookupQuery(id string) (QuerySpec, bool) {
	for _, q := range querySpecs {
		if q.ID == id {
			return q, true
		}
	}
	return QuerySpec{}, false
}

func lookupArtefact(id string) (ArtefactSpec, bool) {
	for _, a := range artefactSpecs {
		if a.ID == id {
			return a, true
		}
	}
	return ArtefactSpec{}, false
}

// collectors returns the built-in collectors for this platform: query ids
// and artefact-only section ids. platformCollectors is in the OS files.
func collectors() map[string]collectorFunc {
	return platformCollectors()
}

// SupportedQueries lists the query ids this platform implements.
func SupportedQueries() []string { return SupportedQueriesOf(collectors()) }

// SupportedArtefacts lists the artefact ids with at least one section this
// platform implements.
func SupportedArtefacts() []string { return SupportedArtefactsOf(collectors()) }
