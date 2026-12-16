package command

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// processSpawners are the only non-test files that may start a process.
// Each runs a fixed, absolute binary with arguments built in code; none
// takes a program, argument list or script from a command, policy field or
// artefact. Adding a file here needs a review against CLAUDE.md rule 1.
// Each entry is the exact number of process-starting call sites in the
// file, so a new call site in a reviewed file also fails (SR-23).
var processSpawners = map[string]struct {
	calls int
	why   string
}{
	"cmd/agent/applyupdate.go":                      {2, "apply-update: `<verified staged binary> version`, and systemctl/launchctl/sc with fixed service names (runFixed)"},
	"internal/collect/exec.go":                      {1, "posture probes: allow-listed absolute paths only (probeBinaries, SR-12), fixed PATH"},
	"internal/modules/collect/runner.go":            {1, "sealed registry of byte-identical fixed invocations (TestRunnerRefusesUnapprovedInvocations)"},
	"internal/modules/patch/runner/runner.go":       {1, "allow-listed absolute binaries, no shell (used by patch and software)"},
	"internal/modules/respond/responder_windows.go": {1, "netsh.exe from System32 with fixed argument lists (isolation fallback)"},
	"internal/sensors/esf/pf.go":                    {1, "pfctl with fixed arguments (macOS isolation)"},
	"internal/sensors/linux/isolate_linux.go":       {2, "nft with a generated ruleset of validated prefixes (Linux isolation)"},
	"internal/modules/webfilter/system_linux.go":    {1, "systemctl try-reload-or-restart systemd-resolved.service, fixed arguments (APPLY_DNS_FILTER)"},
	"internal/modules/devicecontrol/darwin.go":      {1, "/usr/sbin/ioreg with constant arguments and /usr/sbin/diskutil list/eject/unmountDisk/mountDisk/mount readOnly with a disk id from diskutil's own output, checked ^disk[0-9]+(s[0-9]+)?$ (device control)"},
	"internal/modules/firewall/enforcer_linux.go":   {1, "nft -c -f / -f with the module's own generated ruleset file, and nft -j list table inet securityiq_firewall (fixed paths, no shell)"},
	"internal/modules/webfilter/system_darwin.go":   {1, "/usr/sbin/networksetup -listallnetworkservices / -getdnsservers / -setdnsservers with service names from its own output (APPLY_DNS_FILTER)"},
	"internal/modules/assist/desktop_windows.go":    {1, "CreateProcessAsUserW of the agent's own executable (os.Executable) as `assist-helper` in the logged-in user's session, fixed command line, stdin/stdout pipes (view-only remote assistance, REMOTE-ASSISTANCE.md 8.1)"},
	"internal/modules/config/runner.go":             {1, "fixed absolute paths only (systemctl, sshd -t; netsh advfirewall set <profile> state; socketfilterfw, spctl, defaults), argument lists built from constants and bounded integers (APPLY_CONFIG_BASELINE, REVERT_CONFIG)"},
}

// spawnCalls are selector calls that start a process without os/exec.
var spawnCalls = map[string]bool{
	"os.StartProcess": true, "syscall.StartProcess": true, "syscall.ForkExec": true,
	"syscall.Exec": true, "syscall.CreateProcess": true, "windows.CreateProcess": true,
	"syscall.CreateProcessAsUser": true, "windows.CreateProcessAsUser": true,
}

func agentRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("agent module root not found at %s", root)
	}
	return root
}

// walkGo parses every non-test .go file under the agent module (all build
// tags: the scan is textual, so Windows and macOS files are included).
func walkGo(t *testing.T, fn func(rel string, f *ast.File)) map[string]bool {
	root := agentRoot(t)
	dirs := map[string]bool{}
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == "testdata" || strings.HasPrefix(n, ".") && path != root {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Errorf("parse %s: %v", rel, err)
			return nil
		}
		dirs[filepath.ToSlash(filepath.Dir(rel))] = true
		fn(rel, f)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return dirs
}

// requireScanned fails if a module folder was not scanned, so the scope
// cannot silently shrink when a module moves.
func requireScanned(t *testing.T, dirs map[string]bool) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(agentRoot(t), "internal", "modules"))
	if err != nil {
		t.Fatal(err)
	}
	var mods []string
	for _, e := range entries {
		if e.IsDir() {
			mods = append(mods, "internal/modules/"+e.Name())
		}
	}
	for _, want := range append(mods, "internal/modules/collect", "internal/modules/software",
		"internal/modules/patch", "internal/modules/patch/runner", "internal/sensors/linux", "cmd/agent") {
		if !dirs[want] {
			t.Errorf("%s was not scanned", want)
		}
	}
}

func testProcessSpawningConfined(t *testing.T) {
	found := map[string]bool{}
	dirs := walkGo(t, func(rel string, f *ast.File) {
		spawns, calls := false, 0
		for _, imp := range f.Imports {
			if p, _ := strconv.Unquote(imp.Path.Value); p == "os/exec" {
				spawns = true
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				if x, ok := sel.X.(*ast.Ident); ok {
					name := x.Name + "." + sel.Sel.Name
					if spawnCalls[name] || name == "exec.Command" || name == "exec.CommandContext" {
						spawns = true
						calls++
					}
				}
			}
			return true
		})
		if !spawns {
			return
		}
		found[rel] = true
		want, ok := processSpawners[rel]
		if !ok {
			t.Errorf("%s starts processes but is not a reviewed spawner (CLAUDE.md rule 1); route it through a fixed-invocation runner", rel)
		} else if calls != want.calls {
			t.Errorf("%s has %d process-starting call sites, %d reviewed; review the change and update processSpawners", rel, calls, want.calls)
		}
	})
	requireScanned(t, dirs)
	var stale []string
	for rel := range processSpawners {
		if !found[rel] {
			stale = append(stale, rel)
		}
	}
	sort.Strings(stale)
	if len(stale) > 0 {
		t.Errorf("processSpawners lists files that no longer start processes: %v", stale)
	}
}

// executionKey matches JSON keys that would carry something to run.
var executionKey = regexp.MustCompile(`^(cmd|command|commands|command_line|commandline|cmdline|script|scripts|sql|query_sql|shell|exec|execute|args|argv|arguments|program|binary|run|run_as)$`)

// testNoExecutionKeys: no struct in a module folder (policy sections,
// catalogues, manifests) has a JSON key naming a command, script or SQL.
func testNoExecutionKeys(t *testing.T) {
	tag := regexp.MustCompile(`json:"([^",]*)`)
	dirs := walkGo(t, func(rel string, f *ast.File) {
		if !strings.HasPrefix(rel, "internal/modules/") && !strings.HasPrefix(rel, "internal/policy/") &&
			rel != "internal/module/software.go" {
			return
		}
		ast.Inspect(f, func(n ast.Node) bool {
			field, ok := n.(*ast.Field)
			if !ok || field.Tag == nil {
				return true
			}
			raw, _ := strconv.Unquote(field.Tag.Value)
			if m := tag.FindStringSubmatch(raw); m != nil && executionKey.MatchString(strings.ToLower(m[1])) {
				t.Errorf("%s: JSON key %q looks like an execution input (CLAUDE.md rule 1)", rel, m[1])
			}
			return true
		})
	})
	requireScanned(t, dirs)
}
