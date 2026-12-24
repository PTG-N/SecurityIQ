package main

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/modules/access"
	"github.com/securityiq/agent/internal/modules/appcontrol"
	"github.com/securityiq/agent/internal/modules/assist"
	"github.com/securityiq/agent/internal/modules/bitlocker"
	"github.com/securityiq/agent/internal/modules/collect"
	cfgmod "github.com/securityiq/agent/internal/modules/config"
	"github.com/securityiq/agent/internal/modules/devicecontrol"
	"github.com/securityiq/agent/internal/modules/dlp"
	"github.com/securityiq/agent/internal/modules/experience"
	"github.com/securityiq/agent/internal/modules/firewall"
	"github.com/securityiq/agent/internal/modules/inventory"
	"github.com/securityiq/agent/internal/modules/netdetect"
	"github.com/securityiq/agent/internal/modules/patch"
	"github.com/securityiq/agent/internal/modules/posture"
	"github.com/securityiq/agent/internal/modules/prevent"
	"github.com/securityiq/agent/internal/modules/ransomguard"
	"github.com/securityiq/agent/internal/modules/respond"
	"github.com/securityiq/agent/internal/modules/software"
	"github.com/securityiq/agent/internal/modules/telemetry"
	"github.com/securityiq/agent/internal/modules/webfilter"
)

func contractsDoc(t *testing.T) string {
	t.Helper()
	dir, _ := os.Getwd()
	for i := 0; i < 8; i++ {
		if raw, err := os.ReadFile(filepath.Join(dir, "docs/agent/CONTRACTS.md")); err == nil {
			return string(raw)
		}
		dir = filepath.Dir(dir)
	}
	t.Skip("docs/agent/CONTRACTS.md not found; run from a full checkout")
	return ""
}

// docSection returns the text under heading (e.g. "### `patch`") up to the
// next heading of the same or a higher level.
func docSection(doc, heading string) string {
	i := strings.Index(doc, "\n"+heading+"\n")
	if i < 0 {
		return ""
	}
	rest := doc[i+len(heading)+2:]
	level := strings.SplitN(heading, " ", 2)[0]
	for _, stop := range []string{"\n" + level + " ", "\n## "} {
		if j := strings.Index(rest, stop); j >= 0 {
			rest = rest[:j]
		}
	}
	return rest
}

// policyKeys lists the JSON keys a policy struct parses, dotted for nested
// objects ("fim.paths"), with "<name>" for map keys ("tables.<name>.key").
func policyKeys(t reflect.Type, prefix string, out *[]string) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		name := strings.Split(f.Tag.Get("json"), ",")[0]
		if name == "-" || name == "" {
			continue
		}
		key := prefix + name
		ft := f.Type
		for ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		switch {
		case ft.Kind() == reflect.Struct:
			policyKeys(ft, key+".", out)
		case ft.Kind() == reflect.Slice && ft.Elem().Kind() == reflect.Struct:
			*out = append(*out, key)
			policyKeys(ft.Elem(), key+".", out)
		case ft.Kind() == reflect.Map && ft.Elem().Kind() == reflect.Struct:
			*out = append(*out, key)
			policyKeys(ft.Elem(), key+".<name>.", out)
		default:
			*out = append(*out, key)
		}
	}
}

// Every key a module's policy parser reads must appear in the table of its
// section in CONTRACTS.md, and every documented section must be a module
// that consumes policy.
func TestPolicyKeysDocumented(t *testing.T) {
	doc := contractsDoc(t)
	structs := map[string]interface{}{
		"posture":       posture.Config{},
		"telemetry":     telemetry.Config{},
		"respond":       respond.Config{},
		"prevent":       prevent.Policy{},
		"inventory":     inventory.Policy{},
		"patch":         patch.Config{},
		"software":      software.Config{},
		"collect":       collect.Policy{},
		"access":        access.Config{},
		"webfilter":     webfilter.Config{},
		"devicecontrol": devicecontrol.Config{},
		"config":        cfgmod.Config{},
		"firewall":      firewall.Config{},
		"experience":    experience.Config{},
		"netdetect":     netdetect.Config{},
		"dlp":           dlp.Config{},
		"assist":        assist.Config{},
		"appcontrol":    appcontrol.Config{},
		"bitlocker":     bitlocker.Policy{},
		"ransomguard":   ransomguard.Policy{},
	}
	consumers := map[string]bool{}
	for _, m := range append(laneModules(), &posture.Module{}) {
		if _, ok := m.(module.PolicyConsumer); ok {
			consumers[m.Name()] = true
		}
	}
	for name := range consumers {
		if _, ok := structs[name]; !ok {
			t.Errorf("module %s consumes policy but this test has no policy struct for it", name)
		}
	}
	policy := docSection(doc, "## Policy sections")
	for name, v := range structs {
		if !consumers[name] {
			t.Errorf("%s has a policy struct but its module is not a PolicyConsumer", name)
		}
		if !strings.Contains(policy, "| `"+name+"` |") {
			t.Errorf("section %s is missing from the Policy sections table", name)
		}
		sec := docSection(doc, "### `"+name+"`")
		if sec == "" {
			t.Errorf("CONTRACTS.md has no \"### `%s`\" section", name)
			continue
		}
		var keys []string
		policyKeys(reflect.TypeOf(v), "", &keys)
		if len(keys) == 0 {
			t.Errorf("%s: no policy keys found by reflection", name)
		}
		for _, k := range keys {
			if !strings.Contains(sec, "| `"+k+"` |") {
				t.Errorf("CONTRACTS.md section %s does not document key %s", name, k)
			}
		}
	}
}

// commandSupport is the "Command support by OS" table of CONTRACTS.md:
// owning module, then "yes" or "no" for windows, linux and darwin.
var commandSupport = map[command.Type]struct {
	module string
	os     map[string]bool
}{
	command.TerminateProcess:  {"respond", all},
	command.BlockProcess:      {"respond", all},
	command.UnblockProcess:    {"respond", all},
	command.BlockHash:         {"respond", all},
	command.UnblockHash:       {"respond", all},
	command.QuarantineFile:    {"respond", all},
	command.RestoreFile:       {"respond", all},
	command.IsolateEndpoint:   {"respond", all},
	command.ReleaseIsolation:  {"respond", all},
	command.ScanPath:          {"prevent", all},
	command.ScanDevice:        {"prevent", all},
	command.InstallPatches:    {"patch", all},
	command.InstallSoftware:   {"software", windowsOnly},
	command.UninstallSoftware: {"software", windowsOnly},
	command.RunApprovedQuery:  {"collect", all},
	command.CollectArtefact:   {"collect", all},
	command.RefreshPolicy:     {"agent", all},
	command.ApplyDNSFilter:    {"webfilter", all},
	command.RemoveDNSFilter:   {"webfilter", all},
	// Device control: macOS answers each command (monitor + eject only).
	command.ApplyDeviceControl:     {"devicecontrol", all},
	command.RemoveDeviceControl:    {"devicecontrol", all},
	command.AllowDeviceTemporarily: {"devicecontrol", all},
	command.RevokeDeviceException:  {"devicecontrol", all},
	// Batch F3: configuration enforcement (CONFIG-ENFORCEMENT.md).
	command.ApplyConfigBaseline:  {"config", all},
	command.RevertConfig:         {"config", all},
	command.ApplyFirewallPolicy:  {"firewall", all},
	command.RemoveFirewallPolicy: {"firewall", all},
	// Decision 15: endpoint DLP blocking (user mode).
	command.ApplyDLPPolicy:  {"dlp", all},
	command.RemoveDLPPolicy: {"dlp", all},
	// Batch D2: view-only remote assistance, Windows only (REMOTE-ASSISTANCE.md 8).
	command.StartAssistSession: {"assist", windowsOnly},
	command.EndAssistSession:   {"assist", windowsOnly},
	// Decision 15 (itops): on-demand patch assessment.
	command.AssessPatches: {"patch", all},
	// Decision 15: container image stores are read on Linux only.
	command.CollectContainerImages: {"containers", linuxOnly},
	// Lane agentctl: the core-registered guard module (internal/guard).
	command.SetSafeMode:         {"agentctl", all},
	command.ResetCircuitBreaker: {"agentctl", all},
	command.RollbackAgentUpdate: {"agentctl", all},
	command.SetUninstallCode:    {"agentctl", all},
	// Decision 17 (SME EPP-01): Windows App Control only (APP-CONTROL.md 4).
	command.ApplyAppControlPolicy:  {"appcontrol", windowsOnly},
	command.RemoveAppControlPolicy: {"appcontrol", windowsOnly},
	// Decision 17 (SME MGT-02.1): BitLocker only (BITLOCKER-RANSOMWARE.md 2).
	command.EscrowBitLockerKey: {"bitlocker", windowsOnly},
	command.RotateBitLockerKey: {"bitlocker", windowsOnly},
	command.EnableBitLocker:    {"bitlocker", windowsOnly},
}

var (
	all         = map[string]bool{"windows": true, "linux": true, "darwin": true}
	windowsOnly = map[string]bool{"windows": true}
	linuxOnly   = map[string]bool{"linux": true}
)

// hostDependent modules need a provider binary on the host (apt-get, dpkg,
// msiexec, ...), so Supported() may fail on a build host for reasons the
// table does not describe.
var hostDependent = map[string]bool{"patch": true, "software": true}

// TestCommandSupportByOS: every catalogue command has exactly one owner, the
// one in the table; on the OS the test runs on, a "yes" command's owner is
// Supported() (unless it depends on host binaries); and CONTRACTS.md shows
// the same table. Handles() is OS-independent, so the same registry is
// built by every GOOS build of this test; Windows and macOS CI runs check
// their own column, this host checks the others statically.
func TestCommandSupportByOS(t *testing.T) {
	for _, typ := range command.Types() {
		if _, ok := commandSupport[typ]; !ok {
			t.Errorf("catalogue command %s is missing from commandSupport", typ)
		}
	}
	for typ := range commandSupport {
		if _, ok := command.Lookup(typ); !ok {
			t.Errorf("commandSupport lists %s, which is not in the catalogue", typ)
		}
	}

	r := module.NewRegistry(log.New(io.Discard, "", 0))
	mods := append([]module.Module{&posture.Module{}}, laneModules()...)
	byName := map[string]module.Module{}
	owner := map[command.Type]string{}
	for _, m := range mods {
		if err := r.Register(m); err != nil {
			t.Fatalf("register %s: %v", m.Name(), err) // a second owner fails here
		}
		byName[m.Name()] = m
		if h, ok := m.(module.CommandHandler); ok {
			for _, c := range h.Handles() {
				owner[c] = m.Name()
			}
		}
	}
	for typ, want := range commandSupport {
		got := owner[typ]
		if want.module == "agent" || want.module == "agentctl" {
			// Owned by the agent's own control module (internal/agent,
			// TestControlModuleHandlesRefreshPolicy) or its guard module
			// (internal/guard, registered by agent.New); no lane module may claim it.
			if got != "" {
				t.Errorf("%s is claimed by %s; it belongs to the agent", typ, got)
			}
			continue
		}
		if got != want.module {
			t.Errorf("%s: owner %q, table says %q", typ, got, want.module)
			continue
		}
		if want.os[runtime.GOOS] && !hostDependent[got] {
			if err := byName[got].Supported(); err != nil {
				t.Errorf("%s is documented as supported on %s but %s is not: %v", typ, runtime.GOOS, got, err)
			}
		}
	}

	// CONTRACTS.md table matches commandSupport.
	sec := docSection(contractsDoc(t), "## Command support by OS")
	row := regexp.MustCompile("(?m)^\\| (`[A-Z_]+`(?:, `[A-Z_]+`)*) \\| ([a-z]+) \\| ([^|]+) \\| ([^|]+) \\| ([^|]+) \\|$")
	seen := map[command.Type]bool{}
	for _, m := range row.FindAllStringSubmatch(sec, -1) {
		for _, c := range regexp.MustCompile("`([A-Z_]+)`").FindAllStringSubmatch(m[1], -1) {
			typ := command.Type(c[1])
			seen[typ] = true
			want, ok := commandSupport[typ]
			if !ok {
				t.Errorf("CONTRACTS.md lists unknown command %s", typ)
				continue
			}
			if m[2] != want.module {
				t.Errorf("CONTRACTS.md: %s owned by %s, test table says %s", typ, m[2], want.module)
			}
			for i, goos := range []string{"windows", "linux", "darwin"} {
				yes := strings.HasPrefix(strings.TrimSpace(m[3+i]), "yes")
				if yes != want.os[goos] {
					t.Errorf("CONTRACTS.md: %s on %s says %q, test table says supported=%v", typ, goos, strings.TrimSpace(m[3+i]), want.os[goos])
				}
			}
		}
	}
	var missing []string
	for typ := range commandSupport {
		if !seen[typ] {
			missing = append(missing, string(typ))
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("CONTRACTS.md \"Command support by OS\" lacks %v", missing)
	}
}
