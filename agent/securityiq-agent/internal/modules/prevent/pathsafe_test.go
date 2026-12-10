package prevent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
)

// Paths from the 2026-12-10 security review (SR-04) and variants.
var remotePaths = []string{
	`\\attacker.example\share`,
	`\\attacker.example\share\rules.json`,
	`//attacker.example/share`,
	`\/attacker.example/share`,
	`\\?\UNC\attacker\share`,
	`\\?\C:\Windows`,
	`\\.\pipe\x`,
	`\\.\PhysicalDrive0`,
	`\??\UNC\attacker\share`,
	`\??\C:\x`,
	`\??/UNC/attacker/share`, // mixed-slash NT prefixes; pathsafe.LocalAbs accepts `/??\x` as a POSIX path
	`/??\UNC\attacker\share`,
}

func TestCheckPathSyntax(t *testing.T) {
	for _, p := range remotePaths {
		if err := checkPathSyntax(p); !errors.Is(err, errUnsafePath) {
			t.Errorf("%q accepted", p)
		}
		if err := localAbs(p); err == nil {
			t.Errorf("localAbs(%q) accepted", p)
		}
		if err := checkPatternSafe(p); err == nil {
			t.Errorf("pattern %q accepted", p)
		}
		if err := checkArtefactPath(p); err == nil {
			t.Errorf("artefact path %q accepted", p)
		}
	}
	for _, p := range []string{"", "relative/dir", `C:relative`, `\rooted`, `C:\x\..`, `/a/../b`, "/a\x00b", "/a\nb", "/a\rb", `C:\x:ads`, `C:\x\y.txt:Zone.Identifier`} {
		if err := checkPathSyntax(p); err == nil {
			t.Errorf("%q accepted", p)
		}
	}
	for _, p := range []string{"/home", "/var/tmp/x", `C:\Users`, `d:/data`} {
		if err := checkPathSyntax(p); err != nil {
			t.Errorf("%q refused: %v", p, err)
		}
	}
	for _, p := range []string{`C:x.json`, `\x.json`, "../x.json", "a/../../x.json"} {
		if err := checkArtefactPath(p); err == nil {
			t.Errorf("artefact path %q accepted", p)
		}
	}
	for _, p := range []string{"artefacts/h.json", "/opt/siq/h.json", `C:\siq\h.json`} {
		if err := checkArtefactPath(p); err != nil {
			t.Errorf("artefact path %q refused: %v", p, err)
		}
	}
	if runtime.GOOS != "windows" {
		if err := localAbs(`C:\Users`); err == nil {
			t.Errorf("a Windows path is not local on %s", runtime.GOOS)
		}
	}
}

// TestPreventPolicyRefusesUNC is the review's PoC TestPoCPreventPolicyAcceptsUNC
// turned around: every path field refuses UNC and device paths.
func TestPreventPolicyRefusesUNC(t *testing.T) {
	key := `"signing_public_keys":["11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="]`
	poc := `{` + key + `,
	  "rule_sets":["\\\\attacker.example\\share\\rules.json"],
	  "schedule":{"interval":"1h","paths":["\\\\attacker.example\\share"]},
	  "canaries":{"extra_roots":["\\\\attacker.example\\share"]}}`
	if _, err := ParsePolicy([]byte(poc)); err == nil {
		t.Fatal("review PoC policy accepted")
	}
	for _, p := range remotePaths {
		js, _ := json.Marshal(p)
		for _, field := range []string{
			`"rule_sets":[` + string(js) + `]`,
			`"hash_sets":[` + string(js) + `]`,
			`"schedule":{"interval":"1h","paths":[` + string(js) + `]}`,
			`"canaries":{"extra_roots":[` + string(js) + `]}`,
			`"exclusions":[` + string(js) + `]`,
		} {
			if _, err := ParsePolicy([]byte(`{` + key + `,` + field + `}`)); err == nil {
				t.Errorf("accepted %s", field)
			}
		}
	}
	// Exclusions that are paths follow the policy path rules; globs and
	// absolute prefixes stay valid.
	for _, ex := range []string{`/a/../b`, `C:\x:ads`, "/var/log/x\ny", `D:\data\..\x`} {
		js, _ := json.Marshal(ex)
		if _, err := ParsePolicy([]byte(`{"exclusions":[` + string(js) + `]}`)); err == nil {
			t.Errorf("exclusion %q accepted", ex)
		}
	}
	for _, ex := range []string{`*.iso`, `/var/cache/*`, `C:\Windows\WinSxS`, `node_modules`} {
		js, _ := json.Marshal(ex)
		if _, err := ParsePolicy([]byte(`{"exclusions":[` + string(js) + `]}`)); err != nil {
			t.Errorf("exclusion %q refused: %v", ex, err)
		}
	}
}

func TestScanPathRefusesUNC(t *testing.T) {
	f := newFixture(t)
	f.apply(nil)
	for _, p := range remotePaths {
		res := f.m.Execute(f.ctx, scanCmd(p))
		if res.Status != command.Failed || !strings.Contains(res.Detail, "not a local absolute path") {
			t.Errorf("SCAN_PATH %q: %s %s", p, res.Status, res.Detail)
		}
		if _, err := f.m.ScanFileNow(p); err == nil {
			t.Errorf("ScanFileNow(%q) accepted", p)
		}
	}
	// On-access events for shares are ignored, never queued.
	f.apply(map[string]interface{}{"on_access": map[string]interface{}{"enabled": true}})
	before := len(f.m.queue)
	f.m.OnFileEvent(events.Event{Type: events.FileCreate, Module: "telemetry", File: &events.File{Path: `\\attacker\share\x.exe`}})
	if len(f.m.queue) != before {
		t.Fatal("UNC on-access path queued")
	}
}

func TestCanaryRefusesUNC(t *testing.T) {
	for _, p := range remotePaths {
		if err := ensureCanaryFolder(p); err == nil {
			t.Errorf("canary folder %q accepted", p)
		}
		if isOwnedCanaryFolder(p) {
			t.Errorf("isOwnedCanaryFolder(%q) probed", p)
		}
	}
	// A manifest written by an older agent with a share path is pruned.
	dir := t.TempDir()
	local := filepath.Join(dir, "c.docx")
	m := canaryManifest{Canaries: []canaryRecord{{Path: `\\attacker\share\c.docx`}, {Path: local}}}
	writeFile(t, filepath.Join(dir, canaryManifestName), mustJSON(m))
	c, err := LoadCanaries(dir)
	if err != nil {
		t.Fatal(err)
	}
	if ps := c.Paths(); len(ps) != 1 || ps[0] != local {
		t.Fatalf("paths = %v", ps)
	}
}

func TestFollowSymlinkToShareSkipped(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs a privilege on Windows")
	}
	dir := t.TempDir()
	if err := os.Symlink(`//attacker.example/share`, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "a.txt"), []byte("x"))
	s := markerEngine(t).ScanTree(t.Context(), dir, Limits{FollowSymlinks: true}, budgetOK(), nil)
	if s.FilesScanned != 1 || s.FilesSkipped != 1 || s.Errors != 0 {
		t.Fatalf("summary = %+v", s)
	}
}
