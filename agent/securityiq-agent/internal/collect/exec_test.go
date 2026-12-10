package collect

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// SR-12: every probe resolves to a fixed absolute path; unknown names and
// unlisted absolute paths are refused, never looked up on PATH.
func TestProbesNeverUsePATH(t *testing.T) {
	for _, bad := range []string{"sh", "bash", "cmd.exe", "/tmp/uname", `C:\Users\Public\powershell.exe`, "../uname"} {
		if _, err := resolveProbe(bad); err == nil {
			t.Errorf("resolveProbe(%q) accepted", bad)
		}
	}
	for name, paths := range probeBinaries() {
		for _, p := range paths {
			if !filepath.IsAbs(p) && !(runtime.GOOS == "windows" && strings.HasPrefix(p, `C:\`)) {
				t.Errorf("%s: %q is not absolute", name, p)
			}
		}
	}
	if _, err := run("definitely-not-a-probe"); err == nil {
		t.Error("run accepted an unlisted program")
	}
}

// Every program name the collectors for this OS pass to run() or have() is
// allow-listed (the scan reads this OS's files only).
func TestEveryProbeIsAllowListed(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	call := regexp.MustCompile(`\b(?:run|have)\("([^"]+)"`)
	allowed := probeBinaries()
	listed := map[string]bool{}
	for _, ps := range allowed {
		for _, p := range ps {
			listed[p] = true
		}
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		for _, other := range []string{"windows", "darwin", "linux"} {
			if other != runtime.GOOS && strings.HasSuffix(strings.TrimSuffix(f, ".go"), "_"+other) {
				f = ""
			}
		}
		if f == "" {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range call.FindAllStringSubmatch(string(raw), -1) {
			name := m[1]
			if name == "/usr/local/bin/jamf" { // existence check only, never run
				continue
			}
			if _, ok := allowed[name]; !ok && !listed[name] {
				t.Errorf("%s: probe %q is not in probeBinaries", f, name)
			}
		}
	}
}
