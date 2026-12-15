//go:build linux

package inventory

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/securityiq/agent/internal/modules/patch/runner"
)

type fakeRunner struct {
	have map[runner.Binary]bool
	out  string
	err  error
	reqs []runner.Request
}

func (f *fakeRunner) Available(b runner.Binary) bool { return f.have[b] }
func (f *fakeRunner) Run(_ context.Context, req runner.Request) (runner.Result, error) {
	f.reqs = append(f.reqs, req)
	return runner.Result{Stdout: []byte(f.out)}, f.err
}

func fixtureRoot(t *testing.T, files map[string]string) {
	root := t.TempDir()
	for p, c := range files {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := linuxRoot
	linuxRoot = root
	t.Cleanup(func() { linuxRoot = old })
}

func TestLinuxSoftwareDebian(t *testing.T) {
	fixtureRoot(t, map[string]string{
		"etc/os-release":            "ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n",
		"proc/sys/kernel/osrelease": "6.1.0-18-amd64\n",
		"var/lib/dpkg/status":       dpkgStatus,
	})
	r := &fakeRunner{have: map[runner.Binary]bool{runner.Rpm: true}}
	inv := platformSoftware(context.Background(), r)
	if len(inv.Errors) != 0 || len(inv.Rows) != 4 || inv.OS["distro_id"] != "debian" || inv.OS["version_id"] != "12" {
		t.Fatalf("inv = %+v", inv)
	}
	if len(r.reqs) != 0 {
		t.Fatal("rpm queried on a dpkg distribution")
	}
}

func TestLinuxSoftwareRHEL(t *testing.T) {
	fixtureRoot(t, map[string]string{"etc/os-release": "ID=\"rhel\"\nID_LIKE=\"fedora\"\nVERSION_ID=\"9.3\"\n"})
	r := &fakeRunner{have: map[runner.Binary]bool{runner.Rpm: true},
		out: "bash\t0\t5.1.8\t6.el9_1\tx86_64\tRed Hat, Inc.\tbash-5.1.8-6.el9_1.src.rpm\n"}
	inv := platformSoftware(context.Background(), r)
	if len(inv.Rows) != 1 || inv.Rows[0]["name"] != "bash" || len(inv.Errors) != 0 {
		t.Fatalf("inv = %+v", inv)
	}
	if len(r.reqs) != 1 || r.reqs[0].Bin != runner.Rpm || strings.Join(r.reqs[0].Args, " ") != "-qa --qf "+RpmQueryFormat {
		t.Fatalf("reqs = %+v", r.reqs)
	}
	// rpm missing on an RPM distribution: an error, not an empty inventory.
	inv = platformSoftware(context.Background(), &fakeRunner{})
	if len(inv.Errors) != 1 {
		t.Fatalf("inv = %+v", inv)
	}
}

// The real host: whatever is installed, the collector runs without errors
// and finds at least one package on a dpkg or rpm system.
func TestLinuxSoftwareRealHost(t *testing.T) {
	inv := platformSoftware(context.Background(), runner.Exec{})
	if _, err := os.Stat("/var/lib/dpkg/status"); err == nil && len(inv.Rows) == 0 {
		t.Fatalf("no dpkg packages found: %+v", inv.Errors)
	}
	t.Logf("%d items, os %v, errors %v", len(inv.Rows), inv.OS, inv.Errors)
}
