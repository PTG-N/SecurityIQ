//go:build linux

package inventory

import (
	"context"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/modules/patch/runner"
)

// linuxRoot lets tests point the collector at a fixture tree.
var linuxRoot = "/"

func rootPath(p string) string { return strings.TrimSuffix(linuxRoot, "/") + p }

// platformSoftware: /etc/os-release, the dpkg status database (read
// directly, no process), and on RPM distributions `rpm -qa` with a fixed
// query format through the patch lane's runner.
func platformSoftware(ctx context.Context, r runner.Runner) SoftwareInventory {
	var inv SoftwareInventory
	relData, err := readCapped(rootPath("/etc/os-release"), 64<<10)
	if err != nil {
		relData, _ = readCapped(rootPath("/usr/lib/os-release"), 64<<10)
	}
	rel := ParseOSRelease(relData)
	kernel, _ := readCapped(rootPath("/proc/sys/kernel/osrelease"), 4096)
	inv.OS = linuxOS(rel, string(kernel), runtime.GOARCH)
	distro, version := inv.OS["distro_id"], inv.OS["version_id"]

	haveDpkg := false
	if data, err := readCapped(rootPath("/var/lib/dpkg/status"), 256<<20); err == nil {
		haveDpkg = true
		inv.Rows = append(inv.Rows, ParseDpkgStatus(data, distro, version)...)
	} else if !os.IsNotExist(err) {
		inv.Errors = append(inv.Errors, "dpkg: "+err.Error())
	}
	rpmDistro := strings.Contains(" "+distro+" "+inv.OS["distro_like"]+" ", " rhel ") ||
		strings.Contains(" "+distro+" "+inv.OS["distro_like"]+" ", " fedora ") ||
		strings.Contains(" "+distro+" "+inv.OS["distro_like"]+" ", " suse ") ||
		strings.Contains(" "+distro+" "+inv.OS["distro_like"]+" ", " centos ")
	if (rpmDistro || !haveDpkg) && r != nil && r.Available(runner.Rpm) {
		res, err := r.Run(ctx, runner.Request{Bin: runner.Rpm, Args: []string{"-qa", "--qf", RpmQueryFormat},
			Timeout: 2 * time.Minute, MaxOutput: 32 << 20})
		switch {
		case err != nil:
			inv.Errors = append(inv.Errors, "rpm: "+err.Error()+": "+runner.Tail(res.Stderr, 200))
		case res.Truncated:
			inv.Errors = append(inv.Errors, "rpm: output exceeded the size cap")
			inv.Rows = append(inv.Rows, ParseRpm(res.Stdout, distro, version)...)
		default:
			inv.Rows = append(inv.Rows, ParseRpm(res.Stdout, distro, version)...)
		}
	} else if rpmDistro && !haveDpkg {
		inv.Errors = append(inv.Errors, "rpm: not found at an approved path")
	}
	return inv
}
