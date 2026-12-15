//go:build darwin

package inventory

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/securityiq/agent/internal/modules/patch/runner"
)

// platformSoftware: SystemVersion.plist for the OS, and the Info.plist of
// every application bundle in /Applications (one folder level deep) and in
// each user's ~/Applications. Files only; no process is started.
func platformSoftware(ctx context.Context, _ runner.Runner) SoftwareInventory {
	inv := SoftwareInventory{OS: map[string]string{"platform": "darwin", "arch": runtime.GOARCH}}
	if data, err := readCapped("/System/Library/CoreServices/SystemVersion.plist", 1<<20); err == nil {
		if v, err := ParsePlist(data); err == nil {
			inv.OS["name"] = v["ProductName"]
			inv.OS["version_id"] = v["ProductVersion"]
			inv.OS["build"] = v["ProductBuildVersion"]
		}
	} else {
		inv.Errors = append(inv.Errors, "SystemVersion.plist: "+err.Error())
	}
	roots := []string{"/Applications"}
	if homes, err := os.ReadDir("/Users"); err == nil {
		for _, h := range homes {
			if h.IsDir() && !strings.HasPrefix(h.Name(), ".") && h.Name() != "Shared" {
				roots = append(roots, filepath.Join("/Users", h.Name(), "Applications"))
			}
		}
	}
	for _, root := range roots {
		for _, app := range appBundles(root, 1) {
			if ctx.Err() != nil {
				return inv
			}
			data, err := readCapped(filepath.Join(app, "Contents", "Info.plist"), 4<<20)
			if err != nil {
				continue
			}
			info, err := ParsePlist(data)
			if err != nil {
				continue
			}
			inv.Rows = append(inv.Rows, macApp(app, info))
		}
	}
	return inv
}

// appBundles lists *.app folders under dir, descending into plain folders
// up to depth more levels (e.g. /Applications/Microsoft Office/…). Symlinks
// are not followed.
func appBundles(dir string, depth int) []string {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
	var out []string
	for _, e := range ents {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		if strings.HasSuffix(e.Name(), ".app") {
			out = append(out, p)
		} else if depth > 0 {
			out = append(out, appBundles(p, depth-1)...)
		}
	}
	return out
}
