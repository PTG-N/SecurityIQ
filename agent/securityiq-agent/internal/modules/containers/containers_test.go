package containers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/module/moduletest"
)

func write(t *testing.T, p string, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func dpkgStanza(name, ver, src string) string {
	s := "Package: " + name + "\nStatus: install ok installed\nArchitecture: amd64\nVersion: " + ver + "\n"
	if src != "" {
		s += "Source: " + src + "\n"
	}
	return s + "Description: x\n continuation line\n\n"
}

// dockerImage lays out a docker overlay2 image with the given layers
// (bottom first), each a map of relative path -> content.
func dockerImage(t *testing.T, root, tag string, created string, layers []map[string]string) string {
	t.Helper()
	base := filepath.Join(root, "var/lib/docker/image/overlay2")
	var diffs []string
	chain := ""
	for i, files := range layers {
		d := sha256.Sum256([]byte(fmt.Sprintf("%s-%d-%v", tag, i, files)))
		diff := "sha256:" + hex.EncodeToString(d[:])
		diffs = append(diffs, diff)
		if i == 0 {
			chain = diff
		} else {
			s := sha256.Sum256([]byte(chain + " " + diff))
			chain = "sha256:" + hex.EncodeToString(s[:])
		}
		cache := fmt.Sprintf("cache%s%d", strings.ReplaceAll(tag, ":", ""), i)
		cache = strings.ReplaceAll(strings.ReplaceAll(cache, ".", ""), "/", "")
		write(t, filepath.Join(base, "layerdb/sha256", chain[7:], "cache-id"), cache)
		for rel, content := range files {
			write(t, filepath.Join(root, "var/lib/docker/overlay2", cache, "diff", rel), content)
		}
	}
	cfg, _ := json.Marshal(map[string]interface{}{"created": created, "rootfs": map[string]interface{}{"type": "layers", "diff_ids": diffs}})
	id := sha256.Sum256(cfg)
	idHex := hex.EncodeToString(id[:])
	write(t, filepath.Join(base, "imagedb/content/sha256", idHex), string(cfg))
	repos := map[string]map[string]map[string]string{"Repositories": {}}
	if raw, err := os.ReadFile(filepath.Join(base, "repositories.json")); err == nil {
		_ = json.Unmarshal(raw, &repos)
	}
	repo := strings.SplitN(tag, ":", 2)[0]
	if repos["Repositories"][repo] == nil {
		repos["Repositories"][repo] = map[string]string{}
	}
	repos["Repositories"][repo][tag] = "sha256:" + idHex
	b, _ := json.Marshal(repos)
	write(t, filepath.Join(base, "repositories.json"), string(b))
	return idHex
}

func TestDockerLayersTopWinsAndWhiteouts(t *testing.T) {
	root := t.TempDir()
	deb := dockerImage(t, root, "debian:12", "2026-12-01T00:00:00Z", []map[string]string{
		{"etc/os-release": "ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n",
			"var/lib/dpkg/status": dpkgStanza("openssl", "3.0.11-1~deb12u1", "") + dpkgStanza("libssl3", "3.0.11-1~deb12u1", "openssl")},
		{"var/lib/dpkg/status": dpkgStanza("openssl", "3.0.15-1~deb12u1", "") + dpkgStanza("siq-vuln-fixture", "1.0-1", "") +
			"Package: removed\nStatus: deinstall ok config-files\nVersion: 1\n\n"},
	})
	// An image whose top layer deletes the package database (overlay whiteout file).
	gone := dockerImage(t, root, "gone:1", "2026-11-01T00:00:00Z", []map[string]string{
		{"etc/os-release": "ID=debian\nVERSION_ID=12\n", "var/lib/dpkg/status": dpkgStanza("bash", "5.2", "")},
		{"var/lib/dpkg/.wh.status": ""},
	})
	images, stores, truncated := Reader{Root: root}.Discover()
	if truncated || len(images) != 2 {
		t.Fatalf("images %d truncated %v", len(images), truncated)
	}
	if stores[0].Store != "docker" || stores[0].State != StateRead || stores[1].State != StateAbsent {
		t.Fatalf("stores %+v", stores)
	}
	byID := map[string]*Image{}
	for _, im := range images {
		im.Inspect()
		byID[im.ID] = im
	}
	d := byID[deb]
	if d.OS.ID != "debian" || d.OS.VersionID != "12" || d.PackageDB != "dpkg" || !d.PackagesAvailable {
		t.Fatalf("debian image %+v", d)
	}
	if len(d.RepoTags) != 1 || d.RepoTags[0] != "debian:12" {
		t.Errorf("tags %v", d.RepoTags)
	}
	if len(d.Packages) != 2 || d.Packages[0].Version != "3.0.15-1~deb12u1" || d.Packages[1].Name != "siq-vuln-fixture" {
		t.Errorf("top layer did not win: %+v", d.Packages)
	}
	if g := byID[gone]; g.PackageDB != "none" || g.PackagesAvailable {
		t.Errorf("whiteout ignored: %+v", g)
	}
}

func TestSymlinksInsideImagesAreNeverFollowed(t *testing.T) {
	root := t.TempDir()
	host := filepath.Join(t.TempDir(), "host-secret")
	write(t, host, dpkgStanza("host-only", "9.9", ""))
	id := dockerImage(t, root, "evil:1", "2026-12-01T00:00:00Z", []map[string]string{
		{"etc/os-release": "ID=debian\nVERSION_ID=12\n", "var/lib/dpkg/status": dpkgStanza("real", "1.0", "")},
		{},
	})
	images, _, _ := Reader{Root: root}.Discover()
	// Replace the top layer's var/lib with a symlink to the host.
	top := images[0].layers[0]
	if err := os.MkdirAll(filepath.Join(top, "var"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(host), filepath.Join(top, "var", "lib")); err != nil {
		t.Fatal(err)
	}
	_ = os.Rename(host, filepath.Join(filepath.Dir(host), "dpkg-status-target"))
	if err := os.MkdirAll(filepath.Join(filepath.Dir(host), "dpkg"), 0o755); err == nil {
		write(t, filepath.Join(filepath.Dir(host), "dpkg", "status"), dpkgStanza("host-only", "9.9", ""))
	}
	img := images[0]
	if img.ID != id {
		t.Fatal("unexpected image")
	}
	img.Inspect()
	for _, p := range img.Packages {
		if p.Name == "host-only" {
			t.Fatal("followed a symlink out of the image")
		}
	}
	if len(img.Packages) != 1 || img.Packages[0].Name != "real" {
		t.Errorf("packages %+v", img.Packages)
	}
}

func TestContainersStorageApkAndRpm(t *testing.T) {
	root := t.TempDir()
	cs := filepath.Join(root, "var/lib/containers/storage")
	alpine, rh := strings.Repeat("a", 64), strings.Repeat("b", 64)
	write(t, filepath.Join(cs, "overlay-images/images.json"), `[
	 {"id":"`+alpine+`","names":["docker.io/library/alpine:3.19","docker.io/library/alpine@sha256:00"],"layer":"l2","created":"2026-10-01T00:00:00Z"},
	 {"id":"`+rh+`","names":["registry.example/ubi9:latest"],"layer":"r1","created":"2026-09-01T00:00:00Z"}]`)
	write(t, filepath.Join(cs, "overlay-layers/layers.json"), `[{"id":"l1"},{"id":"l2","parent":"l1"},{"id":"r1"}]`)
	write(t, filepath.Join(cs, "overlay/l1/diff/etc/os-release"), "ID=alpine\nVERSION_ID=3.19.1\n")
	write(t, filepath.Join(cs, "overlay/l2/diff/lib/apk/db/installed"),
		"C:Q1x\nP:busybox\nV:1.36.1-r15\nA:x86_64\no:busybox\n\nP:libcrypto3\nV:3.1.4-r5\nA:x86_64\no:openssl\n\n")
	write(t, filepath.Join(cs, "overlay/r1/diff/etc/os-release"), "ID=\"rhel\"\nVERSION_ID=\"9.4\"\n")
	if err := os.MkdirAll(filepath.Join(cs, "overlay/r1/diff/var/lib/rpm"), 0o755); err != nil {
		t.Fatal(err)
	}
	images, stores, _ := Reader{Root: root}.Discover()
	if len(images) != 2 || stores[1].State != StateRead {
		t.Fatalf("images %d stores %+v", len(images), stores)
	}
	a, r := images[0], images[1]
	a.Inspect()
	r.Inspect()
	if a.OS.ID != "alpine" || a.PackageDB != "apk" || len(a.Packages) != 2 || a.Packages[1].SourceName != "openssl" ||
		len(a.RepoTags) != 1 || a.RepoTags[0] != "docker.io/library/alpine:3.19" {
		t.Errorf("alpine %+v", a)
	}
	if r.PackageDB != "rpm" || r.PackagesAvailable || !strings.Contains(r.Reason, "not available") {
		t.Errorf("rpm %+v", r)
	}
}

func TestCollectEmitsValidPartsAndSummary(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Execute answers failed off Linux (TestExecuteOffLinux)")
	}
	root := t.TempDir()
	var status strings.Builder
	for i := 0; i < 1000; i++ {
		status.WriteString(dpkgStanza(fmt.Sprintf("package-with-a-long-name-%04d", i), fmt.Sprintf("1.%d.0-1+deb12u1", i), ""))
	}
	id := dockerImage(t, root, "big:1", "2026-12-01T00:00:00Z", []map[string]string{
		{"etc/os-release": "ID=debian\nVERSION_ID=12\n", "var/lib/dpkg/status": status.String()},
	})
	rt := &moduletest.Runtime{Device: "DEV-0123456789ABCDEF", Module: Name}
	m := New()
	m.root = root
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	m.root = root
	res := m.Execute(context.Background(), command.Command{ID: "c1", Type: command.CollectContainerImages,
		Params: map[string]string{"scanId": "cis-0123456789abcdef01234567"}})
	if res.Status != command.Succeeded || res.Output["images"] != 1 || res.Output["complete"] != true {
		t.Fatalf("result %+v", res)
	}
	if len(rt.Invalid()) > 0 {
		t.Fatalf("invalid events: %v", rt.Invalid())
	}
	evs := rt.Events()
	if len(evs) < 5 {
		t.Fatalf("%d events", len(evs))
	}
	total := 0
	for i, e := range evs[:len(evs)-1] {
		b, _ := json.Marshal(e.Raw)
		if len(b) > 60<<10 {
			t.Errorf("part %d is %d bytes", i, len(b))
		}
		if e.Raw["image_id"] != id || e.Raw["kind"] != "image" || int(e.Raw["parts"].(float64)) != len(evs)-1 {
			t.Errorf("part %d raw %v", i, e.Raw["kind"])
		}
		total += len(e.Raw["packages"].([]interface{}))
	}
	if total != 1000 {
		t.Errorf("%d packages reported", total)
	}
	sum := evs[len(evs)-1].Raw
	if sum["kind"] != "summary" || sum["complete"] != true || len(sum["images"].([]interface{})) != 1 {
		t.Errorf("summary %v", sum)
	}
}

func TestExecuteOffLinux(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("Linux runs the module")
	}
	m := New()
	_ = m.Start(context.Background(), &moduletest.Runtime{Device: "DEV-0123456789ABCDEF", Module: Name})
	r := m.Execute(context.Background(), command.Command{ID: "c", Type: command.CollectContainerImages, Params: map[string]string{"scanId": "cis-0123456789abcdef01234567"}})
	if r.Status != command.Failed || !strings.Contains(r.Detail, "Linux") || m.Supported() == nil {
		t.Errorf("off Linux: %+v", r)
	}
}

func TestExecuteRefusesBadInputAndBudget(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Execute answers failed off Linux (TestExecuteOffLinux)")
	}
	rt := &moduletest.Runtime{Device: "DEV-0123456789ABCDEF", Module: Name}
	m := New()
	if r := m.Execute(context.Background(), command.Command{ID: "c0", Type: command.CollectContainerImages,
		Params: map[string]string{"scanId": "cis-0123456789abcdef01234567"}}); r.Status != command.Failed {
		t.Errorf("not started: %+v", r)
	}
	_ = m.Start(context.Background(), rt)
	if r := m.Execute(context.Background(), command.Command{ID: "c1", Type: command.CollectContainerImages,
		Params: map[string]string{"scanId": "../../etc"}}); r.Status != command.Failed {
		t.Errorf("bad scan id: %+v", r)
	}
	// No stores at all: succeeds with nothing, says so.
	m.root = t.TempDir()
	r := m.Execute(context.Background(), command.Command{ID: "c2", Type: command.CollectContainerImages,
		Params: map[string]string{"scanId": "cis-0123456789abcdef01234567"}})
	if r.Status != command.Succeeded || r.Output["images"] != 0 {
		t.Errorf("empty host: %+v", r)
	}
	// Over budget: the second image is skipped and the inventory is incomplete.
	root := t.TempDir()
	dockerImage(t, root, "a:1", "2026-12-02T00:00:00Z", []map[string]string{{"etc/os-release": "ID=debian\nVERSION_ID=12\n"}})
	dockerImage(t, root, "b:1", "2026-12-01T00:00:00Z", []map[string]string{{"etc/os-release": "ID=debian\nVERSION_ID=12\n"}})
	rt2 := &moduletest.Runtime{Device: "DEV-0123456789ABCDEF", Module: Name, Deny: true}
	out, err := Collect(context.Background(), rt2, Reader{Root: root}, "cis-0123456789abcdef01234567")
	if err != nil || out.Complete || out.Images != 1 {
		t.Errorf("budget: %+v %v", out, err)
	}
}

func TestParsers(t *testing.T) {
	pk, _ := ParseDpkgStatus([]byte(dpkgStanza("libssl3", "3.0.11-1", "openssl (3.0.11-1)")))
	if len(pk) != 1 || pk[0].SourceName != "openssl" || pk[0].SourceVersion != "3.0.11-1" {
		t.Errorf("dpkg %+v", pk)
	}
	o := ParseOSRelease([]byte("NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"22.04\"\n"))
	if o.ID != "ubuntu" || o.VersionID != "22.04" {
		t.Errorf("os %+v", o)
	}
}
