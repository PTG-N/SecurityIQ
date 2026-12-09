package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/controlplane"
	"github.com/securityiq/agent/internal/module"
)

type swServer struct {
	manifest    []byte
	manifestSig []byte
	pkg         []byte
	pkgSig      []byte
	pkgFetches  atomic.Int32
}

func newSoftwareAgent(t *testing.T) (*Agent, *fakeCP, *swServer) {
	t.Helper()
	cp := newFakeCP(t)
	sw := &swServer{}
	cp.srv.Config.Handler.(*http.ServeMux).HandleFunc("/api/v1/agent-control/artifacts/", cp.authedGet(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, kindSoftwareManifest+"/"):
			w.Header().Set("X-SecurityIQ-Artifact-Signature", base64.StdEncoding.EncodeToString(sw.manifestSig))
			w.Write(sw.manifest)
		case strings.Contains(r.URL.Path, kindSoftware+"/"):
			sw.pkgFetches.Add(1)
			w.Header().Set("X-SecurityIQ-Artifact-Signature", base64.StdEncoding.EncodeToString(sw.pkgSig))
			w.Write(sw.pkg)
		default:
			http.NotFound(w, r)
		}
	}))
	a, err := New(Config{ServerURL: cp.srv.URL, StateDir: t.TempDir(), EnrolmentToken: "single-use-token",
		RootCAs: cp.rootCAs(), Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	if err := a.Enrol(context.Background()); err != nil {
		t.Fatal(err)
	}
	return a, cp, sw
}

func (sw *swServer) publish(cp *fakeCP, id string, pkg []byte, edit func(*module.SoftwareManifest)) {
	sum := sha256.Sum256(pkg)
	m := module.SoftwareManifest{ID: id, Platform: runtime.GOOS, Arch: runtime.GOARCH, Format: "msi",
		SHA256: hex.EncodeToString(sum[:]), Size: int64(len(pkg))}
	m.Product.Name = "Example Tool"
	m.Uninstall.MsiProductCode = "{12345678-1234-1234-1234-123456789ABC}"
	if edit != nil {
		edit(&m)
	}
	sw.manifest, _ = json.Marshal(m)
	sw.manifestSig = cp.sign(ManifestSigningBytes(sw.manifest))
	sw.pkg, sw.pkgSig = pkg, cp.sign(pkg)
}

func TestSoftwarePackageVerifiedAndCached(t *testing.T) {
	a, cp, sw := newSoftwareAgent(t)
	pkg := []byte("pretend msi bytes")
	sw.publish(cp, "example-tool", pkg, nil)

	if a.host.Packages == nil {
		t.Fatal("agent does not offer software packages to modules")
	}
	p, err := a.fetchSoftwarePackage(context.Background(), "example-tool")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(p.Path)
	if string(got) != string(pkg) || p.Manifest.Product.Name != "Example Tool" {
		t.Fatalf("package = %q, manifest %+v", got, p.Manifest)
	}
	if st, _ := os.Stat(p.Path); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("package mode %v", st.Mode().Perm())
	}
	if _, err := a.fetchSoftwarePackage(context.Background(), "example-tool"); err != nil {
		t.Fatal(err)
	}
	if n := sw.pkgFetches.Load(); n != 1 {
		t.Fatalf("intact package downloaded %d times", n)
	}
}

func TestSoftwarePackageFailsClosed(t *testing.T) {
	pkg := []byte("pretend msi bytes")
	cases := []struct {
		name string
		id   string
		prep func(*fakeCP, *swServer)
		want string
	}{
		{"bad id", "../etc", nil, "invalid software id"},
		{"raw manifest signature", "example-tool", func(cp *fakeCP, sw *swServer) {
			sw.manifestSig = cp.sign(sw.manifest) // not domain-separated
		}, "manifest signature"},
		{"other id", "example-tool", func(cp *fakeCP, sw *swServer) {
			sw.publish(cp, "other-tool", pkg, nil)
		}, "different software id"},
		{"other platform", "example-tool", func(cp *fakeCP, sw *swServer) {
			sw.publish(cp, "example-tool", pkg, func(m *module.SoftwareManifest) { m.Platform = "plan9" })
		}, "platform"},
		{"unknown format", "example-tool", func(cp *fakeCP, sw *swServer) {
			sw.publish(cp, "example-tool", pkg, func(m *module.SoftwareManifest) { m.Format = "exe" })
		}, "format"},
		{"tampered package", "example-tool", func(cp *fakeCP, sw *swServer) {
			sw.pkg = []byte("pretend msi bytez")
		}, "SHA-256"},
		{"longer than manifest", "example-tool", func(cp *fakeCP, sw *swServer) {
			sw.pkg = append([]byte(nil), append(pkg, 'x')...)
		}, "exceeds"},
		{"over the configured cap", "example-tool", func(cp *fakeCP, sw *swServer) {
			sw.publish(cp, "example-tool", pkg, func(m *module.SoftwareManifest) { m.Size = 3 << 30 })
		}, "outside the package limit"},
		{"size mismatch", "example-tool", func(cp *fakeCP, sw *swServer) {
			sw.publish(cp, "example-tool", pkg, func(m *module.SoftwareManifest) { m.Size++ })
		}, "size"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, cp, sw := newSoftwareAgent(t)
			sw.publish(cp, "example-tool", pkg, nil)
			if tc.prep != nil {
				tc.prep(cp, sw)
			}
			_, err := a.fetchSoftwarePackage(context.Background(), tc.id)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			// Nothing half-downloaded is left behind.
			left, _ := filepath.Glob(filepath.Join(a.cfg.StateDir, "artifacts", kindSoftware, "*", "*"))
			if len(left) != 0 {
				t.Fatalf("files left after refusal: %v", left)
			}
		})
	}
}

func TestManifestSigningBytesGolden(t *testing.T) {
	got := string(ManifestSigningBytes([]byte(`{"id":"x"}`)))
	want := "31:securityiq-software-manifest-v1\n10:{\"id\":\"x\"}\n"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

// TestSoftwarePackageWithoutOwnSignature: the signed manifest binds the
// package's SHA-256 and size, so a package served without (or with a
// meaningless) raw signature is accepted when its bytes match.
func TestSoftwarePackageWithoutOwnSignature(t *testing.T) {
	a, cp, sw := newSoftwareAgent(t)
	pkg := []byte("pretend msi bytes")
	sw.publish(cp, "example-tool", pkg, nil)
	sw.pkgSig = nil
	if _, err := a.fetchSoftwarePackage(context.Background(), "example-tool"); err != nil {
		t.Fatal(err)
	}
}

// genReader yields n deterministic pseudo-random bytes without holding them.
type genReader struct {
	n, off int64
	state  uint64
}

func (g *genReader) Read(p []byte) (int, error) {
	if g.off >= g.n {
		return 0, io.EOF
	}
	if int64(len(p)) > g.n-g.off {
		p = p[:g.n-g.off]
	}
	for i := range p {
		g.state = g.state*6364136223846793005 + 1442695040888963407
		p[i] = byte(g.state >> 56)
	}
	g.off += int64(len(p))
	return len(p), nil
}

// TestSoftwarePackageStreamsWithFlatMemory serves a ~50 MB generated
// package and checks that the heap never grows by more than a small
// fraction of it while the agent downloads, hashes and stores it.
func TestSoftwarePackageStreamsWithFlatMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("50 MB download")
	}
	const size = 50 << 20
	h := sha256.New()
	if _, err := io.Copy(h, &genReader{n: size}); err != nil {
		t.Fatal(err)
	}
	sum := hex.EncodeToString(h.Sum(nil))

	cp := newFakeCP(t)
	m := module.SoftwareManifest{ID: "big-tool", Platform: runtime.GOOS, Arch: runtime.GOARCH, Format: "msi",
		SHA256: sum, Size: size}
	m.Product.Name = "Big Tool"
	m.Uninstall.MsiProductCode = "{12345678-1234-1234-1234-123456789ABC}"
	manifest, _ := json.Marshal(m)
	manifestSig := cp.sign(ManifestSigningBytes(manifest))
	cp.srv.Config.Handler.(*http.ServeMux).HandleFunc("/api/v1/agent-control/artifacts/", cp.authedGet(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, kindSoftwareManifest+"/"):
			w.Header().Set("X-SecurityIQ-Artifact-Signature", base64.StdEncoding.EncodeToString(manifestSig))
			w.Write(manifest)
		case strings.Contains(r.URL.Path, kindSoftware+"/"):
			w.Header().Set("Content-Length", strconv.Itoa(size))
			io.Copy(w, &genReader{n: size})
		default:
			http.NotFound(w, r)
		}
	}))
	a, err := New(Config{ServerURL: cp.srv.URL, StateDir: t.TempDir(), EnrolmentToken: "single-use-token",
		RootCAs: cp.rootCAs(), Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	if err := a.Enrol(context.Background()); err != nil {
		t.Fatal(err)
	}

	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	base := ms.HeapAlloc
	var peak atomic.Uint64
	stop := make(chan struct{})
	sampled := make(chan struct{})
	go func() {
		defer close(sampled)
		var s runtime.MemStats
		tick := time.NewTicker(2 * time.Millisecond)
		defer tick.Stop()
		for {
			runtime.ReadMemStats(&s)
			if s.HeapAlloc > peak.Load() {
				peak.Store(s.HeapAlloc)
			}
			select {
			case <-stop:
				return
			case <-tick.C:
			}
		}
	}()
	p, err := a.fetchSoftwarePackage(context.Background(), "big-tool")
	close(stop)
	<-sampled
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(p.Path)
	if err != nil || st.Size() != size {
		t.Fatalf("stored package: %v, %v", st, err)
	}
	growth := int64(peak.Load()) - int64(base)
	t.Logf("package %d MB, peak heap growth %.1f MB", size>>20, float64(growth)/(1<<20))
	if growth > size/5 {
		t.Fatalf("heap grew by %d bytes while downloading a %d byte package; it must stream", growth, size)
	}
}

// TestSoftwarePackageStallAborts: a download that stops making progress is
// abandoned after controlplane.ArtifactIdleTimeout, and nothing is kept.
func TestSoftwarePackageStallAborts(t *testing.T) {
	old := controlplane.ArtifactIdleTimeout
	controlplane.ArtifactIdleTimeout = 300 * time.Millisecond
	t.Cleanup(func() { controlplane.ArtifactIdleTimeout = old })

	cp := newFakeCP(t)
	pkg := bytes.Repeat([]byte("x"), 1<<20)
	sum := sha256.Sum256(pkg)
	m := module.SoftwareManifest{ID: "slow-tool", Platform: runtime.GOOS, Arch: runtime.GOARCH, Format: "msi",
		SHA256: hex.EncodeToString(sum[:]), Size: int64(len(pkg))}
	m.Product.Name = "Slow"
	m.Uninstall.MsiProductCode = "{12345678-1234-1234-1234-123456789ABC}"
	manifest, _ := json.Marshal(m)
	manifestSig := cp.sign(ManifestSigningBytes(manifest))
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	cp.srv.Config.Handler.(*http.ServeMux).HandleFunc("/api/v1/agent-control/artifacts/", cp.authedGet(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, kindSoftwareManifest+"/") {
			w.Header().Set("X-SecurityIQ-Artifact-Signature", base64.StdEncoding.EncodeToString(manifestSig))
			w.Write(manifest)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(pkg)))
		w.Write(pkg[:1000])
		w.(http.Flusher).Flush()
		select { // stall
		case <-release:
		case <-r.Context().Done():
		}
	}))
	a, err := New(Config{ServerURL: cp.srv.URL, StateDir: t.TempDir(), EnrolmentToken: "single-use-token",
		RootCAs: cp.rootCAs(), Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	if err := a.Enrol(context.Background()); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = a.fetchSoftwarePackage(context.Background(), "slow-tool")
	if err == nil || !strings.Contains(err.Error(), "stalled") {
		t.Fatalf("err = %v, want a stall", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("stall detected after %s", d)
	}
	left, _ := filepath.Glob(filepath.Join(a.cfg.StateDir, "artifacts", kindSoftware, "*", "*"))
	if len(left) != 0 {
		t.Fatalf("files left after stall: %v", left)
	}
}
