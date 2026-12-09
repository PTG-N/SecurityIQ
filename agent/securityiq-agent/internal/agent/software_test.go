package agent

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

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
		{"unsigned package", "example-tool", func(cp *fakeCP, sw *swServer) {
			sw.pkgSig = make([]byte, 64)
		}, "package signature"},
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
