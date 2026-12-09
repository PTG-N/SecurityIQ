package controlplane

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

type testKey struct{ priv ed25519.PrivateKey }

func (k testKey) Public() ed25519.PublicKey      { return k.priv.Public().(ed25519.PublicKey) }
func (k testKey) Sign(m []byte) []byte           { return ed25519.Sign(k.priv, m) }
func (k testKey) SigningKey() ed25519.PrivateKey { return k.priv }

func newKey() testKey {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	return testKey{priv}
}

// SR-05: https only, a CA pin is mandatory, and the default build cannot
// skip verification.
func TestTrustFailsClosed(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	roots := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	for _, u := range []string{"http://127.0.0.1:1", "127.0.0.1:443", "ftp://x", "https://", "https://user:pw@host"} {
		if _, err := New(Options{BaseURL: u, Key: newKey(), RootCAs: roots}); err == nil {
			t.Errorf("accepted server URL %q", u)
		}
	}
	if _, err := New(Options{BaseURL: srv.URL, Key: newKey()}); !errors.Is(err, ErrNoCAPin) {
		t.Errorf("no CA pin: got %v, want ErrNoCAPin", err)
	}
	if _, err := LoadCA(""); !errors.Is(err, ErrNoCAPin) {
		t.Errorf("LoadCA(\"\"): got %v", err)
	}
	if !DevTLS {
		if _, err := New(Options{BaseURL: srv.URL, Key: newKey(), RootCAs: roots, Insecure: true}); err == nil {
			t.Error("a build without the devtls tag accepted Insecure")
		}
	}
	if _, err := New(Options{BaseURL: srv.URL, Key: newKey(), RootCAs: roots}); err != nil {
		t.Errorf("https with a CA pin refused: %v", err)
	}
}

// SR-16: a redirect is returned as a failure, never followed.
func TestRedirectsAreNotFollowed(t *testing.T) {
	var followed atomic.Bool
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		followed.Store(true)
	}))
	defer target.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	roots := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	c, err := New(Options{BaseURL: srv.URL, Key: newKey(), RootCAs: roots, DeviceID: "DEV-0000000000000001"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Session(context.Background(), SessionRequest{}); err == nil {
		t.Error("session succeeded through a redirect")
	}
	if _, _, err := c.FetchArtifact(context.Background(), "ARTIFACT_KIND_RULE_BUNDLE", "1", "linux", "amd64", 1<<20); err == nil {
		t.Error("artefact fetch succeeded through a redirect")
	}
	if followed.Load() {
		t.Error("the client followed a redirect to another host")
	}
}

// SR-05: no non-test source file outside a devtls-only build can set
// InsecureSkipVerify, so a release build has no skip-verify path at all.
func TestNoSkipVerifyInReleaseBuild(t *testing.T) {
	root, _ := filepath.Abs(filepath.Join("..", ".."))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatal("agent module root not found")
	}
	releaseTags := func(tag string) bool {
		switch tag {
		case "devtls":
			return false
		case "linux", "windows", "darwin", "amd64", "arm64", "gc", "go1.24", "cgo":
			return true
		}
		return strings.HasPrefix(tag, "go1.")
	}
	found := 0
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(raw), "InsecureSkipVerify") {
			return err
		}
		f, err := parser.ParseFile(fset, path, raw, parser.ParseComments)
		if err != nil {
			return err
		}
		// Only a field assignment or composite literal key counts; comments
		// and config field names do not reach crypto/tls.
		uses := false
		for _, line := range strings.Split(string(raw), "\n") {
			l := strings.TrimSpace(line)
			if strings.HasPrefix(l, "//") {
				continue
			}
			if strings.Contains(l, ".InsecureSkipVerify =") || strings.Contains(l, "InsecureSkipVerify:") {
				uses = true
			}
		}
		if !uses {
			return nil
		}
		found++
		release := true
		for _, cg := range f.Comments {
			for _, c := range cg.List {
				if expr, err := constraint.Parse(c.Text); err == nil && !expr.Eval(releaseTags) {
					release = false
				}
			}
		}
		if release {
			rel, _ := filepath.Rel(root, path)
			t.Errorf("%s sets InsecureSkipVerify in a release build; move it behind //go:build devtls", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if found == 0 {
		t.Error("no devtls file found; the scan is not looking at the right tree")
	}
}

// SR-01: posture reports use the authenticated agent-control route.
func TestPostureRouteIsAgentControl(t *testing.T) {
	if PostureReportPath != "/api/v1/agent-control/posture" {
		t.Fatalf("PostureReportPath = %q", PostureReportPath)
	}
}
