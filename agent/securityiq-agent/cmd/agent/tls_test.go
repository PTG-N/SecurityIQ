package main

import (
	"context"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/securityiq/agent/internal/config"
	"github.com/securityiq/agent/internal/controlplane"
)

// SR-05: serve and join refuse to start without a CA pin or over http://.
func TestServeRequiresPinnedHTTPS(t *testing.T) {
	if _, err := loadRoots("", false); !errors.Is(err, controlplane.ErrNoCAPin) {
		t.Fatalf("no --ca: got %v, want ErrNoCAPin", err)
	}
	if _, err := loadRoots("", true); !controlplane.DevTLS && !errors.Is(err, controlplane.ErrNoCAPin) {
		t.Fatalf("release build, --insecure and no --ca: got %v, want ErrNoCAPin", err)
	}
	cfg := config.Default()
	cfg.StateDir = t.TempDir()
	cfg.ServerURL = "https://127.0.0.1:1"
	if err := serveContext(context.Background(), cfg, "", false); !errors.Is(err, controlplane.ErrNoCAPin) {
		t.Fatalf("serve without --ca: got %v", err)
	}
	if code := join(cfg, ""); code != 1 {
		t.Fatalf("join without --ca: exit %d, want 1", code)
	}
	cfg.ServerURL = "http://127.0.0.1:1"
	ca := writeTestCA(t)
	if err := serveContext(context.Background(), cfg, ca, false); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("serve over http://: got %v", err)
	}
}

// writeTestCA writes a throw-away self-signed CA certificate as PEM.
func writeTestCA(t *testing.T) string {
	t.Helper()
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
