package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/securityiq/agent/internal/netscan"
)

func TestSeenJobsSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	s, err := loadSeen(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.Seen("nsj-1") {
		t.Fatal("fresh store has a job")
	}
	if err := s.Record("nsj-1"); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(filepath.Join(dir, seenFile))
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 { // no Unix mode bits on Windows
		t.Fatalf("mode %v", st.Mode())
	}
	s2, err := loadSeen(dir)
	if err != nil || !s2.Seen("nsj-1") {
		t.Fatalf("after restart: %v", err)
	}
	// A corrupt store refuses to start rather than forgetting what ran.
	os.WriteFile(filepath.Join(dir, seenFile), []byte("{"), 0o600)
	if _, err := loadSeen(dir); err == nil {
		t.Fatal("corrupt replay store accepted")
	}
}

func TestMissingCredentialsMeansNotEnrolled(t *testing.T) {
	if _, _, err := loadCredentials(t.TempDir()); !os.IsNotExist(err) {
		t.Fatalf("got %v", err)
	}
}

func TestSafeIDAndHostname(t *testing.T) {
	for id, ok := range map[string]bool{"nsj-1a": true, "../x": false, "": false, "NSJ": false, strings.Repeat("a", 65): false} {
		if (safeID(id) != "") != ok {
			t.Errorf("safeID(%q)", id)
		}
	}
	if sanitizeHostname("scan ner;01") != "scanner01" || sanitizeHostname("") != "securityiq-scanner" {
		t.Error("sanitizeHostname")
	}
}

func TestFitResultTruncates(t *testing.T) {
	r := &netscan.Result{Status: "completed"}
	for i := 0; i < 30000; i++ {
		r.Hosts = append(r.Hosts, netscan.HostResult{Address: "10.0.0.1", Ports: []netscan.PortResult{{Port: 80, Banner: strings.Repeat("x", 190)}}})
	}
	fitResult(r)
	if r.Status != "completed" || r.Hosts[0].Ports[0].Banner != "" {
		t.Fatalf("banners should be dropped first: %s", r.Status)
	}
	for i := 0; i < 200000; i++ {
		r.Hosts = append(r.Hosts, netscan.HostResult{Address: "10.0.0.255", Ports: []netscan.PortResult{{Port: 443, Service: "https"}}})
	}
	fitResult(r)
	if r.Status != "partial" {
		t.Fatal("truncated result not marked partial")
	}
}
