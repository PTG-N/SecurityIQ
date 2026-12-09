package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/agent"
	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/module"
)

type uploadOutcome struct {
	ref, conflictErr string
	err              error
	data             []byte
}

// collectProbe stands in for the collect module: it answers accepted,
// writes a bundle into its state dir, completes the command with the
// bundle's sha256 and then uploads it through the Runtime capability.
type collectProbe struct {
	mu   sync.Mutex
	rt   module.Runtime
	size int
	out  chan uploadOutcome
}

func (p *collectProbe) Name() string     { return "collect" }
func (p *collectProbe) Supported() error { return nil }
func (p *collectProbe) Start(_ context.Context, rt module.Runtime) error {
	p.mu.Lock()
	p.rt = rt
	p.mu.Unlock()
	return nil
}
func (p *collectProbe) Stop(context.Context) error        { return nil }
func (p *collectProbe) Health() module.Health             { return module.Health{State: module.Healthy} }
func (p *collectProbe) Handles() []command.Type           { return []command.Type{command.CollectArtefact} }
func (p *collectProbe) ApplyPolicy(json.RawMessage) error { return nil }

func bundleBytes(n int, seed byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*31+i>>9) ^ seed
	}
	return b
}

func (p *collectProbe) Execute(_ context.Context, c command.Command) command.Result {
	p.mu.Lock()
	rt := p.rt
	p.mu.Unlock()
	go func() {
		var o uploadOutcome
		defer func() { p.out <- o }()
		data := bundleBytes(p.size, 7)
		path := filepath.Join(rt.StateDir(), c.ID+".bundle")
		if o.err = os.WriteFile(path, data, 0o600); o.err != nil {
			return
		}
		sum := sha256.Sum256(data)
		hexSum := hex.EncodeToString(sum[:])
		reported := hexSum
		if c.Params["artefactId"] == "mismatch" {
			other := sha256.Sum256([]byte("other"))
			reported = hex.EncodeToString(other[:])
		}
		rt.CompleteCommand(command.Result{CommandID: c.ID, Type: c.Type, Status: command.Succeeded,
			Detail: "bundle ready", Output: map[string]interface{}{"sha256": reported, "size_bytes": len(data)}})
		f, err := os.Open(path)
		if err != nil {
			o.err = err
			return
		}
		defer f.Close()
		up := rt.(module.ArtefactUploads)
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		o.ref, o.err = up.UploadArtefact(ctx, c.ID, f, int64(len(data)), hexSum)
		o.data = data
		if o.err == nil {
			// A different bundle for the same command is a conflict.
			other := bundleBytes(p.size, 9)
			osum := sha256.Sum256(other)
			_, err := up.UploadArtefact(ctx, c.ID, bytes.NewReader(other), int64(len(other)), hex.EncodeToString(osum[:]))
			if errors.Is(err, agent.ErrUploadConflict) {
				o.conflictErr = err.Error()
			} else {
				o.conflictErr = "not a conflict: " + errString(err)
			}
		}
	}()
	return command.Result{Status: command.Accepted, Detail: "collecting"}
}

func errString(err error) string {
	if err == nil {
		return "<nil>"
	}
	return err.Error()
}

func TestArtefactUploadAgainstDevcp(t *testing.T) {
	s, dir, console := startDevcp(t, "p256")
	var mu sync.Mutex
	posted := map[string][]int{}
	failedOnce := false
	s.upMu.Lock()
	s.uploadFault = func(id string, idx int) int {
		mu.Lock()
		defer mu.Unlock()
		posted[id] = append(posted[id], idx)
		if idx == 1 && !failedOnce {
			failedOnce = true
			return 500
		}
		return 0
	}
	s.upMu.Unlock()

	caPEM, err := os.ReadFile(filepath.Join(dir, caCertFile))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	tok := strings.TrimSpace(readFile(t, filepath.Join(dir, "enrolment.token")))
	probe := &collectProbe{size: 10<<20 + 12345, out: make(chan uploadOutcome, 2)}
	a, err := agent.New(agent.Config{ServerURL: s.URL(), StateDir: t.TempDir(), EnrolmentToken: tok, RootCAs: roots,
		Modules: []module.Module{probe}, Logger: log.New(io.Discard, "", 0),
		UploadInterval: 50 * time.Millisecond, MaxBackoff: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	defer func() { cancel(); <-done }()
	waitFor(t, "enrolment", func() bool {
		d, err := s.resolveDevice("first")
		if err != nil {
			return false
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(d.SupportedCommands) > 0
	})

	code, out := cli(t, "send", "-dir", dir, "-wait", "15", "first", "COLLECT_ARTEFACT", "artefactId=triage")
	if code != 0 || !strings.Contains(out, "SUCCEEDED") {
		t.Fatalf("send: %d\n%s", code, out)
	}
	var o uploadOutcome
	select {
	case o = <-probe.out:
	case <-time.After(60 * time.Second):
		t.Fatalf("upload did not finish\n%s", console.String())
	}
	if o.err != nil || !strings.HasPrefix(o.ref, "devcp-artefact-") {
		t.Fatalf("upload: ref %q err %v\n%s", o.ref, o.err, console.String())
	}
	// Refused before any byte is sent: GET status reports the bundle the
	// server holds (WIRE.md "Artefact upload", retries).
	if !strings.Contains(o.conflictErr, "different bundle") {
		t.Fatalf("second bundle for the same command: %s", o.conflictErr)
	}
	// 10 MB = 3 chunks; chunk 1 failed once with 500 and the agent resumed
	// from next = 1 without resending chunk 0.
	mu.Lock()
	var seq []int
	for _, v := range posted {
		seq = append([]int(nil), v...)
	}
	n := len(posted)
	mu.Unlock()
	// The second bundle sends no chunk: the server already holds all
	// three, so only its complete is refused.
	if n != 1 || jsonInts(seq) != "[0,1,1,2]" {
		t.Fatalf("chunk POSTs %v, want [0 1 1 2]", seq)
	}

	code, out = cli(t, "uploads", "-dir", dir)
	if code != 0 || !strings.Contains(out, "complete") || !strings.Contains(out, "3/3") || !strings.Contains(out, o.ref) {
		t.Fatalf("uploads: %d\n%s", code, out)
	}
	saved := filepath.Join(t.TempDir(), "triage.bundle")
	code, out = cli(t, "upload", "get", "-dir", dir, uploadIDFromList(t, dir), saved)
	if code != 0 {
		t.Fatalf("upload get: %d %s", code, out)
	}
	got, err := os.ReadFile(saved)
	if err != nil || !bytes.Equal(got, o.data) {
		t.Fatalf("saved bundle differs from the agent's (%d vs %d bytes)", len(got), len(o.data))
	}
	ents, _ := filepath.Glob(filepath.Join(dir, "uploads", "*", "chunk-*"))
	if len(ents) != 0 {
		t.Fatalf("chunks left after complete: %v", ents)
	}

	// The command's final result names another sha256: complete is refused
	// with 409 and the agent fails hard.
	code, out = cli(t, "send", "-dir", dir, "-wait", "15", "first", "COLLECT_ARTEFACT", "artefactId=mismatch")
	if code != 0 {
		t.Fatalf("send: %d\n%s", code, out)
	}
	select {
	case o = <-probe.out:
	case <-time.After(60 * time.Second):
		t.Fatal("upload did not finish")
	}
	if !errors.Is(o.err, agent.ErrUploadConflict) || !strings.Contains(o.err.Error(), "final result") {
		t.Fatalf("mismatching final result: ref %q err %v", o.ref, o.err)
	}
	if !strings.Contains(console.String(), "differs from the command result") {
		t.Fatal("devcp did not report the refusal")
	}
}

func jsonInts(v []int) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func uploadIDFromList(t *testing.T, dir string) string {
	t.Helper()
	list, err := listUploads(dir)
	if err != nil || len(list) != 1 {
		t.Fatalf("uploads: %v %v", list, err)
	}
	return list[0].CommandID
}

func TestUploadCLIErrors(t *testing.T) {
	dir := t.TempDir()
	if code, out := cli(t, "uploads", "-dir", dir); code != 0 || !strings.Contains(out, "no artefact uploads") {
		t.Fatalf("%d %s", code, out)
	}
	for _, args := range [][]string{
		{"upload", "-dir", dir},
		{"upload", "get", "-dir", dir, "../etc", "x"},
		{"upload", "get", "-dir", dir, "devcp-none", filepath.Join(dir, "x")},
	} {
		if code, out := cli(t, args...); code == 0 {
			t.Fatalf("%v accepted: %s", args, out)
		}
	}
}
