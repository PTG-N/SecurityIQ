package collect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

// fakeUploader implements module.ArtefactUploads. It reads the bundle
// through the ReaderAt it is given and checks that exactly size bytes come
// back, that their SHA-256 is sha256 and that they equal a bundle on disk.
type fakeUploader struct {
	dir string // bundle dir, to compare with the file on disk

	// block, when set, holds every upload until it is closed or the
	// upload's context ends.
	block chan struct{}

	mu    sync.Mutex
	fail  bool
	calls []string // command ids
	bad   []string // contract violations seen
	refs  int
}

func (f *fakeUploader) UploadArtefact(ctx context.Context, commandID string, r io.ReaderAt, size int64, sum string) (string, error) {
	if f.block != nil {
		f.mu.Lock()
		f.calls = append(f.calls, commandID+" (blocked)")
		f.mu.Unlock()
		select {
		case <-f.block:
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	data, err := io.ReadAll(io.NewSectionReader(r, 0, size+1))
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, commandID)
	h := sha256.Sum256(data)
	switch {
	case err != nil:
		f.bad = append(f.bad, "read: "+err.Error())
	case int64(len(data)) != size:
		f.bad = append(f.bad, fmt.Sprintf("reader yields %d bytes, size %d", len(data), size))
	case hex.EncodeToString(h[:]) != sum:
		f.bad = append(f.bad, "sha256 does not match the bytes")
	case !f.onDisk(data):
		f.bad = append(f.bad, "bytes do not match any bundle on disk")
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if f.fail {
		return "", errors.New("control plane unreachable")
	}
	f.refs++
	return fmt.Sprintf("art-%d", f.refs), nil
}

func (f *fakeUploader) onDisk(data []byte) bool {
	files, _ := filepath.Glob(filepath.Join(f.dir, "*.json"))
	for _, p := range files {
		if b, err := os.ReadFile(p); err == nil && bytes.Equal(b, data) {
			return true
		}
	}
	return false
}

func (f *fakeUploader) setFail(v bool) {
	f.mu.Lock()
	f.fail = v
	f.mu.Unlock()
}

func (f *fakeUploader) Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *fakeUploader) check(t *testing.T) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.bad) > 0 {
		t.Fatalf("uploader contract violations: %v", f.bad)
	}
}

// upRuntime is moduletest.Runtime plus the upload capability.
type upRuntime struct {
	*moduletest.Runtime
	up *fakeUploader
}

func (r *upRuntime) UploadArtefact(ctx context.Context, id string, rd io.ReaderAt, size int64, sum string) (string, error) {
	return r.up.UploadArtefact(ctx, id, rd, size, sum)
}

var _ module.ArtefactUploads = (*upRuntime)(nil)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newUploadRuntime(dir string, fail bool) *upRuntime {
	return &upRuntime{Runtime: &moduletest.Runtime{Dir: dir, Module: Name},
		up: &fakeUploader{dir: filepath.Join(dir, "bundles"), fail: fail}}
}

func startModule(t *testing.T, rt module.Runtime, opt func(*Module)) *Module {
	t.Helper()
	m := New()
	m.Runner = &fakeRunner{}
	m.Collectors = fakeCollectors()
	m.Tick = time.Hour
	m.UploadRetry = 10 * time.Millisecond
	if opt != nil {
		opt(m)
	}
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Stop(context.Background()) })
	return m
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func gone(path string) bool {
	_, err := os.Stat(path)
	return errors.Is(err, os.ErrNotExist)
}

// readUploads reads m's state file under the module's file lock: a bare
// read races the uploader's atomic replace, which fails on Windows.
func readUploads(t *testing.T, m *Module) *uploadState {
	t.Helper()
	data, err := m.readUploadsFile()
	if err != nil {
		t.Fatal(err)
	}
	var s uploadState
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	return &s
}

// collectOne runs a triage collection and returns its completion.
//
// The completion count is taken before Execute: the collection runs on its
// own goroutine and can complete before Execute's caller runs again (a busy
// machine deschedules the test goroutine), so counting afterwards would wait
// for a completion that never comes.
func collectOne(t *testing.T, m *Module, rt *moduletest.Runtime) (command.Command, command.Result) {
	t.Helper()
	want := len(rt.Completed()) + 1
	c := artefact("triage")
	if r := m.Execute(context.Background(), c); r.Status != command.Accepted {
		t.Fatalf("%s %s", r.Status, r.Detail)
	}
	done := waitCompleted(t, rt, want)
	if len(done) != want {
		t.Fatalf("%d completions, want %d", len(done), want)
	}
	return c, done[want-1]
}

func TestUploadSuccessDeletesBundle(t *testing.T) {
	rt := newUploadRuntime(t.TempDir(), false)
	m := startModule(t, rt, nil)
	c, done := collectOne(t, m, rt.Runtime)
	if done.Status != command.Succeeded || done.Output["upload"] != "pending" {
		t.Fatalf("completion %s upload=%v", done.Status, done.Output["upload"])
	}
	path := done.Output["device_path"].(string)
	waitFor(t, "bundle deleted after upload", func() bool { return gone(path) })
	if calls := rt.up.Calls(); len(calls) != 1 || calls[0] != c.ID {
		t.Fatalf("upload calls %v", calls)
	}
	rt.up.check(t)
	waitFor(t, "state entry dropped", func() bool { return len(readUploads(t, m).Bundles) == 0 })
	if len(rt.Invalid()) != 0 {
		t.Fatalf("invalid events %v", rt.Invalid())
	}
}

func TestUploadFailureKeepsBundleAndRetries(t *testing.T) {
	rt := newUploadRuntime(t.TempDir(), true)
	m := startModule(t, rt, nil)
	_, done := collectOne(t, m, rt.Runtime)
	path := done.Output["device_path"].(string)
	waitFor(t, "two failed attempts", func() bool { return len(rt.up.Calls()) >= 2 })
	if gone(path) {
		t.Fatal("bundle deleted after a failed upload")
	}
	e := readUploads(t, m).Bundles[filepath.Base(path)]
	if e == nil || e.State != uploadPending || e.Ref != "" || e.Attempts < 1 || e.LastError == "" {
		t.Fatalf("state entry %+v", e)
	}
	rt.up.setFail(false)
	waitFor(t, "bundle deleted after a retry succeeds", func() bool { return gone(path) })
	rt.up.check(t)
}

func TestUploadResumesAfterRestart(t *testing.T) {
	dir := t.TempDir()
	rt1 := newUploadRuntime(dir, true)
	m1 := startModule(t, rt1, func(m *Module) { m.UploadRetry = time.Hour })
	c, done := collectOne(t, m1, rt1.Runtime)
	path := done.Output["device_path"].(string)
	waitFor(t, "first attempt", func() bool { return len(rt1.up.Calls()) == 1 })
	if err := m1.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if gone(path) {
		t.Fatal("bundle lost before restart")
	}
	if e := readUploads(t, m1).Bundles[filepath.Base(path)]; e == nil || e.CommandID != c.ID {
		t.Fatalf("state entry %+v", e)
	}
	// A new module instance (as after an agent restart) resumes at start-up
	// even with an hour-long retry tick. Its backoff is in the past by then.
	rt2 := newUploadRuntime(dir, false)
	startModule(t, rt2, func(m *Module) {
		m.UploadRetry = time.Hour
		m.Now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	})
	waitFor(t, "bundle uploaded after restart", func() bool { return gone(path) })
	if calls := rt2.up.Calls(); len(calls) != 1 || calls[0] != c.ID {
		t.Fatalf("resumed upload calls %v", calls)
	}
	rt2.up.check(t)
}

func TestUploadDeadlineHonoured(t *testing.T) {
	rt := newUploadRuntime(t.TempDir(), true)
	clk := &fakeClock{t: time.Now()}
	m := startModule(t, rt, func(m *Module) { m.Now = clk.Now })
	c, done := collectOne(t, m, rt.Runtime)
	path := done.Output["device_path"].(string)
	waitFor(t, "first attempt", func() bool { return len(rt.up.Calls()) >= 1 })
	e := readUploads(t, m).Bundles[filepath.Base(path)]
	if want := c.IssuedAt.Add(2*time.Hour + 15*time.Minute); e == nil || !e.Deadline.Equal(want) {
		t.Fatalf("deadline %+v, want %s", e, want)
	}
	clk.Add(2*time.Hour + 15*time.Minute + time.Second)
	m.kickUploads()
	waitFor(t, "bundle pruned after the deadline", func() bool { return gone(path) })
	waitFor(t, "state entry dropped", func() bool { return len(readUploads(t, m).Bundles) == 0 })
	n := len(rt.up.Calls())
	time.Sleep(60 * time.Millisecond)
	if len(rt.up.Calls()) != n {
		t.Fatal("upload retried after the deadline")
	}
	rt.up.check(t)
}

func TestNoUploadWithoutCapability(t *testing.T) {
	m, rt := newTestModule(t, fakeCollectors())
	_, done := collectOne(t, m, rt)
	if done.Output["upload"] != "unavailable" {
		t.Fatalf("upload field %v", done.Output["upload"])
	}
	time.Sleep(50 * time.Millisecond)
	if gone(done.Output["device_path"].(string)) {
		t.Fatal("bundle deleted without an uploader")
	}
	if !gone(filepath.Join(rt.StateDir(), uploadsFile)) {
		t.Fatal("upload state written without the capability")
	}
}

func TestUploadWaitsForBudget(t *testing.T) {
	dir := t.TempDir()
	rt1 := newUploadRuntime(dir, true)
	m1 := startModule(t, rt1, func(m *Module) { m.UploadRetry = time.Hour })
	_, done := collectOne(t, m1, rt1.Runtime)
	waitFor(t, "first attempt", func() bool { return len(rt1.up.Calls()) == 1 })
	_ = m1.Stop(context.Background())
	rt2 := newUploadRuntime(dir, false)
	rt2.Deny = true
	startModule(t, rt2, func(m *Module) { m.Now = func() time.Time { return time.Now().Add(time.Hour) } })
	time.Sleep(80 * time.Millisecond)
	if n := len(rt2.up.Calls()); n != 0 {
		t.Fatalf("%d uploads while over budget", n)
	}
	if gone(done.Output["device_path"].(string)) {
		t.Fatal("bundle deleted while over budget")
	}
}

func TestFailedCollectionIsNotUploaded(t *testing.T) {
	rt := newUploadRuntime(t.TempDir(), false)
	m := startModule(t, rt, nil)
	if r := m.Execute(context.Background(), artefact("linux_auth_log")); r.Status != command.Accepted {
		t.Fatal(r.Status)
	}
	done := waitCompleted(t, rt.Runtime, 1)[0]
	if done.Status != command.Failed || done.Output["upload"] != uploadFieldSkipped {
		t.Fatalf("%s upload=%v", done.Status, done.Output["upload"])
	}
	time.Sleep(50 * time.Millisecond)
	if n := len(rt.up.Calls()); n != 0 {
		t.Fatalf("%d uploads of a failed collection", n)
	}
}

func TestUploadStateRefusesForeignPaths(t *testing.T) {
	for _, bad := range []string{"", "../x.json", "a/b.json", `a\b.json`, "c:x.json", ".tmp-bundle-1", "x.txt", ".."} {
		if validBundleFile(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	if !validBundleFile("20261209T101010Z-0123456789abcdef.json") {
		t.Error("bundle name refused")
	}
	dir := t.TempDir()
	outside := filepath.Join(dir, "secret.json")
	_ = os.WriteFile(outside, []byte("x"), 0o600)
	st := uploadState{Version: 1, Bundles: map[string]*uploadEntry{
		"../secret.json": {CommandID: "c", SHA256: string(bytes.Repeat([]byte("a"), 64)), Size: 1, State: uploadUploaded, Ref: "r",
			Deadline: time.Now().Add(time.Hour)},
	}}
	data, _ := json.Marshal(st)
	_ = os.WriteFile(filepath.Join(dir, uploadsFile), data, 0o600)
	rt := newUploadRuntime(dir, false)
	startModule(t, rt, nil)
	time.Sleep(50 * time.Millisecond)
	if gone(outside) {
		t.Fatal("state file entry deleted a file outside the bundle dir")
	}
}

// A collection never waits behind an upload: while one upload hangs (a slow
// or unreachable control plane), further collections still run and complete.
func TestCollectionNotBlockedByUpload(t *testing.T) {
	rt := newUploadRuntime(t.TempDir(), false)
	rt.up.block = make(chan struct{})
	m := startModule(t, rt, nil)
	t.Cleanup(func() { _ = m.Stop(context.Background()) }) // runs first: ends the hung upload
	collectOne(t, m, rt.Runtime)
	waitFor(t, "upload in progress", func() bool { return len(rt.up.Calls()) == 1 })
	for i := 0; i < 3; i++ {
		start := time.Now()
		_, done := collectOne(t, m, rt.Runtime)
		if done.Status != command.Succeeded || done.Output["upload"] != uploadFieldPending {
			t.Fatalf("collection %d behind a hung upload: %s upload=%v", i, done.Status, done.Output["upload"])
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("collection %d took %s behind a hung upload", i, d)
		}
	}
	if n := len(rt.up.Calls()); n != 1 {
		t.Fatalf("%d upload calls, want the one hung upload", n)
	}
	close(rt.up.block)
	waitFor(t, "all bundles uploaded", func() bool { return len(readUploads(t, m).Bundles) == 0 })
	rt.up.check(t)
}

// The one-at-a-time slot is free once the completion is reported, so a
// caller that starts the next collection as soon as it sees the previous
// one complete is never told "another artefact collection is running".
func TestSlotFreeWhenCompletionReported(t *testing.T) {
	m, rt := newTestModule(t, fakeCollectors())
	for i := 0; i < 20; i++ {
		_, done := collectOne(t, m, rt)
		if done.Status != command.Succeeded {
			t.Fatalf("collection %d: %s %s", i, done.Status, done.Detail)
		}
	}
}
