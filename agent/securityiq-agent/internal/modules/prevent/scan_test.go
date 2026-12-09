package prevent

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func writeFile(t testing.TB, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func starterEngine(t testing.TB) *Engine {
	t.Helper()
	rs, err := CompileRules(starterSources(t)...)
	if err != nil {
		t.Fatal(err)
	}
	return &Engine{Rules: rs, Hashes: NewHashSet()}
}

type allowBudget struct{ ok atomic.Bool }

func (b *allowBudget) Allow() bool { return b.ok.Load() }

func budgetOK() *allowBudget { b := &allowBudget{}; b.ok.Store(true); return b }

func TestScanTreeFindsEICAR(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a", "sample.bin"), sample())
	writeFile(t, filepath.Join(dir, "a", "b", "note.txt"), []byte("Your files have been encrypted. Buy the decryption key with bitcoin."))
	writeFile(t, filepath.Join(dir, "clean.txt"), []byte("hello world"))
	e := starterEngine(t)
	var found []FileResult
	s := e.ScanTree(context.Background(), dir, Limits{}, budgetOK(), func(r FileResult) { found = append(found, r) })
	if s.FilesScanned != 3 || s.Malicious != 2 || s.Truncated {
		t.Fatalf("summary = %+v", s)
	}
	if len(found) != 2 {
		t.Fatalf("found = %+v", found)
	}
	for _, r := range found {
		if r.Verdict != VerdictMalicious || len(r.SHA256) != 64 {
			t.Errorf("result = %+v", r)
		}
	}
	hashes := map[string]bool{}
	for _, r := range found {
		hashes[r.SHA256] = true
	}
	if !hashes[sha(sample())] {
		t.Errorf("eicar hash not reported")
	}
	// A single file as root.
	s = e.ScanTree(context.Background(), filepath.Join(dir, "a", "sample.bin"), Limits{}, budgetOK(), nil)
	if s.FilesScanned != 1 || s.Malicious != 1 {
		t.Fatalf("file root summary = %+v", s)
	}
}

func TestScanLimits(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 20; i++ {
		writeFile(t, filepath.Join(dir, "f"+string(rune('a'+i))+".txt"), []byte("data"))
	}
	writeFile(t, filepath.Join(dir, "deep", "1", "2", "3", "x.txt"), []byte("deep"))
	writeFile(t, filepath.Join(dir, "big.bin"), make([]byte, 3<<20))
	e := starterEngine(t)

	s := e.ScanTree(context.Background(), dir, Limits{MaxFiles: 5}, budgetOK(), nil)
	if !s.Truncated || s.StopReason != "max_files reached" || s.FilesScanned+s.FilesSkipped+s.Errors != 5 {
		t.Fatalf("max_files: %+v", s)
	}
	s = e.ScanTree(context.Background(), dir, Limits{MaxDepth: 2}, budgetOK(), nil)
	if s.DirsSkipped == 0 || s.FilesScanned != 21 {
		t.Fatalf("max_depth: %+v", s)
	}
	s = e.ScanTree(context.Background(), dir, Limits{MaxFileSize: 1 << 20}, budgetOK(), nil)
	if s.FilesSkipped != 1 || s.FilesScanned != 21 {
		t.Fatalf("max_file_size: %+v", s)
	}
	s = e.ScanTree(context.Background(), dir, Limits{Exclusions: []string{"*.bin", filepath.Join(dir, "deep")}}, budgetOK(), nil)
	if s.FilesScanned != 20 {
		t.Fatalf("exclusions: %+v", s)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s = e.ScanTree(ctx, dir, Limits{}, budgetOK(), nil)
	if !s.Truncated || s.StopReason != "cancelled" || s.FilesScanned != 0 {
		t.Fatalf("cancel: %+v", s)
	}
	s = e.ScanTree(context.Background(), dir, Limits{MaxDuration: time.Nanosecond}, budgetOK(), nil)
	if !s.Truncated || s.StopReason != "max_duration reached" {
		t.Fatalf("duration: %+v", s)
	}
	s = e.ScanTree(context.Background(), dir, Limits{}, budgetOK(), nil)
	if s.FilesScanned != 22 || s.BytesScanned < 3<<20 {
		t.Fatalf("all: %+v", s)
	}
}

func TestScanContentTruncation(t *testing.T) {
	dir := t.TempDir()
	// A download cradle placed after the scan cap is not seen by rules; the
	// file is still fully hashed.
	data := append(make([]byte, 2<<20), []byte("IEX (New-Object Net.WebClient).DownloadString('x')")...)
	writeFile(t, filepath.Join(dir, "late.txt"), data)
	e := starterEngine(t)
	r := e.ScanFile(filepath.Join(dir, "late.txt"), Limits{MaxScanBytes: 1 << 20}, nil)
	if r.Verdict != VerdictClean || !r.ContentTruncated || r.SHA256 != sha(data) {
		t.Fatalf("truncated: %+v", r)
	}
	r = e.ScanFile(filepath.Join(dir, "late.txt"), Limits{MaxScanBytes: 4 << 20}, nil)
	if r.Verdict != VerdictMalicious {
		t.Fatalf("full: %+v", r)
	}
}

func TestScanSymlinkLoops(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a", "sample.bin"), sample())
	// a/loop -> .. (parent), a/self -> a, and a dangling link.
	if err := os.Symlink(dir, filepath.Join(dir, "a", "loop")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "a"), filepath.Join(dir, "a", "self")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "missing"), filepath.Join(dir, "dangling")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "a", "sample.bin"), filepath.Join(dir, "link.com")); err != nil {
		t.Fatal(err)
	}
	e := starterEngine(t)

	done := make(chan Summary, 1)
	go func() {
		done <- e.ScanTree(context.Background(), dir, Limits{FollowSymlinks: true}, budgetOK(), nil)
	}()
	var s Summary
	select {
	case s = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("scan with symlink loops did not finish")
	}
	// sample.bin directly and through link.com; loops visited once.
	if s.Malicious != 2 || s.DirsSkipped < 2 || s.Errors != 1 {
		t.Fatalf("follow: %+v", s)
	}
	s = e.ScanTree(context.Background(), dir, Limits{}, budgetOK(), nil)
	if s.Malicious != 1 || s.FilesSkipped != 4 {
		t.Fatalf("no-follow: %+v", s)
	}
}

func TestScanSkipsFIFO(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no FIFOs")
	}
	dir := t.TempDir()
	if err := mkfifo(filepath.Join(dir, "pipe")); err != nil {
		t.Skip("mkfifo unavailable:", err)
	}
	writeFile(t, filepath.Join(dir, "x.txt"), []byte("x"))
	done := make(chan Summary, 1)
	go func() { done <- starterEngine(t).ScanTree(context.Background(), dir, Limits{}, budgetOK(), nil) }()
	select {
	case s := <-done:
		if s.FilesScanned != 1 || s.FilesSkipped != 1 {
			t.Fatalf("summary %+v", s)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("scan blocked on a FIFO")
	}
}

func TestScanBudget(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "x.txt"), []byte("x"))
	e := starterEngine(t)
	b := &allowBudget{}
	start := time.Now()
	s := e.ScanTree(context.Background(), dir, Limits{BudgetWait: 200 * time.Millisecond}, b, nil)
	if !s.Truncated || s.StopReason != "resource budget unavailable" || s.FilesScanned != 0 {
		t.Fatalf("denied: %+v", s)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("budget wait not bounded")
	}
	// Budget comes back while waiting: the scan proceeds.
	go func() { time.Sleep(100 * time.Millisecond); b.ok.Store(true) }()
	s = e.ScanTree(context.Background(), dir, Limits{BudgetWait: 5 * time.Second}, b, nil)
	if s.FilesScanned != 1 || s.Truncated {
		t.Fatalf("recovered: %+v", s)
	}
}

func TestExcluded(t *testing.T) {
	sep := string(filepath.Separator)
	root := sep + "data"
	cases := []struct {
		path string
		ex   []string
		want bool
	}{
		{root + sep + "x.iso", []string{"*.iso"}, true},
		{root + sep + "x.txt", []string{"*.iso"}, false},
		{root + sep + "cache" + sep + "a", []string{root + sep + "cache"}, true},
		{root + sep + "cache2" + sep + "a", []string{root + sep + "cache"}, false},
		{root + sep + "cache", []string{root + sep + "cache" + sep}, true},
		{root, []string{""}, false},
	}
	for _, tc := range cases {
		if got := excluded(tc.path, tc.ex); got != tc.want {
			t.Errorf("excluded(%q, %v) = %v", tc.path, tc.ex, got)
		}
	}
	if runtime.GOOS == "linux" && !excluded("/proc/1/mem", systemExclusions()) {
		t.Error("/proc must always be excluded")
	}
}

func TestScanRootMissing(t *testing.T) {
	s := starterEngine(t).ScanTree(context.Background(), filepath.Join(t.TempDir(), "nope"), Limits{}, budgetOK(), nil)
	if s.Errors != 1 || !strings.HasPrefix(s.StopReason, "cannot stat root") {
		t.Fatalf("summary %+v", s)
	}
}
