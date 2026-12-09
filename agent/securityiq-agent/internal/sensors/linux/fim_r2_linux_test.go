//go:build linux

package linux

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

func fileEvents(rt *moduletest.Runtime, path string) []events.Event {
	var out []events.Event
	for _, e := range rt.Events() {
		if e.File != nil && (e.File.Path == path || e.File.OldPath == path) {
			out = append(out, e)
		}
	}
	return out
}

// A rename inside the watched set is one file_rename with the old path, not
// a delete followed by a rename.
func TestFIMRenameIsOneEvent(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a")
	os.WriteFile(p, []byte("1"), 0o600)
	_, rt := startFIM(t, FIMConfig{Paths: []string{dir}, FileEvents: true, Recursive: true})
	os.Rename(p, p+".new")
	waitFor(t, rt, 3*time.Second, func(e events.Event) bool { return e.Type == events.FileRename && e.File.OldPath == p })
	time.Sleep(moveWait + 2*tick)
	for _, e := range fileEvents(rt, p) {
		if e.Type != events.FileRename {
			t.Errorf("extra event for renamed file: %s %v", e.Type, e.Raw)
		}
	}
}

// A directory renamed inside a recursive root keeps its watch under the
// new name: later changes are reported at the new path.
func TestFIMDirectoryRenameKeepsWatchesUnderNewName(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub", "deep")
	os.MkdirAll(sub, 0o700)
	_, rt := startFIM(t, FIMConfig{Paths: []string{dir}, FileEvents: true, Recursive: true})
	newSub := filepath.Join(dir, "moved")
	if err := os.Rename(filepath.Join(dir, "sub"), newSub); err != nil {
		t.Fatal(err)
	}
	waitFor(t, rt, 3*time.Second, func(e events.Event) bool { return e.Type == events.FileRename && e.File.Path == newSub })
	f := filepath.Join(newSub, "deep", "f")
	os.WriteFile(f, []byte("x"), 0o600)
	waitFor(t, rt, 3*time.Second, func(e events.Event) bool { return e.Type == events.FileModify && e.File.Path == f })
	for _, e := range rt.Events() {
		if e.File != nil && strings.Contains(e.File.Path, "/sub/") {
			t.Errorf("event under the old directory name: %+v", e.File)
		}
		if e.Type == events.FileDelete {
			t.Errorf("directory rename reported a delete: %+v", e.File)
		}
	}
}

// Moving out of the watched set is a delete; moving in is a create.
func TestFIMMoveOutAndIn(t *testing.T) {
	watched, outside := t.TempDir(), t.TempDir()
	in := filepath.Join(watched, "f")
	os.WriteFile(in, []byte("1"), 0o600)
	_, rt := startFIM(t, FIMConfig{Paths: []string{watched}, FileEvents: true})
	out := filepath.Join(outside, "f")
	os.Rename(in, out)
	ev := waitFor(t, rt, 3*time.Second, func(e events.Event) bool { return e.Type == events.FileDelete && e.File.Path == in })
	if ev.Raw["action"] != "moved_away" {
		t.Errorf("move out %v", ev.Raw)
	}
	back := filepath.Join(watched, "g")
	os.Rename(out, back)
	ev = waitFor(t, rt, 3*time.Second, func(e events.Event) bool { return e.Type == events.FileCreate && e.File.Path == back })
	if ev.Raw["action"] != "moved_in" || len(ev.File.SHA256) != 64 {
		t.Errorf("move in %+v %v", ev.File, ev.Raw)
	}
}

// A file written and kept open (a log, an mmap) is reported after it goes
// quiet, once, without waiting for a close.
func TestFIMModifyWithoutClose(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "log")
	os.WriteFile(p, nil, 0o600)
	_, rt := startFIM(t, FIMConfig{Paths: []string{dir}, FileEvents: true, ModifyQuiet: 200 * time.Millisecond})
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for i := 0; i < 5; i++ {
		f.WriteString("line\n")
		time.Sleep(20 * time.Millisecond)
	}
	ev := waitFor(t, rt, 3*time.Second, func(e events.Event) bool { return e.Type == events.FileModify && e.File.Path == p })
	if ev.File.Size != 25 {
		t.Errorf("size %d", ev.File.Size)
	}
	time.Sleep(400 * time.Millisecond)
	if n := len(fileEvents(rt, p)); n != 1 {
		t.Errorf("%d events for one burst of writes", n)
	}
}

// After IN_Q_OVERFLOW the sensor rescans and reports what changed while
// events were lost. The kernel queue is filled for real (the sensor does
// not read it); the overflow record itself is synthetic, because shrinking
// fs.inotify.max_queued_events would affect the whole host.
func TestFIMOverflowRescan(t *testing.T) {
	dir := t.TempDir()
	keep, change, gone := filepath.Join(dir, "keep"), filepath.Join(dir, "change"), filepath.Join(dir, "gone")
	for _, p := range []string{keep, change, gone} {
		os.WriteFile(p, []byte("v1"), 0o600)
	}
	rt := &moduletest.Runtime{}
	s, err := NewFIMSensor(rt, "telemetry", FIMConfig{Paths: []string{dir}, Recursive: true, FileEvents: true})
	if err != nil {
		t.Fatal(err)
	}
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		t.Skip(err)
	}
	defer syscall.Close(fd)
	s.fd = fd
	s.addRoot(dir)
	s.reindex(false)

	// Changes the sensor never reads events for.
	os.WriteFile(change, []byte("v2-longer"), 0o600)
	os.Remove(gone)
	added := filepath.Join(dir, "newdir", "added")
	os.MkdirAll(filepath.Dir(added), 0o700)
	os.WriteFile(added, []byte("new"), 0o600)

	ov := make([]byte, syscall.SizeofInotifyEvent)
	binary.NativeEndian.PutUint32(ov[0:], ^uint32(0)) // wd -1
	binary.NativeEndian.PutUint32(ov[4:], syscall.IN_Q_OVERFLOW)
	s.handle(ov)
	s.periodic(time.Now())

	got := map[string]events.Type{}
	for _, e := range rt.Events() {
		if e.Raw["trigger"] == "overflow_rescan" {
			got[e.File.Path] = e.Type
		}
	}
	want := map[string]events.Type{change: events.FileModify, gone: events.FileDelete, added: events.FileCreate}
	for p, typ := range want {
		if got[p] != typ {
			t.Errorf("%s: got %q, want %q (all: %v)", p, got[p], typ, got)
		}
	}
	if _, ok := got[keep]; ok {
		t.Error("unchanged file reported")
	}
	if s.Rescans() != 1 {
		t.Errorf("rescans %d", s.Rescans())
	}
	if h := s.Health(); h.State != module.Degraded || !strings.Contains(h.Detail, "overflow") {
		t.Errorf("health %+v", h)
	}
	// The directory created in the gap is watched now.
	if _, ok := s.byDir[filepath.Dir(added)]; !ok {
		t.Error("directory created during the overflow is not watched")
	}
	if bad := rt.Invalid(); len(bad) > 0 {
		t.Fatal(bad)
	}
}

func TestFIMRefusesNetworkFilesystems(t *testing.T) {
	dir := t.TempDir()
	nfs := filepath.Join(dir, "nfs")
	os.Mkdir(nfs, 0o700)
	old := statfsType
	statfsType = func(p string) (int64, error) {
		if strings.HasPrefix(p, nfs) {
			return 0x6969, nil
		}
		return old(p)
	}
	t.Cleanup(func() { statfsType = old })
	s, err := NewFIMSensor(&moduletest.Runtime{}, "telemetry", FIMConfig{Paths: []string{nfs}})
	if err != nil {
		t.Fatal(err)
	}
	s.addRoot(nfs)
	s.updateHealth()
	if s.Watches() != 0 {
		t.Fatal("watch added on an NFS root")
	}
	if h := s.Health(); h.State != module.Degraded || !strings.Contains(h.Detail, "nfs") {
		t.Fatalf("health %+v", h)
	}
	if ok, _ := localFS(dir); !ok {
		t.Error("temp dir reported as remote")
	}
	if ok, why := localFS("/nonexistent/x"); ok || !strings.Contains(why, "statfs") {
		t.Error("statfs failure must count as not local")
	}
	if ok, name := func() (bool, string) {
		statfsType = func(string) (int64, error) { return int64(int32(-11317950)), nil } // 0xFF534D42 sign-extended
		defer func() { statfsType = old }()
		return localFS("/")
	}(); ok || name != "cifs" {
		t.Errorf("sign-extended CIFS magic: %v %q", ok, name)
	}
}

func TestHashFileNoFollow(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "secret")
	os.WriteFile(target, []byte("s"), 0o600)
	link := filepath.Join(dir, "link")
	os.Symlink(target, link)
	h := newHashCache(1 << 20)
	if _, err := h.HashFileNoFollow(link); err == nil {
		t.Error("symlink followed")
	}
	if sum, err := h.HashFileNoFollow(target); err != nil || len(sum) != 64 {
		t.Errorf("regular file: %q %v", sum, err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip(err)
	}
	done := make(chan error, 1)
	go func() { _, err := h.HashFileNoFollow(fifo); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("fifo hashed")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("hashing a FIFO blocked")
	}
}
