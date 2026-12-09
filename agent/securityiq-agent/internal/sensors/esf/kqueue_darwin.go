//go:build darwin

package esf

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"
)

// FileWatchConfig lists what the kqueue watcher watches.
type FileWatchConfig struct {
	// Paths are absolute directories (watched recursively) or files.
	Paths []string
	// MaxWatches caps open vnode descriptors (each holds one fd). Default 512.
	MaxWatches int
	// Rescan re-reads every watched directory this often, to catch in-place
	// writes that change a file but not its directory. Default 60s.
	Rescan time.Duration
	// Retry re-adds roots that did not exist or were removed. Default 30s.
	Retry time.Duration
	// Allow is consulted before optional work (rescans); nil means always.
	Allow func() bool
}

// FileWatcher reports file changes under a bounded set of paths with kqueue
// EVFILT_VNODE. kqueue says only that a watched vnode changed; for a
// directory the watcher re-reads it and diffs the listing (DiffDir) to name
// the change. A file listed directly in Paths is watched through its own
// descriptor, so in-place writes to it are seen at once; in-place writes to
// files inside a watched directory are seen at the next rescan.
type FileWatcher struct {
	cfg FileWatchConfig
	on  func(Change)

	mu       sync.Mutex
	kq       int
	byFD     map[int]*watch
	byPath   map[string]*watch
	missing  map[string]bool // roots to retry
	degraded string
}

type watch struct {
	fd      int
	path    string
	dir     bool
	listing map[string]Entry
}

// NewFileWatcher builds a watcher that calls on for every change.
func NewFileWatcher(cfg FileWatchConfig, on func(Change)) *FileWatcher {
	if cfg.MaxWatches <= 0 {
		cfg.MaxWatches = 512
	}
	if cfg.Rescan <= 0 {
		cfg.Rescan = time.Minute
	}
	if cfg.Retry <= 0 {
		cfg.Retry = 30 * time.Second
	}
	return &FileWatcher{cfg: cfg, on: on, kq: -1}
}

// Status reports a non-empty reason when the watcher covers less than asked.
func (w *FileWatcher) Status() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.degraded != "" {
		return w.degraded
	}
	if len(w.missing) > 0 {
		var m []string
		for p := range w.missing {
			m = append(m, p)
		}
		sort.Strings(m)
		return fmt.Sprintf("%d watched path(s) missing, retrying: %v", len(m), m)
	}
	return ""
}

const vnodeMask = syscall.NOTE_WRITE | syscall.NOTE_EXTEND | syscall.NOTE_DELETE |
	syscall.NOTE_RENAME | syscall.NOTE_REVOKE | syscall.NOTE_ATTRIB

// Run blocks until ctx is cancelled.
func (w *FileWatcher) Run(ctx context.Context) error {
	kq, err := syscall.Kqueue()
	if err != nil {
		return fmt.Errorf("kqueue: %w", err)
	}
	syscall.CloseOnExec(kq)
	w.mu.Lock()
	w.kq = kq
	w.byFD, w.byPath, w.missing = map[int]*watch{}, map[string]*watch{}, map[string]bool{}
	w.mu.Unlock()
	defer w.closeAll()
	for _, p := range w.cfg.Paths {
		w.addRoot(p, false)
	}
	evs := make([]syscall.Kevent_t, 64)
	timeout := syscall.Timespec{Sec: 1}
	lastRescan, lastRetry := time.Now(), time.Now()
	for ctx.Err() == nil {
		n, err := syscall.Kevent(kq, nil, evs, &timeout)
		if err != nil && !errors.Is(err, syscall.EINTR) {
			return fmt.Errorf("kevent: %w", err)
		}
		for i := 0; i < n; i++ {
			w.handle(int(evs[i].Ident), evs[i].Fflags)
		}
		now := time.Now()
		if now.Sub(lastRetry) >= w.cfg.Retry {
			lastRetry = now
			w.retryMissing()
		}
		if now.Sub(lastRescan) >= w.cfg.Rescan && (w.cfg.Allow == nil || w.cfg.Allow()) {
			lastRescan = now
			w.rescanAll()
		}
	}
	return nil
}

func (w *FileWatcher) closeAll() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for fd := range w.byFD {
		syscall.Close(fd)
	}
	w.byFD, w.byPath = map[int]*watch{}, map[string]*watch{}
	if w.kq >= 0 {
		syscall.Close(w.kq)
		w.kq = -1
	}
}

// addRoot watches p (and, for a directory, its subdirectories). With
// report, a root that reappeared is reported as created.
func (w *FileWatcher) addRoot(p string, report bool) {
	fi, err := os.Lstat(p)
	if err != nil {
		w.mu.Lock()
		w.missing[p] = true
		w.mu.Unlock()
		return
	}
	w.mu.Lock()
	delete(w.missing, p)
	w.mu.Unlock()
	if report {
		w.on(Change{Kind: Created, Path: p, Entry: Entry{Size: fi.Size(), Mtime: fi.ModTime(), Dir: fi.IsDir()}})
	}
	if !fi.IsDir() {
		w.add(p, false)
		return
	}
	w.addTree(p)
}

// addTree watches dir and its subdirectories breadth first, up to the cap.
func (w *FileWatcher) addTree(dir string) {
	queue := []string{dir}
	for len(queue) > 0 {
		d := queue[0]
		queue = queue[1:]
		wt := w.add(d, true)
		if wt == nil {
			return // over the cap or unreadable
		}
		names := make([]string, 0, len(wt.listing))
		for n, e := range wt.listing {
			if e.Dir {
				names = append(names, n)
			}
		}
		sort.Strings(names)
		for _, n := range names {
			queue = append(queue, filepath.Join(d, n))
		}
	}
}

func (w *FileWatcher) add(p string, dir bool) *watch {
	w.mu.Lock()
	if wt, ok := w.byPath[p]; ok {
		w.mu.Unlock()
		return wt
	}
	if len(w.byFD) >= w.cfg.MaxWatches {
		w.degraded = fmt.Sprintf("watch limit %d reached; %s and further paths are covered only by the periodic FIM scan", w.cfg.MaxWatches, p)
		w.mu.Unlock()
		return nil
	}
	kq := w.kq
	w.mu.Unlock()
	fd, err := syscall.Open(p, syscall.O_EVTONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil
	}
	var ev syscall.Kevent_t
	syscall.SetKevent(&ev, fd, syscall.EVFILT_VNODE, syscall.EV_ADD|syscall.EV_ENABLE|syscall.EV_CLEAR)
	ev.Fflags = vnodeMask
	if _, err := syscall.Kevent(kq, []syscall.Kevent_t{ev}, nil, nil); err != nil {
		syscall.Close(fd)
		return nil
	}
	wt := &watch{fd: fd, path: p, dir: dir}
	if dir {
		wt.listing, _, _ = ListDir(p)
		if wt.listing == nil {
			wt.listing = map[string]Entry{}
		}
	}
	w.mu.Lock()
	w.byFD[fd], w.byPath[p] = wt, wt
	w.mu.Unlock()
	return wt
}

func (w *FileWatcher) remove(wt *watch) {
	w.mu.Lock()
	delete(w.byFD, wt.fd)
	delete(w.byPath, wt.path)
	for _, r := range w.cfg.Paths {
		if r == wt.path {
			w.missing[r] = true
		}
	}
	w.mu.Unlock()
	syscall.Close(wt.fd) // closing the fd removes the kevent
}

func (w *FileWatcher) handle(fd int, ff uint32) {
	w.mu.Lock()
	wt := w.byFD[fd]
	w.mu.Unlock()
	if wt == nil {
		return
	}
	gone := ff&(syscall.NOTE_DELETE|syscall.NOTE_RENAME|syscall.NOTE_REVOKE) != 0
	if !wt.dir {
		switch {
		case gone:
			kind := Deleted
			if ff&syscall.NOTE_RENAME != 0 {
				kind = Renamed // new name unknown: the parent is not watched
			}
			w.on(Change{Kind: kind, Path: wt.path, OldPath: oldPathIf(kind, wt.path)})
			w.remove(wt)
		case ff&(syscall.NOTE_WRITE|syscall.NOTE_EXTEND) != 0:
			if fi, err := os.Lstat(wt.path); err == nil {
				w.on(Change{Kind: Modified, Path: wt.path, Entry: Entry{Size: fi.Size(), Mtime: fi.ModTime()}})
			}
		}
		return
	}
	if gone {
		// The parent's listing reports the delete or rename; a watched
		// root goes back on the retry list.
		w.remove(wt)
		return
	}
	if ff&syscall.NOTE_WRITE != 0 {
		w.rescan(wt)
	}
}

func oldPathIf(k ChangeKind, p string) string {
	if k == Renamed {
		return p
	}
	return ""
}

func (w *FileWatcher) rescan(wt *watch) {
	cur, _, err := ListDir(wt.path)
	if err != nil {
		return
	}
	changes := DiffDir(wt.path, wt.listing, cur)
	wt.listing = cur
	for _, c := range changes {
		w.on(c)
		if c.Entry.Dir && (c.Kind == Created || c.Kind == Renamed) {
			w.addTree(c.Path)
		}
	}
}

func (w *FileWatcher) rescanAll() {
	w.mu.Lock()
	var dirs []*watch
	for _, wt := range w.byFD {
		if wt.dir {
			dirs = append(dirs, wt)
		}
	}
	w.mu.Unlock()
	sort.Slice(dirs, func(i, j int) bool { return dirs[i].path < dirs[j].path })
	for _, wt := range dirs {
		w.rescan(wt)
	}
}

func (w *FileWatcher) retryMissing() {
	w.mu.Lock()
	var ps []string
	for p := range w.missing {
		ps = append(ps, p)
	}
	w.mu.Unlock()
	sort.Strings(ps)
	for _, p := range ps {
		if _, err := os.Lstat(p); err == nil {
			w.addRoot(p, true)
		}
	}
}
