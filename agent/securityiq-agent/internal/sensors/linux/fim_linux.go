//go:build linux

package linux

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

// FIMConfig lists what to watch.
type FIMConfig struct {
	// Paths are absolute files or directories. A file is watched through its
	// parent directory, so editors that replace files by rename are seen.
	Paths []string
	// Recursive adds watches for subdirectories, including new ones.
	Recursive bool
	// MaxWatches caps inotify watches (each costs ~1 KiB of kernel memory).
	// Default 8192.
	MaxWatches int
	// MaxIndexed caps the files remembered for the rescan that follows a
	// queue overflow. Default 100000 (about 10 MB).
	MaxIndexed int
	// MaxHashBytes skips hashing larger files. Default 64 MiB.
	MaxHashBytes int64
	// RetryInterval re-adds roots that did not exist or were removed.
	// Default 30s.
	RetryInterval time.Duration
	// ModifyQuiet is how long a file written without being closed (logs,
	// mmap) must stay quiet before file_modify is reported. Default 2s; a
	// file written continuously is reported at most every ModifyMax (60s).
	ModifyQuiet time.Duration
	ModifyMax   time.Duration
	// FileEvents emits file_create/file_modify/file_delete/file_rename
	// instead of fim_change, for when a separate baseline scanner owns
	// fim_change (the telemetry module's portable FIM).
	FileEvents bool
}

// fileEventType maps an inotify action to a typed file event.
func fileEventType(action string) events.Type {
	switch action {
	case "created", "moved_in":
		return events.FileCreate
	case "deleted", "moved_away", "watched_directory_removed":
		return events.FileDelete
	case "renamed":
		return events.FileRename
	default:
		return events.FileModify
	}
}

const fimMask = syscall.IN_CLOSE_WRITE | syscall.IN_MODIFY | syscall.IN_CREATE | syscall.IN_DELETE |
	syscall.IN_MOVED_FROM | syscall.IN_MOVED_TO | syscall.IN_ATTRIB |
	syscall.IN_DELETE_SELF | syscall.IN_MOVE_SELF | syscall.IN_ONLYDIR

// moveWait is how long a MOVED_FROM waits for its MOVED_TO before it is
// reported as a move out of the watched tree. The kernel queues the pair
// back to back, so this only matters when a read splits them.
const moveWait = 500 * time.Millisecond

// tick is how often the sensor flushes pending moves and modifications.
const tick = 250 * time.Millisecond

// FIMSensor reports changes under configured paths in real time.
//
// What it reports, per path under a watched root:
//   - created (IN_CREATE) and moved_in (moved from outside the watched set)
//   - modified on IN_CLOSE_WRITE, or after a quiet period for files written
//     without being closed (IN_MODIFY)
//   - attributes_changed (IN_ATTRIB)
//   - renamed, with the old path, when both ends are under watched
//     directories; a directory renamed inside the tree keeps its watches
//     under the new name
//   - deleted (IN_DELETE) and moved_away (moved out of the watched set)
//
// When the kernel queue overflows (IN_Q_OVERFLOW) events are lost, so the
// sensor rescans every watched directory and reports the differences from
// its index of file sizes, times and inodes.
type FIMSensor struct {
	cfg    FIMConfig
	em     *emitter
	st     status
	hashes *hashCache

	mu      sync.Mutex
	f       *os.File
	fd      int
	byWD    map[int32]string // wd → directory
	byDir   map[string]int32
	only    map[string]map[string]bool // dir → file names (nil: whole dir)
	recurse map[string]bool            // dir is under a recursive root
	missing map[string]bool            // configured roots not yet watched
	remote  map[string]string          // roots refused: not a local filesystem
	full    bool
	// overflowAt keeps a queue-overflow warning visible for a minute.
	overflowAt time.Time
	overflows  uint64
	rescans    uint64
	indexFull  bool

	// Owned by the Run goroutine.
	moves     map[uint32]pendingMove
	modified  map[string]pendingMod
	index     map[string]fileState
	rescanDue bool
	lastRetry time.Time
}

type pendingMove struct {
	path   string
	report bool // the old path is watched
	isDir  bool
	at     time.Time
}

type pendingMod struct{ first, last time.Time }

type fileState struct {
	size    int64
	mtimeNs int64
	ino     uint64
	mode    fs.FileMode
}

func stateOf(fi fs.FileInfo) fileState {
	return fileState{size: fi.Size(), mtimeNs: fi.ModTime().UnixNano(), ino: inodeOf(fi), mode: fi.Mode()}
}

// NewFIMSensor validates paths: they must be absolute and clean.
func NewFIMSensor(sink Sink, moduleName string, cfg FIMConfig) (*FIMSensor, error) {
	for _, p := range cfg.Paths {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return nil, fmt.Errorf("fim path %q must be absolute and clean", p)
		}
	}
	if cfg.MaxWatches <= 0 {
		cfg.MaxWatches = 8192
	}
	if cfg.MaxIndexed <= 0 {
		cfg.MaxIndexed = 100000
	}
	if cfg.MaxHashBytes <= 0 {
		cfg.MaxHashBytes = 64 << 20
	}
	if cfg.RetryInterval <= 0 {
		cfg.RetryInterval = 30 * time.Second
	}
	if cfg.ModifyQuiet <= 0 {
		cfg.ModifyQuiet = 2 * time.Second
	}
	if cfg.ModifyMax <= 0 {
		cfg.ModifyMax = time.Minute
	}
	return &FIMSensor{
		cfg: cfg, em: newEmitter(sink, moduleName), hashes: newHashCache(cfg.MaxHashBytes),
		byWD: map[int32]string{}, byDir: map[string]int32{}, only: map[string]map[string]bool{},
		recurse: map[string]bool{}, missing: map[string]bool{}, remote: map[string]string{},
		moves: map[uint32]pendingMove{}, modified: map[string]pendingMod{}, index: map[string]fileState{},
	}, nil
}

// Health reports the sensor's state.
func (s *FIMSensor) Health() module.Health { return s.st.get() }

// Watches returns the number of active inotify watches.
func (s *FIMSensor) Watches() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.byWD)
}

// Rescans is the number of overflow rescans completed.
func (s *FIMSensor) Rescans() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rescans
}

// Run blocks until ctx is cancelled.
func (s *FIMSensor) Run(ctx context.Context) error {
	if len(s.cfg.Paths) == 0 {
		s.st.set(module.Disabled, "no fim paths configured")
		<-ctx.Done()
		return nil
	}
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		s.st.set(module.Failed, "inotify_init1: "+err.Error())
		return err
	}
	f := os.NewFile(uintptr(fd), "inotify")
	s.mu.Lock()
	s.fd, s.f = fd, f
	s.mu.Unlock()
	stop := context.AfterFunc(ctx, func() { f.Close() })
	defer stop()
	for _, p := range s.cfg.Paths {
		s.addRoot(p)
	}
	s.reindex(false)
	s.lastRetry = time.Now()
	s.updateHealth()

	buf := make([]byte, 64<<10)
	for {
		_ = f.SetReadDeadline(time.Now().Add(tick))
		n, err := f.Read(buf)
		switch {
		case err == nil:
			s.handle(buf[:n])
		case errors.Is(err, os.ErrDeadlineExceeded):
		case ctx.Err() != nil || errors.Is(err, os.ErrClosed):
			return nil
		default:
			s.st.set(module.Failed, "inotify read: "+err.Error())
			return err
		}
		s.periodic(time.Now())
	}
}

// periodic flushes what waited long enough, retries missing roots and runs
// a pending overflow rescan.
func (s *FIMSensor) periodic(now time.Time) {
	s.flush(now, false)
	if now.Sub(s.lastRetry) >= s.cfg.RetryInterval {
		s.lastRetry = now
		s.retryMissing()
	}
	if s.rescanDue {
		if s.em.allow() {
			s.rescanDue = false
			s.reindex(true)
		}
	}
	s.updateHealth()
}

// flush reports moves whose other half never came and modifications that
// went quiet. all flushes everything (before a rescan).
func (s *FIMSensor) flush(now time.Time, all bool) {
	var cookies []uint32
	for c, m := range s.moves {
		if all || now.Sub(m.at) >= moveWait {
			cookies = append(cookies, c)
		}
	}
	sort.Slice(cookies, func(i, j int) bool { return s.moves[cookies[i]].at.Before(s.moves[cookies[j]].at) })
	for _, c := range cookies {
		m := s.moves[c]
		delete(s.moves, c)
		if m.isDir {
			s.dropTree(m.path)
		}
		s.forget(m.path, m.isDir)
		if m.report {
			s.report(m.path, "", "moved_away", syscall.IN_MOVED_FROM)
		}
	}
	var paths []string
	for p, m := range s.modified {
		if all || now.Sub(m.last) >= s.cfg.ModifyQuiet || now.Sub(m.first) >= s.cfg.ModifyMax {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	for _, p := range paths {
		delete(s.modified, p)
		s.report(p, "", "modified", syscall.IN_MODIFY)
	}
}

func (s *FIMSensor) updateHealth() {
	s.mu.Lock()
	missing, full, n := len(s.missing), s.full, len(s.byWD)
	overflow := !s.overflowAt.IsZero() && time.Since(s.overflowAt) < time.Minute
	overflows, indexFull := s.overflows, s.indexFull
	var remote []string
	for p, t := range s.remote {
		remote = append(remote, p+" ("+t+")")
	}
	s.mu.Unlock()
	sort.Strings(remote)
	switch {
	case len(remote) > 0:
		s.st.set(module.Degraded, "not on a local filesystem, not monitored: "+strings.Join(remote, ", "))
	case overflow:
		s.st.set(module.Degraded, fmt.Sprintf("inotify queue overflowed (%d times); rescanned watched directories, changes undone in the gap are missed", overflows))
	case full:
		s.st.set(module.Degraded, fmt.Sprintf("watch limit reached (%d); some directories are not monitored", n))
	case missing > 0:
		s.st.set(module.Degraded, fmt.Sprintf("%d configured path(s) do not exist yet; retrying", missing))
	case indexFull:
		s.st.set(module.Degraded, fmt.Sprintf("inotify, %d watches; more than %d files, an overflow rescan cannot see changes to the rest", n, s.cfg.MaxIndexed))
	default:
		s.st.set(module.Healthy, fmt.Sprintf("inotify, %d watches", n))
	}
}

func (s *FIMSensor) retryMissing() {
	s.mu.Lock()
	var roots []string
	for p := range s.missing {
		roots = append(roots, p)
	}
	s.mu.Unlock()
	sort.Strings(roots)
	for _, p := range roots {
		s.addRoot(p)
		s.mu.Lock()
		found := !s.missing[p]
		s.mu.Unlock()
		if found {
			s.indexPath(p)
		}
	}
}

func (s *FIMSensor) addRoot(p string) {
	fi, err := os.Stat(p)
	if err != nil {
		s.mu.Lock()
		s.missing[p] = true
		s.mu.Unlock()
		return
	}
	s.mu.Lock()
	delete(s.missing, p)
	s.mu.Unlock()
	// A root on a network or FUSE filesystem is refused: inotify sees only
	// this host's changes there, and the agent (root) would read and hash
	// files a remote server controls, or hang on a dead mount.
	check := p
	if !fi.IsDir() {
		check = filepath.Dir(p)
	}
	if local, fsType := localFS(check); !local {
		s.mu.Lock()
		s.remote[p] = fsType
		s.mu.Unlock()
		return
	}
	if !fi.IsDir() {
		dir, name := filepath.Dir(p), filepath.Base(p)
		s.mu.Lock()
		if names, watched := s.only[dir]; !watched || names != nil {
			if names == nil {
				names = map[string]bool{}
			}
			names[name] = true
			s.only[dir] = names
		}
		s.mu.Unlock()
		s.addWatch(dir)
		return
	}
	s.mu.Lock()
	s.only[p] = nil
	if s.cfg.Recursive {
		s.recurse[p] = true
	}
	s.mu.Unlock()
	s.addTree(p)
}

func (s *FIMSensor) addTree(root string) {
	if !s.cfg.Recursive {
		s.addWatch(root)
		return
	}
	rootDev := devOf(root)
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		// Do not descend into a network or FUSE mount below a local root.
		if dev := devOf(path); dev != rootDev {
			if local, _ := localFS(path); !local {
				return filepath.SkipDir
			}
		}
		if !s.addWatch(path) {
			return filepath.SkipAll
		}
		s.mu.Lock()
		s.recurse[path] = true
		if path != root {
			s.only[path] = nil
		}
		s.mu.Unlock()
		return nil
	})
}

// addWatch returns false when the watch budget is exhausted.
func (s *FIMSensor) addWatch(dir string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.byDir[dir]; ok {
		return true
	}
	if len(s.byWD) >= s.cfg.MaxWatches {
		s.full = true
		return false
	}
	wd, err := syscall.InotifyAddWatch(s.fd, dir, fimMask)
	if err != nil {
		if errors.Is(err, syscall.ENOSPC) {
			s.full = true
			return false
		}
		return true // unreadable or vanished directory; skip it
	}
	if old, ok := s.byWD[int32(wd)]; ok && old != dir {
		// The same inode under a new name (a rename we did not see): move
		// the bookkeeping.
		delete(s.byDir, old)
	}
	s.byWD[int32(wd)] = dir
	s.byDir[dir] = int32(wd)
	return true
}

// isRoot reports whether dir is a configured root or the parent of a
// configured file.
func (s *FIMSensor) isRoot(dir string) bool {
	for _, root := range s.cfg.Paths {
		if root == dir || filepath.Dir(root) == dir {
			return true
		}
	}
	return false
}

// under reports whether p is dir or inside it.
func under(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, dir+"/")
}

// dropTree removes the watches of dir and everything below it (moved out
// of the watched set). Inotify would otherwise keep reporting their events
// under the old names.
func (s *FIMSensor) dropTree(dir string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for d, wd := range s.byDir {
		if under(d, dir) {
			_, _ = syscall.InotifyRmWatch(s.fd, uint32(wd))
			delete(s.byDir, d)
			delete(s.byWD, wd)
			delete(s.only, d)
			delete(s.recurse, d)
		}
	}
	if s.full && len(s.byWD) < s.cfg.MaxWatches {
		s.full = false
	}
}

// renameTree moves the bookkeeping of a directory renamed inside the
// watched set: watches follow inodes, so only our names change.
func (s *FIMSensor) renameTree(oldDir, newDir string) {
	s.mu.Lock()
	for d, wd := range s.byDir {
		if under(d, oldDir) {
			nd := newDir + d[len(oldDir):]
			delete(s.byDir, d)
			s.byDir[nd] = wd
			s.byWD[wd] = nd
			if v, ok := s.only[d]; ok {
				delete(s.only, d)
				s.only[nd] = v
			}
			if s.recurse[d] {
				delete(s.recurse, d)
				s.recurse[nd] = true
			}
		}
	}
	s.mu.Unlock()
	for p, st := range s.index {
		if under(p, oldDir) {
			delete(s.index, p)
			s.index[newDir+p[len(oldDir):]] = st
		}
	}
}

// forget drops index entries for p (and below it for a directory).
func (s *FIMSensor) forget(p string, isDir bool) {
	delete(s.index, p)
	delete(s.modified, p)
	if isDir {
		for q := range s.index {
			if under(q, p) {
				delete(s.index, q)
			}
		}
	}
}

// watchedName reports whether name in dir is within the configured set.
func (s *FIMSensor) watchedName(dir, name string) (watched, recursive bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	names, ok := s.only[dir]
	if _, w := s.byDir[dir]; !w {
		return false, false
	}
	return !ok || names == nil || names[name], s.recurse[dir]
}

func (s *FIMSensor) handle(b []byte) {
	ne := binary.NativeEndian
	for len(b) >= syscall.SizeofInotifyEvent {
		wd := int32(ne.Uint32(b[0:]))
		mask := ne.Uint32(b[4:])
		cookie := ne.Uint32(b[8:])
		l := int(ne.Uint32(b[12:]))
		end := syscall.SizeofInotifyEvent + l
		if end > len(b) {
			return
		}
		name := string(trimNUL(b[syscall.SizeofInotifyEvent:end]))
		b = b[end:]
		if mask&syscall.IN_Q_OVERFLOW != 0 {
			s.mu.Lock()
			s.overflowAt = time.Now()
			s.overflows++
			s.mu.Unlock()
			// Unpaired moves can no longer be trusted; the rescan finds
			// what changed.
			clear(s.moves)
			s.rescanDue = true
			continue
		}
		s.mu.Lock()
		dir, ok := s.byWD[wd]
		if mask&syscall.IN_IGNORED != 0 && ok {
			delete(s.byWD, wd)
			if s.byDir[dir] == wd {
				delete(s.byDir, dir)
			}
			for _, root := range s.cfg.Paths {
				if root == dir || filepath.Dir(root) == dir {
					s.missing[root] = true
				}
			}
		}
		s.mu.Unlock()
		if !ok || mask&syscall.IN_IGNORED != 0 {
			continue
		}
		if mask&(syscall.IN_DELETE_SELF|syscall.IN_MOVE_SELF) != 0 {
			// Below a root, the parent's IN_DELETE / IN_MOVED_* already
			// describes this; only a root's own removal needs reporting.
			if s.isRoot(dir) {
				if mask&syscall.IN_MOVE_SELF != 0 {
					// The watch follows the inode to wherever it went:
					// drop it and wait for the path to come back.
					s.dropTree(dir)
					s.mu.Lock()
					for _, root := range s.cfg.Paths {
						if under(root, dir) || filepath.Dir(root) == dir {
							s.missing[root] = true
						}
					}
					s.mu.Unlock()
				}
				s.forget(dir, true)
				s.report(dir, "", "watched_directory_removed", mask)
			}
			continue
		}
		if name == "" {
			continue
		}
		path := filepath.Join(dir, name)
		watched, recursive := s.watchedName(dir, name)
		isDir := mask&syscall.IN_ISDIR != 0
		switch {
		case mask&syscall.IN_MOVED_FROM != 0:
			// Remember even names we do not report: a file written under
			// a temporary name and renamed over a watched file is a
			// rename from that name.
			if len(s.moves) >= 1024 {
				s.flush(time.Now(), true)
			}
			s.moves[cookie] = pendingMove{path: path, report: watched, isDir: isDir, at: time.Now()}
			continue
		case mask&syscall.IN_MOVED_TO != 0:
			old, paired := s.moves[cookie]
			delete(s.moves, cookie)
			if paired && isDir {
				s.renameTree(old.path, path)
			}
			if paired && !isDir {
				if st, ok := s.index[old.path]; ok {
					delete(s.index, old.path)
					s.index[path] = st
				}
				delete(s.modified, old.path)
			}
			if isDir && recursive {
				s.addTree(path)
				if !paired {
					s.indexPath(path)
				}
			}
			switch {
			case paired && (watched || old.report):
				s.report(path, old.path, "renamed", mask)
			case !paired && watched:
				s.report(path, "", "moved_in", mask)
			}
			continue
		}
		if !watched {
			continue
		}
		switch {
		case mask&syscall.IN_CREATE != 0:
			if isDir && recursive {
				s.mu.Lock()
				s.only[path] = nil
				s.mu.Unlock()
				s.addTree(path)
				// Files created before the watch was in place.
				s.indexNew(path)
			}
			s.report(path, "", "created", mask)
		case mask&syscall.IN_CLOSE_WRITE != 0:
			delete(s.modified, path)
			s.report(path, "", "modified", mask)
		case mask&syscall.IN_MODIFY != 0:
			if isDir {
				continue
			}
			m, ok := s.modified[path]
			now := time.Now()
			if !ok {
				if len(s.modified) >= 4096 {
					continue // the overflow of a modify storm: CLOSE_WRITE or a rescan still sees it
				}
				m.first = now
			}
			m.last = now
			s.modified[path] = m
		case mask&syscall.IN_ATTRIB != 0:
			s.report(path, "", "attributes_changed", mask)
		case mask&syscall.IN_DELETE != 0:
			s.forget(path, isDir)
			s.report(path, "", "deleted", mask)
		}
	}
}

func trimNUL(b []byte) []byte {
	for i, c := range b {
		if c == 0 {
			return b[:i]
		}
	}
	return b
}

// indexNew reports the files found in a directory that was just created or
// moved in: they may have appeared before its watch was added.
func (s *FIMSensor) indexNew(dir string) {
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == dir {
			return nil
		}
		if d.IsDir() {
			if !s.cfg.Recursive {
				return filepath.SkipDir
			}
			s.report(p, "", "created", syscall.IN_CREATE|syscall.IN_ISDIR)
			return nil
		}
		if _, known := s.index[p]; !known {
			s.report(p, "", "created", syscall.IN_CREATE)
		}
		return nil
	})
}

// indexPath records the files under p without reporting them.
func (s *FIMSensor) indexPath(p string) {
	cur := map[string]fileState{}
	s.scanInto(cur)
	for q, st := range cur {
		if under(q, p) {
			if len(s.index) < s.cfg.MaxIndexed {
				s.index[q] = st
			}
		}
	}
}

// scanInto lists every watched file (not directories) into out.
func (s *FIMSensor) scanInto(out map[string]fileState) (capped bool) {
	s.mu.Lock()
	dirs := make([]string, 0, len(s.byDir))
	for d := range s.byDir {
		dirs = append(dirs, d)
	}
	only := make(map[string]map[string]bool, len(s.only))
	for d, n := range s.only {
		only[d] = n
	}
	s.mu.Unlock()
	sort.Strings(dirs)
	for _, d := range dirs {
		ents, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		names := only[d]
		for _, e := range ents {
			if e.IsDir() || (names != nil && !names[e.Name()]) {
				continue
			}
			fi, err := e.Info()
			if err != nil {
				continue
			}
			if len(out) >= s.cfg.MaxIndexed {
				return true
			}
			out[filepath.Join(d, e.Name())] = stateOf(fi)
		}
	}
	return false
}

// reindex rebuilds the index. With report (after a queue overflow) it first
// re-adds watches for directories created in the gap, then reports what
// differs from the old index.
func (s *FIMSensor) reindex(report bool) {
	if report {
		s.flush(time.Now(), true)
		for _, p := range s.cfg.Paths {
			s.addRoot(p)
		}
	}
	cur := map[string]fileState{}
	capped := s.scanInto(cur)
	s.mu.Lock()
	s.indexFull = capped
	s.mu.Unlock()
	if report {
		var created, changed, gone []string
		for p, st := range cur {
			old, ok := s.index[p]
			switch {
			case !ok:
				created = append(created, p)
			case old != st:
				changed = append(changed, p)
			}
		}
		if !capped {
			for p := range s.index {
				if _, ok := cur[p]; !ok {
					gone = append(gone, p)
				}
			}
		}
		sort.Strings(created)
		sort.Strings(changed)
		sort.Strings(gone)
		for _, p := range created {
			s.reportRescan(p, "created")
		}
		for _, p := range changed {
			s.reportRescan(p, "modified")
		}
		for _, p := range gone {
			s.reportRescan(p, "deleted")
		}
		s.mu.Lock()
		s.rescans++
		s.mu.Unlock()
	}
	s.index = cur
}

func (s *FIMSensor) reportRescan(p, action string) {
	s.emitFile(p, "", action, 0, "rescan")
}

func (s *FIMSensor) report(path, oldPath, action string, mask uint32) {
	s.emitFile(path, oldPath, action, mask, "inotify")
}

func (s *FIMSensor) emitFile(path, oldPath, action string, mask uint32, source string) {
	t, sev := events.FIMChange, events.SevLow
	if s.cfg.FileEvents {
		t, sev = fileEventType(action), events.SevInfo
	}
	ev := s.em.base(t, sev)
	f := &events.File{Path: path, OldPath: oldPath}
	raw := map[string]interface{}{"sensor": "inotify", "action": action}
	if source == "rescan" {
		raw["trigger"] = "overflow_rescan"
	} else {
		raw["mask"] = "0x" + strconv.FormatUint(uint64(mask), 16)
	}
	switch action {
	case "created", "modified", "renamed", "attributes_changed", "moved_in":
		if fi, err := os.Lstat(path); err == nil {
			f.Size = fi.Size()
			raw["mode"] = fi.Mode().String()
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				raw["uid"], raw["gid"] = int64(st.Uid), int64(st.Gid)
			}
			if !fi.IsDir() && len(s.index) < s.cfg.MaxIndexed {
				s.index[path] = stateOf(fi)
			}
			if fi.Mode().IsRegular() && action != "attributes_changed" {
				if s.em.allow() {
					if sum, err := s.hashes.HashFileNoFollow(path); err == nil {
						f.SHA256 = sum
					} else {
						raw["hash_skipped"] = err.Error()
					}
				} else {
					raw["hash_skipped"] = "over budget"
				}
			}
		}
	default:
		delete(s.index, path)
	}
	ev.File = f
	ev.Raw = raw
	s.em.emit(ev)
}
