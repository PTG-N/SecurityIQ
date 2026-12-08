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
	"strconv"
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
	// MaxHashBytes skips hashing larger files. Default 64 MiB.
	MaxHashBytes int64
	// RetryInterval re-adds roots that did not exist or were removed.
	// Default 30s.
	RetryInterval time.Duration
	// FileEvents emits file_create/file_modify/file_delete/file_rename
	// instead of fim_change, for when a separate baseline scanner owns
	// fim_change (the telemetry module's portable FIM).
	FileEvents bool
}

// fileEventType maps an inotify action to a typed file event.
func fileEventType(action string) events.Type {
	switch action {
	case "created":
		return events.FileCreate
	case "deleted", "moved_away", "watched_directory_removed":
		return events.FileDelete
	case "renamed":
		return events.FileRename
	default:
		return events.FileModify
	}
}

const fimMask = syscall.IN_CLOSE_WRITE | syscall.IN_CREATE | syscall.IN_DELETE |
	syscall.IN_MOVED_FROM | syscall.IN_MOVED_TO | syscall.IN_ATTRIB |
	syscall.IN_DELETE_SELF | syscall.IN_MOVE_SELF | syscall.IN_ONLYDIR

// FIMSensor reports changes under configured paths as fim_change events.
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
	moves   map[uint32]string          // cookie → old path
	full    bool
	// overflowAt keeps a queue-overflow warning visible for a minute.
	overflowAt time.Time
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
	if cfg.MaxHashBytes <= 0 {
		cfg.MaxHashBytes = 64 << 20
	}
	if cfg.RetryInterval <= 0 {
		cfg.RetryInterval = 30 * time.Second
	}
	return &FIMSensor{
		cfg: cfg, em: newEmitter(sink, moduleName), hashes: newHashCache(cfg.MaxHashBytes),
		byWD: map[int32]string{}, byDir: map[string]int32{}, only: map[string]map[string]bool{},
		recurse: map[string]bool{}, missing: map[string]bool{}, moves: map[uint32]string{},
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
	s.mu.Lock()
	s.fd = fd
	s.f = os.NewFile(uintptr(fd), "inotify")
	s.mu.Unlock()
	for _, p := range s.cfg.Paths {
		s.addRoot(p)
	}
	s.updateHealth()

	stop := make(chan struct{})
	go func() {
		t := time.NewTicker(s.cfg.RetryInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				s.f.Close()
				return
			case <-stop:
				return
			case <-t.C:
				s.retryMissing()
			}
		}
	}()
	defer close(stop)

	buf := make([]byte, 64<<10)
	for {
		n, err := s.f.Read(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, os.ErrClosed) {
				return nil
			}
			s.st.set(module.Failed, "inotify read: "+err.Error())
			return err
		}
		s.handle(buf[:n])
	}
}

func (s *FIMSensor) updateHealth() {
	s.mu.Lock()
	missing, full, n := len(s.missing), s.full, len(s.byWD)
	overflow := !s.overflowAt.IsZero() && time.Since(s.overflowAt) < time.Minute
	s.mu.Unlock()
	switch {
	case overflow:
		s.st.set(module.Degraded, "inotify queue overflowed; some file changes were lost")
	case full:
		s.st.set(module.Degraded, fmt.Sprintf("watch limit reached (%d); some directories are not monitored", n))
	case missing > 0:
		s.st.set(module.Degraded, fmt.Sprintf("%d configured path(s) do not exist yet; retrying", missing))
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
	for _, p := range roots {
		s.addRoot(p)
	}
	s.updateHealth()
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
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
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
	s.byWD[int32(wd)] = dir
	s.byDir[dir] = int32(wd)
	return true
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
			s.mu.Unlock()
			continue
		}
		s.mu.Lock()
		dir, ok := s.byWD[wd]
		if mask&syscall.IN_IGNORED != 0 && ok {
			delete(s.byWD, wd)
			delete(s.byDir, dir)
			for _, root := range s.cfg.Paths {
				if root == dir || filepath.Dir(root) == dir {
					s.missing[root] = true
				}
			}
		}
		names := s.only[dir]
		recursive := s.recurse[dir]
		s.mu.Unlock()
		if !ok || mask&syscall.IN_IGNORED != 0 {
			continue
		}
		if mask&(syscall.IN_DELETE_SELF|syscall.IN_MOVE_SELF) != 0 {
			s.report(dir, "", "watched_directory_removed", mask)
			continue
		}
		if name == "" || (names != nil && !names[name]) {
			continue
		}
		path := filepath.Join(dir, name)
		isDir := mask&syscall.IN_ISDIR != 0
		switch {
		case mask&syscall.IN_CREATE != 0:
			if isDir && recursive {
				s.mu.Lock()
				s.only[path] = nil
				s.mu.Unlock()
				s.addTree(path)
			}
			s.report(path, "", "created", mask)
		case mask&syscall.IN_CLOSE_WRITE != 0:
			s.report(path, "", "modified", mask)
		case mask&syscall.IN_ATTRIB != 0:
			s.report(path, "", "attributes_changed", mask)
		case mask&syscall.IN_DELETE != 0:
			s.report(path, "", "deleted", mask)
		case mask&syscall.IN_MOVED_FROM != 0:
			s.mu.Lock()
			if len(s.moves) > 256 {
				s.moves = map[uint32]string{}
			}
			s.moves[cookie] = path
			s.mu.Unlock()
			s.report(path, "", "moved_away", mask)
		case mask&syscall.IN_MOVED_TO != 0:
			s.mu.Lock()
			old := s.moves[cookie]
			delete(s.moves, cookie)
			s.mu.Unlock()
			if isDir && recursive {
				s.addTree(path)
			}
			s.report(path, old, "renamed", mask)
		}
	}
	s.updateHealth()
}

func trimNUL(b []byte) []byte {
	for i, c := range b {
		if c == 0 {
			return b[:i]
		}
	}
	return b
}

func (s *FIMSensor) report(path, oldPath, action string, mask uint32) {
	t, sev := events.FIMChange, events.SevLow
	if s.cfg.FileEvents {
		t, sev = fileEventType(action), events.SevInfo
	}
	ev := s.em.base(t, sev)
	f := &events.File{Path: path, OldPath: oldPath}
	raw := map[string]interface{}{"sensor": "inotify", "action": action, "mask": "0x" + strconv.FormatUint(uint64(mask), 16)}
	if action == "created" || action == "modified" || action == "renamed" || action == "attributes_changed" {
		if fi, err := os.Lstat(path); err == nil {
			f.Size = fi.Size()
			raw["mode"] = fi.Mode().String()
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				raw["uid"], raw["gid"] = int64(st.Uid), int64(st.Gid)
			}
			if fi.Mode().IsRegular() && action != "attributes_changed" {
				if s.em.allow() {
					if sum, err := s.hashes.HashFile(path); err == nil {
						f.SHA256 = sum
					} else {
						raw["hash_skipped"] = err.Error()
					}
				} else {
					raw["hash_skipped"] = "over budget"
				}
			}
		}
	}
	ev.File = f
	ev.Raw = raw
	s.em.emit(ev)
}
