package agentrt

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ReplayStore remembers command ids that were executed, durably, so that a
// command delivered twice (the session is at-least-once) or replayed by an
// attacker after a restart runs at most once.
//
// Ids are kept for Retention, which must exceed the longest command lifetime
// (15 minutes) by a wide margin; after that the command's own expiry rejects it.
type ReplayStore struct {
	path      string
	Retention time.Duration
	now       func() time.Time

	mu   sync.Mutex
	seen map[string]time.Time
	f    *os.File
}

// OpenReplayStore loads or creates the store in dir.
func OpenReplayStore(dir string) (*ReplayStore, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	r := &ReplayStore{
		path:      filepath.Join(dir, "executed-commands.log"),
		Retention: 7 * 24 * time.Hour,
		now:       time.Now,
		seen:      map[string]time.Time{},
	}
	if err := r.load(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *ReplayStore) load() error {
	f, err := os.Open(r.path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	cutoff := r.now().Add(-r.Retention)
	if f != nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			parts := strings.SplitN(sc.Text(), " ", 2)
			if len(parts) != 2 {
				continue // a torn final line from a crash mid-write
			}
			sec, err := strconv.ParseInt(parts[0], 10, 64)
			if err != nil {
				continue
			}
			if at := time.Unix(sec, 0); at.After(cutoff) {
				r.seen[parts[1]] = at
			}
		}
		f.Close()
	}
	// Compact: rewrite only live entries, atomically.
	tmp := r.path + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(out)
	for id, at := range r.seen {
		fmt.Fprintf(w, "%d %s\n", at.Unix(), id)
	}
	if err := w.Flush(); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	out.Close()
	if err := os.Rename(tmp, r.path); err != nil {
		return err
	}
	r.f, err = os.OpenFile(r.path, os.O_APPEND|os.O_WRONLY, 0o600)
	return err
}

// Seen reports whether id was already recorded, and records it if not. It is
// the command.Verifier.Seen hook. If the record cannot be written durably it
// reports true, so the command is refused rather than risking a double run.
func (r *ReplayStore) Seen(id string) bool {
	if strings.ContainsAny(id, " \n\r") {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.seen[id]; ok {
		return true
	}
	now := r.now()
	if _, err := fmt.Fprintf(r.f, "%d %s\n", now.Unix(), id); err != nil {
		return true
	}
	if err := r.f.Sync(); err != nil {
		return true
	}
	r.seen[id] = now
	return false
}

// Close releases the file handle.
func (r *ReplayStore) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		return nil
	}
	err := r.f.Close()
	r.f = nil
	return err
}
