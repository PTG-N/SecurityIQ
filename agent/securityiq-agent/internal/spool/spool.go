// Package spool provides the durable offline queue.
//
// "Offline resilient" means a device that spends a week on a plane still
// reports every sweep when it reconnects. The spool is capped and FIFO-evicting:
// running a laptop out of disk is worse than losing the oldest posture snapshot.
package spool

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

type Spool struct {
	dir      string
	maxBytes int64
}

type Envelope struct {
	ID        string          `json:"id"`
	Kind      string          `json:"kind"`
	CreatedAt time.Time       `json:"created_at"`
	Attempts  int             `json:"attempts"`
	Payload   json.RawMessage `json:"payload"`
}

func New(stateDir string, maxBytes int64) (*Spool, error) {
	dir := filepath.Join(stateDir, "spool")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create spool dir: %w", err)
	}
	return &Spool{dir: dir, maxBytes: maxBytes}, nil
}

// Enqueue durably persists one payload. Write-then-rename gives atomicity, so
// a crash mid-write never leaves a half-parsed envelope in the queue.
func (s *Spool) Enqueue(kind string, payload interface{}) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	env := Envelope{
		ID:        fmt.Sprintf("%d-%s", time.Now().UTC().UnixNano(), kind),
		Kind:      kind,
		CreatedAt: time.Now().UTC(),
		Payload:   raw,
	}
	body, err := json.Marshal(env)
	if err != nil {
		return err
	}
	tmp := filepath.Join(s.dir, "."+env.ID+".tmp")
	final := filepath.Join(s.dir, env.ID+".json")
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, final); err != nil {
		return err
	}
	return s.enforceCap()
}

// Peek returns up to n oldest envelopes without removing them.
func (s *Spool) Peek(n int) ([]Envelope, []string, error) {
	files, err := s.sortedFiles()
	if err != nil {
		return nil, nil, err
	}
	envelopes := []Envelope{}
	paths := []string{}
	for _, f := range files {
		if len(envelopes) >= n {
			break
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var env Envelope
		if err := json.Unmarshal(raw, &env); err != nil {
			// A corrupt envelope is dropped rather than blocking the queue head.
			_ = os.Remove(f)
			continue
		}
		envelopes = append(envelopes, env)
		paths = append(paths, f)
	}
	return envelopes, paths, nil
}

// Ack removes envelopes the server has durably accepted.
func (s *Spool) Ack(paths []string) {
	for _, p := range paths {
		_ = os.Remove(p)
	}
}

func (s *Spool) Depth() int {
	files, _ := s.sortedFiles()
	return len(files)
}

func (s *Spool) sortedFiles() ([]string, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	files := []string{}
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		files = append(files, filepath.Join(s.dir, e.Name()))
	}
	sort.Strings(files) // names are nanosecond-prefixed, so this is chronological
	return files, nil
}

// enforceCap evicts the oldest envelopes once the spool exceeds its budget.
func (s *Spool) enforceCap() error {
	files, err := s.sortedFiles()
	if err != nil {
		return err
	}
	var total int64
	sizes := make([]int64, len(files))
	for i, f := range files {
		if info, err := os.Stat(f); err == nil {
			sizes[i] = info.Size()
			total += info.Size()
		}
	}
	for i := 0; total > s.maxBytes && i < len(files); i++ {
		_ = os.Remove(files[i])
		total -= sizes[i]
	}
	return nil
}
