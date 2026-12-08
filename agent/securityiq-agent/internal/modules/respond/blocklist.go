package respond

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// BlockEntry is one blocked process name or hash. CommandID ties every
// enforcement kill back to the approved BLOCK command that created it.
type BlockEntry struct {
	Value     string    `json:"value"`
	CommandID string    `json:"command_id"`
	AddedAt   time.Time `json:"added_at"`
}

type blockKind int

const (
	blockName blockKind = iota
	blockHash
)

// blockList is persisted to <StateDir>/blocklist.json after every change.
// Process names are stored and matched lower case on every OS.
type blockList struct {
	path string
	mu   sync.RWMutex
	data blockData
}

type blockData struct {
	Version int                   `json:"version"`
	Names   map[string]BlockEntry `json:"process_names"`
	Hashes  map[string]BlockEntry `json:"hashes"`
}

// loadBlockList reads the list. A missing file is an empty list; a corrupt
// file is an error (the caller refuses block-list commands rather than
// overwrite the evidence with an empty list).
func loadBlockList(stateDir string) (*blockList, error) {
	if stateDir == "" {
		return nil, errors.New("no state directory")
	}
	bl := &blockList{path: filepath.Join(stateDir, "blocklist.json"),
		data: blockData{Version: 1, Names: map[string]BlockEntry{}, Hashes: map[string]BlockEntry{}}}
	b, err := os.ReadFile(bl.path)
	if errors.Is(err, os.ErrNotExist) {
		return bl, nil
	}
	if err != nil {
		return nil, err
	}
	var d blockData
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, fmt.Errorf("block list %s is corrupt: %w", bl.path, err)
	}
	if d.Names == nil {
		d.Names = map[string]BlockEntry{}
	}
	if d.Hashes == nil {
		d.Hashes = map[string]BlockEntry{}
	}
	d.Version = 1
	bl.data = d
	return bl, nil
}

func normalize(kind blockKind, v string) string {
	v = strings.TrimSpace(v)
	if kind == blockName {
		return strings.ToLower(v)
	}
	return v
}

func (b *blockList) set(kind blockKind) map[string]BlockEntry {
	if kind == blockName {
		return b.data.Names
	}
	return b.data.Hashes
}

// Add records value; added is false if it was already present (the original
// entry and its command id are kept).
func (b *blockList) Add(kind blockKind, value, commandID string) (added bool, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	key := normalize(kind, value)
	s := b.set(kind)
	if _, ok := s[key]; ok {
		return false, nil
	}
	s[key] = BlockEntry{Value: key, CommandID: commandID, AddedAt: time.Now().UTC()}
	if err := writeJSONAtomic(b.path, b.data); err != nil {
		delete(s, key)
		return false, err
	}
	return true, nil
}

// Remove deletes value; removed is false if it was not present.
func (b *blockList) Remove(kind blockKind, value string) (removed bool, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	key := normalize(kind, value)
	s := b.set(kind)
	old, ok := s[key]
	if !ok {
		return false, nil
	}
	delete(s, key)
	if err := writeJSONAtomic(b.path, b.data); err != nil {
		s[key] = old
		return false, err
	}
	return true, nil
}

// Match looks value up.
func (b *blockList) Match(kind blockKind, value string) (BlockEntry, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	e, ok := b.set(kind)[normalize(kind, value)]
	return e, ok
}

// Counts returns the number of names and hashes.
func (b *blockList) Counts() (names, hashes int) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.data.Names), len(b.data.Hashes)
}

// hashCache remembers image hashes per path, size and mtime.
type hashCache struct {
	mu      sync.Mutex
	entries map[string]hashEntry
}

type hashEntry struct {
	size  int64
	mtime time.Time
	sum   string
}

const hashCacheMax = 4096

func (h *hashCache) sum(path string, maxBytes int64) (string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", errors.New("not a regular file")
	}
	if maxBytes > 0 && st.Size() > maxBytes {
		return "", fmt.Errorf("image is %d bytes, over the %d hash limit", st.Size(), maxBytes)
	}
	h.mu.Lock()
	if h.entries == nil {
		h.entries = map[string]hashEntry{}
	}
	if e, ok := h.entries[path]; ok && e.size == st.Size() && e.mtime.Equal(st.ModTime()) {
		h.mu.Unlock()
		return e.sum, nil
	}
	h.mu.Unlock()
	s, err := sha256File(path, maxBytes)
	if err != nil {
		return "", err
	}
	h.mu.Lock()
	if len(h.entries) >= hashCacheMax {
		h.entries = map[string]hashEntry{}
	}
	h.entries[path] = hashEntry{st.Size(), st.ModTime(), s}
	h.mu.Unlock()
	return s, nil
}

// sha256File hashes a file, reading at most maxBytes (0 = no limit).
func sha256File(path string, maxBytes int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	hs := sha256.New()
	var r io.Reader = f
	if maxBytes > 0 {
		r = io.LimitReader(f, maxBytes+1)
	}
	n, err := io.Copy(hs, r)
	if err != nil {
		return "", err
	}
	if maxBytes > 0 && n > maxBytes {
		return "", errors.New("file larger than hash limit")
	}
	return hex.EncodeToString(hs.Sum(nil)), nil
}
