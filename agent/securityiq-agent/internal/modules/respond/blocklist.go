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
	"sort"
	"strings"
	"sync"
	"time"
)

// BlockEntry is one blocked process name or hash. CommandID ties every
// enforcement kill back to the approved BLOCK command that created it.
// ExpiresAt (Unix seconds, 0 = never) comes from the command's optional
// expiresAt parameter: the entry lifts itself then (decision 1).
type BlockEntry struct {
	Value     string    `json:"value"`
	CommandID string    `json:"command_id"`
	AddedAt   time.Time `json:"added_at"`
	ExpiresAt int64     `json:"expires_at,omitempty"`
}

// expired reports whether the entry has lifted at now.
func (e BlockEntry) expired(now time.Time) bool {
	return e.ExpiresAt > 0 && now.Unix() >= e.ExpiresAt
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
	now  func() time.Time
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
// overwrite the evidence with an empty list). Expired entries are kept in
// memory until Expire removes them, so that their lifting is reported.
func loadBlockList(stateDir string, now func() time.Time) (*blockList, error) {
	if stateDir == "" {
		return nil, errors.New("no state directory")
	}
	if now == nil {
		now = time.Now
	}
	bl := &blockList{path: filepath.Join(stateDir, "blocklist.json"), now: now,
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

// AddResult says what Add did.
type AddResult int

const (
	// Added: a new entry was recorded.
	Added AddResult = iota
	// Unchanged: an identical live entry already existed (its command id is kept).
	Unchanged
	// Updated: a live entry existed with a different expiry; the new command
	// now owns the entry and its expiry.
	Updated
)

// Add records value with an optional expiry (Unix seconds, 0 = never). An
// entry that already expired is replaced as if new.
func (b *blockList) Add(kind blockKind, value, commandID string, expiresAt int64) (AddResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	key := normalize(kind, value)
	s := b.set(kind)
	now := b.now()
	old, had := s[key]
	result := Added
	if had && !old.expired(now) {
		if old.ExpiresAt == expiresAt {
			return Unchanged, nil
		}
		result = Updated
	}
	s[key] = BlockEntry{Value: key, CommandID: commandID, AddedAt: now.UTC(), ExpiresAt: expiresAt}
	if err := writeJSONAtomic(b.path, b.data); err != nil {
		if had {
			s[key] = old
		} else {
			delete(s, key)
		}
		return result, err
	}
	return result, nil
}

// Remove deletes value; removed is false if it was not present (or had
// already expired).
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
	return !old.expired(b.now()), nil
}

// Match looks value up. Expired entries never match, even before Expire
// has removed them.
func (b *blockList) Match(kind blockKind, value string) (BlockEntry, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	e, ok := b.set(kind)[normalize(kind, value)]
	if !ok || e.expired(b.now()) {
		return BlockEntry{}, false
	}
	return e, true
}

// Counts returns the number of live names and hashes.
func (b *blockList) Counts() (names, hashes int) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	now := b.now()
	for _, e := range b.data.Names {
		if !e.expired(now) {
			names++
		}
	}
	for _, e := range b.data.Hashes {
		if !e.expired(now) {
			hashes++
		}
	}
	return names, hashes
}

// LiftedEntry is an entry Expire removed.
type LiftedEntry struct {
	Kind  blockKind
	Entry BlockEntry
}

// Expire removes every entry whose expiry has passed and persists the list.
// It returns the removed entries only once they are off disk; on a write
// failure nothing is removed (Match already ignores them) and the caller
// retries later.
func (b *blockList) Expire() ([]LiftedEntry, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	var lifted []LiftedEntry
	for _, kind := range []blockKind{blockName, blockHash} {
		for k, e := range b.set(kind) {
			if e.expired(now) {
				e.Value = k
				lifted = append(lifted, LiftedEntry{Kind: kind, Entry: e})
			}
		}
	}
	if len(lifted) == 0 {
		return nil, nil
	}
	for _, l := range lifted {
		delete(b.set(l.Kind), l.Entry.Value)
	}
	if err := writeJSONAtomic(b.path, b.data); err != nil {
		for _, l := range lifted {
			b.set(l.Kind)[l.Entry.Value] = l.Entry
		}
		return nil, err
	}
	sort.Slice(lifted, func(i, j int) bool { return lifted[i].Entry.Value < lifted[j].Entry.Value })
	return lifted, nil
}

// NextExpiry returns the earliest future expiry, or zero if none.
func (b *blockList) NextExpiry() time.Time {
	b.mu.RLock()
	defer b.mu.RUnlock()
	var next int64
	for _, kind := range []blockKind{blockName, blockHash} {
		for _, e := range b.set(kind) {
			if e.ExpiresAt > 0 && (next == 0 || e.ExpiresAt < next) {
				next = e.ExpiresAt
			}
		}
	}
	if next == 0 {
		return time.Time{}
	}
	return time.Unix(next, 0)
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
