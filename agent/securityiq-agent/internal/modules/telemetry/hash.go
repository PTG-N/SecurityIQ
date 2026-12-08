package telemetry

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"sync"
	"time"
)

// HashCache hashes files by SHA-256 and remembers the result per path, size
// and modification time, so a binary launched a thousand times is read once.
// Sensors use it to fill process_sha256. Safe for concurrent use.
type HashCache struct {
	mu      sync.Mutex
	max     int
	maxSize int64
	entries map[string]hashEntry
}

type hashEntry struct {
	size  int64
	mtime time.Time
	sum   string
}

// NewHashCache keeps up to entries results and refuses files larger than
// maxBytes.
func NewHashCache(entries int, maxBytes int64) *HashCache {
	return &HashCache{max: entries, maxSize: maxBytes, entries: map[string]hashEntry{}}
}

// ErrTooLarge is returned for files over the cache's size limit.
var ErrTooLarge = errors.New("file larger than hash limit")

// Sum returns the lowercase hex SHA-256 of the file at path.
func (h *HashCache) Sum(path string) (string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", errors.New("not a regular file")
	}
	if h.maxSize > 0 && st.Size() > h.maxSize {
		return "", ErrTooLarge
	}
	h.mu.Lock()
	if e, ok := h.entries[path]; ok && e.size == st.Size() && e.mtime.Equal(st.ModTime()) {
		h.mu.Unlock()
		return e.sum, nil
	}
	h.mu.Unlock()
	sum, err := SHA256File(path, h.maxSize)
	if err != nil {
		return "", err
	}
	h.mu.Lock()
	if len(h.entries) >= h.max {
		// Cheap eviction: drop everything. Process images repeat heavily,
		// so the cache refills with the hot set within seconds.
		h.entries = map[string]hashEntry{}
	}
	h.entries[path] = hashEntry{size: st.Size(), mtime: st.ModTime(), sum: sum}
	h.mu.Unlock()
	return sum, nil
}

// SHA256File hashes a file, reading at most maxBytes (0 = no limit).
func SHA256File(path string, maxBytes int64) (string, error) {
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
		return "", ErrTooLarge
	}
	return hex.EncodeToString(hs.Sum(nil)), nil
}
