package prevent

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// Scan cache: scheduled scans skip files that are unchanged since a clean
// scan with the same engine. A file is "unchanged" when its identity
// (device, inode or file index, size, mtime and ctime/change time) is the
// same. Only clean verdicts are cached; flagged, allow-listed, truncated
// and incomplete results are always rescanned.
//
// Keys and values are salted SHA-256 prefixes (the salt is random per cache
// file in the private state directory), so file names and metadata an
// attacker controls cannot be chosen to collide with a cached entry.
// Entries expire after MaxAge, and the whole cache is dropped when the
// engine fingerprint (signature set versions, allow-list, limits) changes.
// On-access scans never consult the cache: they run because the file was
// just written.

type fileID struct {
	dev, ino     uint64
	size         int64
	mtime, ctime int64
}

// CacheConfig bounds the cache.
type CacheConfig struct {
	MaxEntries int
	MaxAge     time.Duration
}

// DefaultCacheConfig fills zero fields.
var DefaultCacheConfig = CacheConfig{MaxEntries: 200000, MaxAge: 7 * 24 * time.Hour}

type cacheVal struct {
	id   uint64
	when int64 // unix seconds of the clean scan
}

// ScanCache is safe for concurrent use.
type ScanCache struct {
	mu    sync.Mutex
	fp    [32]byte
	salt  [16]byte
	m     map[uint64]cacheVal
	cfg   CacheConfig
	now   func() time.Time
	hits  int64
	dirty bool
}

// NewScanCache returns an empty cache for an engine fingerprint.
func NewScanCache(fp [32]byte, cfg CacheConfig) *ScanCache {
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = DefaultCacheConfig.MaxEntries
	}
	if cfg.MaxAge <= 0 {
		cfg.MaxAge = DefaultCacheConfig.MaxAge
	}
	c := &ScanCache{fp: fp, m: map[uint64]cacheVal{}, cfg: cfg, now: time.Now}
	_, _ = rand.Read(c.salt[:])
	return c
}

func (c *ScanCache) key(path string) uint64 {
	h := sha256.New()
	h.Write(c.salt[:])
	h.Write([]byte{'p'})
	h.Write([]byte(path))
	var s [32]byte
	return binary.LittleEndian.Uint64(h.Sum(s[:0]))
}

func (c *ScanCache) idHash(id fileID) uint64 {
	var b [16 + 8*6]byte
	copy(b[:16], c.salt[:])
	binary.LittleEndian.PutUint64(b[16:], id.dev)
	binary.LittleEndian.PutUint64(b[24:], id.ino)
	binary.LittleEndian.PutUint64(b[32:], uint64(id.size))
	binary.LittleEndian.PutUint64(b[40:], uint64(id.mtime))
	binary.LittleEndian.PutUint64(b[48:], uint64(id.ctime))
	b[56] = 'i'
	s := sha256.Sum256(b[:])
	return binary.LittleEndian.Uint64(s[:8])
}

// Hit reports whether path, with this identity, was clean when last scanned.
func (c *ScanCache) Hit(path string, id fileID) bool {
	if c == nil {
		return false
	}
	k, v := c.key(path), c.idHash(id)
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[k]
	if !ok || e.id != v {
		return false
	}
	if c.now().Unix()-e.when > int64(c.cfg.MaxAge/time.Second) {
		delete(c.m, k)
		c.dirty = true
		return false
	}
	c.hits++
	return true
}

// Put records a clean scan.
func (c *ScanCache) Put(path string, id fileID) {
	if c == nil {
		return
	}
	k, v := c.key(path), c.idHash(id)
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.m[k]; !exists && len(c.m) >= c.cfg.MaxEntries {
		c.evictLocked()
	}
	c.m[k] = cacheVal{id: v, when: c.now().Unix()}
	c.dirty = true
}

// evictLocked drops the oldest half of the entries.
func (c *ScanCache) evictLocked() {
	var sum int64
	for _, e := range c.m {
		sum += e.when
	}
	mean := sum / int64(len(c.m))
	for k, e := range c.m {
		if e.when <= mean {
			delete(c.m, k)
		}
	}
	for k := range c.m { // all the same age: drop arbitrary entries
		if len(c.m) < c.cfg.MaxEntries {
			break
		}
		delete(c.m, k)
	}
}

// Len is the number of entries.
func (c *ScanCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}

// Hits is the number of cache hits since the cache was loaded.
func (c *ScanCache) Hits() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits
}

// ---- persistence -------------------------------------------------------------

var cacheMagic = []byte("SIQSCANCACHE1\n")

// Save writes the cache atomically if it changed.
func (c *ScanCache) Save(path string) error {
	c.mu.Lock()
	if !c.dirty {
		c.mu.Unlock()
		return nil
	}
	var b bytes.Buffer
	b.Grow(len(cacheMagic) + 56 + 24*len(c.m))
	b.Write(cacheMagic)
	b.Write(c.fp[:])
	b.Write(c.salt[:])
	var n [8]byte
	binary.LittleEndian.PutUint64(n[:], uint64(len(c.m)))
	b.Write(n[:])
	var rec [24]byte
	for k, e := range c.m {
		binary.LittleEndian.PutUint64(rec[0:], k)
		binary.LittleEndian.PutUint64(rec[8:], e.id)
		binary.LittleEndian.PutUint64(rec[16:], uint64(e.when))
		b.Write(rec[:])
	}
	c.dirty = false
	c.mu.Unlock()
	return writeFileAtomic(path, b.Bytes())
}

// LoadScanCache reads a cache file. A missing, corrupt or foreign file, or
// one written for another engine fingerprint, yields an empty cache.
func LoadScanCache(path string, fp [32]byte, cfg CacheConfig) *ScanCache {
	c := NewScanCache(fp, cfg)
	f, err := os.Open(path)
	if err != nil {
		return c
	}
	defer f.Close()
	if err := c.read(bufio.NewReader(f)); err != nil {
		return NewScanCache(fp, cfg)
	}
	return c
}

func (c *ScanCache) read(r io.Reader) error {
	head := make([]byte, len(cacheMagic)+32+16+8)
	if _, err := io.ReadFull(r, head); err != nil {
		return err
	}
	if !bytes.Equal(head[:len(cacheMagic)], cacheMagic) {
		return errors.New("not a scan cache")
	}
	off := len(cacheMagic)
	if !bytes.Equal(head[off:off+32], c.fp[:]) {
		return errors.New("engine changed")
	}
	copy(c.salt[:], head[off+32:off+48])
	n := binary.LittleEndian.Uint64(head[off+48:])
	if n > uint64(c.cfg.MaxEntries) {
		return fmt.Errorf("cache holds %d entries, more than %d", n, c.cfg.MaxEntries)
	}
	var rec [24]byte
	for i := uint64(0); i < n; i++ {
		if _, err := io.ReadFull(r, rec[:]); err != nil {
			return err
		}
		c.m[binary.LittleEndian.Uint64(rec[0:])] = cacheVal{id: binary.LittleEndian.Uint64(rec[8:]),
			when: int64(binary.LittleEndian.Uint64(rec[16:]))}
	}
	return nil
}
