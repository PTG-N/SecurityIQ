package prevent

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Canary files are decoys placed in agent-owned hidden folders (one per
// fixed drive or volume, see canary_folders.go). Any change to one is a high-confidence signal (MITRE T1486).
// The manifest of placed canaries lives in the module's StateDir so that the
// agent knows, across restarts, which files are its own.

const (
	canaryManifestName = "canaries.json"
	canaryMarker       = "siq-canary-"
	canarySize         = 64 << 10
)

// CanaryAlert describes a tampered canary.
type CanaryAlert struct {
	Path      string  `json:"path"`
	Kind      string  `json:"kind"` // modified | deleted | renamed | replaced
	NewPath   string  `json:"new_path,omitempty"`
	OldSHA256 string  `json:"old_sha256"`
	NewSHA256 string  `json:"new_sha256,omitempty"`
	Entropy   float64 `json:"entropy,omitempty"` // bits per byte of the new content
}

type canaryRecord struct {
	Path    string    `json:"path"`
	Dir     string    `json:"dir"`
	SHA256  string    `json:"sha256"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"mod_time"`
	Tripped bool      `json:"tripped,omitempty"`
}

type canaryManifest struct {
	Version  int            `json:"version"`
	Canaries []canaryRecord `json:"canaries"`
}

// Canaries tracks the decoy files this agent placed.
type Canaries struct {
	mu    sync.Mutex
	state string
	recs  []canaryRecord
}

// LoadCanaries reads the manifest from stateDir (an empty set if none).
func LoadCanaries(stateDir string) (*Canaries, error) {
	if stateDir == "" {
		return nil, errors.New("canaries need a state directory")
	}
	c := &Canaries{state: filepath.Join(stateDir, canaryManifestName)}
	raw, err := os.ReadFile(c.state)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	var m canaryManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("canary manifest: %v", err)
	}
	// Drop any record outside a local path (written by an older agent
	// under a policy that named a share, SR-04): never probe it again.
	for _, r := range m.Canaries {
		if localAbs(r.Path) == nil {
			c.recs = append(c.recs, r)
		}
	}
	return c, nil
}

func (c *Canaries) save() error {
	return writeFileAtomic(c.state, mustJSON(canaryManifest{Version: 1, Canaries: c.recs}))
}

// Paths returns every tracked canary path.
func (c *Canaries) Paths() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, 0, len(c.recs))
	for _, r := range c.recs {
		out = append(out, r.Path)
	}
	return out
}

// IsCanary reports whether path is (or was renamed from) a tracked canary.
func (c *Canaries) IsCanary(path string) bool {
	if c == nil {
		return false
	}
	if strings.Contains(filepath.Base(path), canaryMarker) {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	clean := filepath.Clean(path)
	for _, r := range c.recs {
		if r.Path == clean {
			return true
		}
	}
	return false
}

// Dirs returns every directory that holds a tracked canary.
func (c *Canaries) Dirs() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	seen := map[string]bool{}
	var out []string
	for _, r := range c.recs {
		if !seen[r.Dir] {
			seen[r.Dir] = true
			out = append(out, r.Dir)
		}
	}
	return out
}

// Deploy ensures each directory holds two intact canaries: one sorting
// first and one sorting last, because encryptors usually walk in directory
// order. Directories that already hold an untripped canary are left alone.
// The module calls it only with agent-owned canary folders (decision 2,
// canary_folders.go); it never places canaries in users' own folders.
func (c *Canaries) Deploy(dirs []string) ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	have := map[string]int{}
	for _, r := range c.recs {
		if !r.Tripped {
			have[r.Dir]++
		}
	}
	var placed []string
	var errs []string
	changed := false
	for _, d := range dirs {
		d = filepath.Clean(d)
		if have[d] >= 2 {
			continue
		}
		fi, err := os.Stat(d)
		if err != nil || !fi.IsDir() {
			errs = append(errs, fmt.Sprintf("%s: not a directory", d))
			continue
		}
		for _, name := range canaryNames() {
			p := filepath.Join(d, name)
			rec, err := writeCanary(p)
			if err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", p, err))
				continue
			}
			rec.Dir = d
			c.recs = append(c.recs, rec)
			placed = append(placed, p)
			changed = true
		}
	}
	// Drop tripped records for directories that now hold fresh canaries.
	kept := c.recs[:0]
	for _, r := range c.recs {
		if r.Tripped && have[r.Dir] < 2 && containsDir(dirs, r.Dir) {
			changed = true
			continue
		}
		kept = append(kept, r)
	}
	c.recs = kept
	if changed {
		if err := c.save(); err != nil {
			errs = append(errs, "save manifest: "+err.Error())
		}
	}
	if len(errs) > 0 {
		return placed, errors.New(strings.Join(errs, "; "))
	}
	return placed, nil
}

func containsDir(dirs []string, d string) bool {
	for _, x := range dirs {
		if filepath.Clean(x) == d {
			return true
		}
	}
	return false
}

// Retire removes canaries in directories no longer configured. A file is
// only deleted if it is still byte-for-byte the canary we wrote.
func (c *Canaries) Retire(keepDirs []string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	kept := c.recs[:0]
	changed := false
	for _, r := range c.recs {
		if containsDir(keepDirs, r.Dir) {
			kept = append(kept, r)
			continue
		}
		changed = true
		if sum, _, err := hashFile(r.Path, canarySize*4); err == nil && sum == r.SHA256 {
			_ = os.Remove(r.Path)
		}
	}
	c.recs = kept
	if !changed {
		if _, err := os.Stat(c.state); err == nil {
			return nil
		}
	}
	return c.save()
}

// canaryNames returns two names with independent random tags, so a renamed
// canary is never confused with its sibling.
func canaryNames() []string {
	tag := func() string {
		var b [4]byte
		_, _ = rand.Read(b[:])
		return hex.EncodeToString(b[:])
	}
	return []string{
		"!0000-" + canaryMarker + tag() + ".docx",
		"~zzzz-" + canaryMarker + tag() + ".xlsx",
	}
}

func writeCanary(p string) (canaryRecord, error) {
	body := make([]byte, 0, canarySize)
	body = append(body, "SecurityIQ canary file. It detects ransomware; please do not open, move or delete it.\n"...)
	rnd := make([]byte, canarySize/2)
	_, _ = rand.Read(rnd)
	enc := make([]byte, base64.StdEncoding.EncodedLen(len(rnd)))
	base64.StdEncoding.Encode(enc, rnd)
	body = append(body, enc...)
	if len(body) > canarySize {
		body = body[:canarySize]
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return canaryRecord{}, err
	}
	if _, err := f.Write(body); err != nil {
		f.Close()
		os.Remove(p)
		return canaryRecord{}, err
	}
	if err := f.Close(); err != nil {
		return canaryRecord{}, err
	}
	fi, err := os.Stat(p)
	if err != nil {
		return canaryRecord{}, err
	}
	sum := sha256.Sum256(body)
	return canaryRecord{Path: p, SHA256: hex.EncodeToString(sum[:]), Size: fi.Size(), ModTime: fi.ModTime()}, nil
}

// Check inspects every untripped canary and returns alerts for those that
// changed. Each canary alerts once; Deploy re-arms the directory.
func (c *Canaries) Check() []CanaryAlert {
	c.mu.Lock()
	defer c.mu.Unlock()
	var alerts []CanaryAlert
	dirty := false
	for i := range c.recs {
		r := &c.recs[i]
		if r.Tripped {
			continue
		}
		a, changedMeta := checkOne(r)
		if a != nil {
			r.Tripped = true
			alerts = append(alerts, *a)
			dirty = true
		} else if changedMeta {
			dirty = true
		}
	}
	if dirty {
		_ = c.save()
	}
	return alerts
}

func checkOne(r *canaryRecord) (*CanaryAlert, bool) {
	fi, err := os.Lstat(r.Path)
	if errors.Is(err, os.ErrNotExist) {
		a := &CanaryAlert{Path: r.Path, Kind: "deleted", OldSHA256: r.SHA256}
		if np := findRenamed(r); np != "" {
			a.Kind, a.NewPath = "renamed", np
			if sum, ent, err := hashFile(np, canarySize*4); err == nil {
				a.NewSHA256, a.Entropy = sum, ent
			}
		}
		return a, false
	}
	if err != nil {
		return nil, false
	}
	if !fi.Mode().IsRegular() {
		return &CanaryAlert{Path: r.Path, Kind: "replaced", OldSHA256: r.SHA256}, false
	}
	if fi.Size() == r.Size && fi.ModTime().Equal(r.ModTime) {
		return nil, false
	}
	sum, ent, err := hashFile(r.Path, canarySize*4)
	if err != nil {
		return nil, false
	}
	if sum == r.SHA256 {
		r.ModTime = fi.ModTime() // touched but unchanged
		return nil, true
	}
	return &CanaryAlert{Path: r.Path, Kind: "modified", OldSHA256: r.SHA256, NewSHA256: sum, Entropy: ent}, false
}

// findRenamed looks for the canary under a new name in its directory, as
// encryptors commonly append an extension (report.docx -> report.docx.lock).
func findRenamed(r *canaryRecord) string {
	base := filepath.Base(r.Path)
	tag := base
	if i := strings.Index(base, canaryMarker); i >= 0 && i+len(canaryMarker)+8 <= len(base) {
		tag = base[i : i+len(canaryMarker)+8]
	}
	ents, err := os.ReadDir(r.Dir)
	if err != nil {
		return ""
	}
	for _, e := range ents {
		n := e.Name()
		if n != base && (strings.HasPrefix(n, base) || strings.Contains(n, tag)) {
			return filepath.Join(r.Dir, n)
		}
	}
	return ""
}

// hashFile returns the SHA-256 of a file and the Shannon entropy of its
// first limit bytes.
func hashFile(path string, limit int64) (string, float64, error) {
	f, err := openRegular(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	var counts [256]int
	var n int64
	buf := make([]byte, 32<<10)
	for {
		k, err := f.Read(buf)
		h.Write(buf[:k])
		for _, b := range buf[:k] {
			if n < limit {
				counts[b]++
				n++
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", 0, err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), entropy(counts[:], n), nil
}

func entropy(counts []int, n int64) float64 {
	if n == 0 {
		return 0
	}
	var e float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / float64(n)
		e -= p * math.Log2(p)
	}
	return math.Round(e*100) / 100
}

func mustJSON(v interface{}) []byte {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		panic(err)
	}
	return b
}

// writeFileAtomic writes via a temp file and rename so a crash never leaves
// a half-written state file.
func writeFileAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-"+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	return os.Rename(name, path)
}
