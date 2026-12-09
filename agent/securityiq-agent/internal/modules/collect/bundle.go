package collect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// BundleFormat identifies an artefact bundle file.
const BundleFormat = "securityiq.collect.bundle/v1"

// excerptBytes caps the rows quoted in a completion summary.
const excerptBytes = 16 << 10

// Section is one collector's output inside a bundle.
type Section struct {
	Name      string `json:"name"`
	RowCount  int    `json:"row_count"`
	Truncated bool   `json:"truncated,omitempty"`
	Error     string `json:"error,omitempty"`
	Rows      []Row  `json:"rows"`
}

// Bundle is the JSON document an artefact collection produces.
type Bundle struct {
	Format     string    `json:"format"`
	BundleID   string    `json:"bundle_id"`
	CommandID  string    `json:"command_id"`
	ArtefactID string    `json:"artefact_id"`
	DeviceID   string    `json:"device_id"`
	Hostname   string    `json:"hostname"`
	Platform   string    `json:"platform"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	Sections   []Section `json:"sections"`
}

// collectSections runs every section of an artefact. Each section gets an
// equal share of the byte budget, so the bundle can never exceed maxBytes
// by more than its envelope.
func collectSections(ctx context.Context, e *env, cs map[string]collectorFunc, spec ArtefactSpec, maxRows, maxBytes int) []Section {
	share := (maxBytes - 4096) / len(spec.Sections)
	if share < 1024 {
		share = 1024
	}
	out := make([]Section, 0, len(spec.Sections))
	for _, name := range spec.Sections {
		sec := Section{Name: name, Rows: []Row{}}
		fn, ok := cs[name]
		switch {
		case !ok:
			sec.Error = errUnsupported.Error()
		case ctx.Err() != nil:
			sec.Error = ctx.Err().Error()
		case !e.allow():
			sec.Error = errBudget.Error()
		default:
			se := *e
			se.limit = maxRows
			rows, err := safeCollect(ctx, &se, fn)
			if err != nil {
				sec.Error = err.Error()
			}
			sec.Rows, sec.Truncated = capRows(rows, maxRows, share)
		}
		sec.RowCount = len(sec.Rows)
		out = append(out, sec)
	}
	return out
}

// safeCollect runs one collector and turns a panic into an error, so one
// broken parser cannot take the module down.
func safeCollect(ctx context.Context, e *env, fn collectorFunc) (rows []Row, err error) {
	defer func() {
		if r := recover(); r != nil {
			rows, err = nil, fmt.Errorf("collector panicked: %v", r)
		}
	}()
	return fn(ctx, e)
}

// bundleName is a file name derived from the command id; the id itself is
// never used as a path.
func bundleName(commandID string, now time.Time) string {
	sum := sha256.Sum256([]byte(commandID))
	return fmt.Sprintf("%s-%s", now.UTC().Format("20060102T150405Z"), hex.EncodeToString(sum[:8]))
}

// writeBundle stores b under dir as <bundle_id>.json (0600) and returns its
// path, size and SHA-256. A bundle over maxBytes is refused.
func writeBundle(dir string, b *Bundle, maxBytes int64) (string, int64, string, error) {
	data, err := json.Marshal(b)
	if err != nil {
		return "", 0, "", err
	}
	if int64(len(data)) > maxBytes {
		return "", 0, "", fmt.Errorf("bundle is %d bytes, over the %d byte cap", len(data), maxBytes)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", 0, "", err
	}
	path := filepath.Join(dir, b.BundleID+".json")
	tmp, err := os.CreateTemp(dir, ".tmp-bundle-*")
	if err != nil {
		return "", 0, "", err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return "", 0, "", err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return "", 0, "", err
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(tmp.Name(), 0o600)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		os.Remove(tmp.Name())
		return "", 0, "", err
	}
	sum := sha256.Sum256(data)
	return path, int64(len(data)), hex.EncodeToString(sum[:]), nil
}

// pruneBundles keeps at most keep bundles and at most totalBytes of them,
// deleting the oldest first. Only *.json files in dir are considered, and
// leftover temporary files are removed.
func pruneBundles(dir string, keep int, totalBytes int64) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	type f struct {
		name string
		size int64
		mod  time.Time
	}
	var files []f
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		if strings.HasPrefix(e.Name(), ".tmp-bundle-") {
			_ = os.Remove(filepath.Join(dir, e.Name()))
			continue
		}
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		files = append(files, f{e.Name(), info.Size(), info.ModTime()})
	}
	// Newest first; names start with a UTC timestamp, so ties sort by name.
	sort.Slice(files, func(i, j int) bool {
		if !files[i].mod.Equal(files[j].mod) {
			return files[i].mod.After(files[j].mod)
		}
		return files[i].name > files[j].name
	})
	var total int64
	var firstErr error
	for i, x := range files {
		total += x.size
		if i < keep && total <= totalBytes {
			continue
		}
		if err := os.Remove(filepath.Join(dir, x.name)); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// summary is the completion Output for an artefact: counts, size, hash and
// a capped excerpt, small enough for the control plane's 64 KiB limit.
// upload is "pending" when the bundle will be uploaded after the result is
// sent, "unavailable" when the Runtime cannot upload.
func summary(b *Bundle, path string, size int64, sum, upload string) map[string]interface{} {
	secs := make([]interface{}, 0, len(b.Sections))
	var excerpt []Row
	excerptFrom := ""
	for _, s := range b.Sections {
		m := map[string]interface{}{"name": s.Name, "row_count": s.RowCount, "truncated": s.Truncated}
		if s.Error != "" {
			m["error"] = capString(s.Error)
		}
		secs = append(secs, m)
		if excerpt == nil && len(s.Rows) > 0 {
			excerpt, _ = capRows(s.Rows, 50, excerptBytes)
			excerptFrom = s.Name
		}
	}
	out := map[string]interface{}{
		"artefact_id":  b.ArtefactID,
		"bundle_id":    b.BundleID,
		"format":       BundleFormat,
		"sha256":       sum,
		"size_bytes":   size,
		"sections":     secs,
		"stored":       "device",
		"device_path":  path,
		"upload":       upload,
		"collected_at": b.FinishedAt.Format(time.RFC3339),
	}
	if excerpt != nil {
		out["excerpt_section"] = excerptFrom
		out["excerpt"] = rowsToJSON(excerpt)
	}
	return out
}
