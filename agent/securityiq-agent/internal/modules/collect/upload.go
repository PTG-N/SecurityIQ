package collect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/module"
)

// Artefact upload (docs/agent/WIRE.md, "Artefact upload"). After a
// COLLECT_ARTEFACT bundle is written and the command is completed with its
// summary, the bundle is uploaded through the Runtime's optional
// module.ArtefactUploads capability:
//
//   - One uploader goroutine, tied to the module's lifecycle context, sends
//     one bundle at a time. It runs at start-up (resume), when a new bundle
//     is ready and on a timer for retries, with exponential backoff.
//   - <state>/uploads.json maps each bundle file to its command id, size,
//     SHA-256, deadline and upload state, so uploads resume after a restart.
//   - On success the ref is recorded, the bundle deleted, the entry dropped
//     and the ref logged. No event type fits an upload (response_action
//     belongs to the respond module), so it is a log line only.
//   - On failure the bundle stays (pruned as today) and is retried until the
//     command's server deadline (issued_at + 2 h) plus the 15 minute upload
//     grace has passed; then the bundle is deleted.
//   - Without the capability nothing here runs and nothing is written.

const (
	// uploadsFile is the upload state file under the module's state dir.
	uploadsFile = "uploads.json"
	// collectDeadline is the server's long-running deadline for
	// COLLECT_ARTEFACT, counted from issued_at (WIRE.md "Long-running
	// commands"); uploadGrace is how long after it chunks are accepted.
	collectDeadline = 2 * time.Hour
	uploadGrace     = 15 * time.Minute
	// defaultUploadRetry is the first retry delay; it doubles per failure
	// up to maxUploadBackoff.
	defaultUploadRetry = 30 * time.Second
	maxUploadBackoff   = 15 * time.Minute

	uploadPending  = "pending"
	uploadUploaded = "uploaded"

	// Values of the summary's "upload" field.
	uploadFieldPending     = "pending"
	uploadFieldUnavailable = "unavailable"
	uploadFieldSkipped     = "skipped: the collection failed"
)

// uploadEntry is one bundle awaiting (or just finished) upload.
type uploadEntry struct {
	CommandID   string    `json:"command_id"`
	SHA256      string    `json:"sha256"`
	Size        int64     `json:"size"`
	Deadline    time.Time `json:"deadline"`
	State       string    `json:"state"`
	Ref         string    `json:"ref,omitempty"`
	Attempts    int       `json:"attempts"`
	NextAttempt time.Time `json:"next_attempt"`
	LastError   string    `json:"last_error,omitempty"`
}

// uploadState is the content of uploads.json, keyed by bundle file name.
type uploadState struct {
	Version int                     `json:"version"`
	Bundles map[string]*uploadEntry `json:"bundles"`
}

// uploadDeadline is the last moment the server accepts chunks for c.
func uploadDeadline(issuedAt, fallback time.Time) time.Time {
	if issuedAt.IsZero() {
		issuedAt = fallback
	}
	return issuedAt.Add(collectDeadline + uploadGrace).UTC()
}

// validBundleFile reports whether name is a plain bundle file name, so a
// tampered state file cannot point the uploader outside the bundle dir.
func validBundleFile(name string) bool {
	return name != "" && filepath.Base(name) == name && !strings.ContainsAny(name, `/\:`) &&
		strings.HasSuffix(name, ".json") && !strings.HasPrefix(name, ".")
}

func (m *Module) uploadsPath() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return filepath.Join(m.rt.StateDir(), uploadsFile)
}

func (m *Module) uploadRetry() time.Duration {
	if m.UploadRetry > 0 {
		return m.UploadRetry
	}
	return defaultUploadRetry
}

// loadUploads reads uploads.json. A missing file is an empty state; an
// unreadable one is logged and replaced, which only means those bundles are
// not uploaded (they are still pruned as usual).
func (m *Module) loadUploads() *uploadState {
	st := &uploadState{Version: 1, Bundles: map[string]*uploadEntry{}}
	data, err := m.readUploadsFile()
	if errors.Is(err, os.ErrNotExist) {
		return st
	}
	if err == nil {
		var s uploadState
		if err = json.Unmarshal(data, &s); err == nil && s.Version != 1 {
			err = fmt.Errorf("unknown version %d", s.Version)
		}
		if err == nil {
			for name, e := range s.Bundles {
				if validBundleFile(name) && e != nil && e.CommandID != "" && len(e.SHA256) == 64 && e.Size > 0 {
					st.Bundles[name] = e
				}
			}
			return st
		}
	}
	m.logf("collect: ignoring upload state: %v", err)
	return st
}

// readUploadsFile reads uploads.json under fileMu, so it never overlaps the
// replace in saveUploads. On Windows an open file cannot be renamed over and
// a file being renamed over cannot be opened ("used by another process").
func (m *Module) readUploadsFile() ([]byte, error) {
	path := m.uploadsPath()
	m.fileMu.Lock()
	defer m.fileMu.Unlock()
	return os.ReadFile(path)
}

// saveUploads writes the state atomically (0600). Call with upMu held.
func (m *Module) saveUploads() error {
	path := m.uploadsPath()
	data, err := json.Marshal(m.uploads)
	if err != nil {
		return err
	}
	m.fileMu.Lock()
	defer m.fileMu.Unlock()
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-uploads-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(tmp.Name(), 0o600)
	}
	if err := replaceFile(tmp.Name(), path); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return nil
}

// replaceFile renames tmp over path. On Windows the replace fails while
// another process (an anti-virus scanner, a backup or indexing service)
// briefly holds path open without FILE_SHARE_DELETE; this module's own
// readers are excluded by fileMu, so a short bounded retry covers the rest.
func replaceFile(tmp, path string) error {
	err := os.Rename(tmp, path)
	for i := 0; err != nil && runtime.GOOS == "windows" && i < 5; i++ {
		time.Sleep(time.Duration(10<<i) * time.Millisecond) // 10ms .. 160ms
		err = os.Rename(tmp, path)
	}
	return err
}

func (m *Module) logf(format string, args ...interface{}) {
	m.mu.Lock()
	rt := m.rt
	m.mu.Unlock()
	if rt != nil {
		if l := rt.Logger(); l != nil {
			l.Printf(format, args...)
		}
	}
}

// startUploads is called from Start. Without the capability it does nothing.
func (m *Module) startUploads(ctx context.Context, rt module.Runtime) {
	up, ok := rt.(module.ArtefactUploads)
	m.mu.Lock()
	m.uploader = nil
	if ok {
		m.uploader = up
	}
	m.mu.Unlock()
	if !ok {
		return
	}
	m.upMu.Lock()
	m.uploads = m.loadUploads()
	m.upKick = make(chan struct{}, 1)
	m.upMu.Unlock()
	m.wg.Add(1)
	go m.uploadLoop(ctx)
}

// queueUpload records a freshly written bundle. It is called before the
// command is completed, so a crash in between still uploads it on restart.
func (m *Module) queueUpload(path, commandID string, size int64, sum string, deadline time.Time) bool {
	m.upMu.Lock()
	defer m.upMu.Unlock()
	if m.uploads == nil {
		return false
	}
	m.uploads.Bundles[filepath.Base(path)] = &uploadEntry{CommandID: commandID, SHA256: sum, Size: size,
		Deadline: deadline, State: uploadPending}
	if err := m.saveUploads(); err != nil {
		m.logf("collect: saving upload state: %v", err)
	}
	return true
}

// kickUploads wakes the uploader without blocking.
func (m *Module) kickUploads() {
	m.upMu.Lock()
	k := m.upKick
	m.upMu.Unlock()
	if k == nil {
		return
	}
	select {
	case k <- struct{}{}:
	default:
	}
}

func (m *Module) uploadLoop(ctx context.Context) {
	defer m.wg.Done()
	t := time.NewTicker(m.uploadRetry())
	defer t.Stop()
	m.upMu.Lock()
	kick := m.upKick
	m.upMu.Unlock()
	m.uploadPass(ctx) // resume at start-up
	for {
		select {
		case <-ctx.Done():
			return
		case <-kick:
		case <-t.C:
		}
		m.uploadPass(ctx)
	}
}

// uploadPass reconciles the state with the bundle dir and tries every
// entry that is due, one at a time, while the budget allows.
func (m *Module) uploadPass(ctx context.Context) {
	m.mu.Lock()
	rt, up := m.rt, m.uploader
	m.mu.Unlock()
	if rt == nil || up == nil {
		return
	}
	dir := m.bundleDir()
	now := m.now()
	m.upMu.Lock()
	var due []string
	changed := false
	for name, e := range m.uploads.Bundles {
		path := filepath.Join(dir, name)
		_, statErr := os.Stat(path)
		switch {
		case e.Ref != "" || e.State == uploadUploaded:
			// Uploaded before a crash: finish the clean-up.
			_ = os.Remove(path)
			delete(m.uploads.Bundles, name)
			changed = true
		case errors.Is(statErr, os.ErrNotExist):
			m.logf("collect: bundle %s for command %s was pruned before upload", name, e.CommandID)
			delete(m.uploads.Bundles, name)
			changed = true
		case !now.Before(e.Deadline):
			m.logf("collect: upload deadline passed for bundle %s (command %s) after %d attempts; deleting it",
				name, e.CommandID, e.Attempts)
			_ = os.Remove(path)
			delete(m.uploads.Bundles, name)
			changed = true
		case !now.Before(e.NextAttempt):
			due = append(due, name)
		}
	}
	if changed {
		if err := m.saveUploads(); err != nil {
			m.logf("collect: saving upload state: %v", err)
		}
	}
	m.upMu.Unlock()
	for _, name := range due {
		if ctx.Err() != nil || !rt.Budget().Allow() {
			return // over budget: try again on the next tick
		}
		m.uploadOne(ctx, up, dir, name)
	}
}

// uploadOne sends one bundle and records the outcome.
func (m *Module) uploadOne(ctx context.Context, up module.ArtefactUploads, dir, name string) {
	m.upMu.Lock()
	e, ok := m.uploads.Bundles[name]
	var entry uploadEntry
	if ok {
		entry = *e
	}
	m.upMu.Unlock()
	if !ok {
		return
	}
	path := filepath.Join(dir, name)
	ref, err := m.sendBundle(ctx, up, path, entry)
	if ctx.Err() != nil && err != nil {
		return // shutting down: not a failed attempt
	}
	m.upMu.Lock()
	defer m.upMu.Unlock()
	e, ok = m.uploads.Bundles[name]
	if !ok {
		return
	}
	if err != nil {
		e.Attempts++
		e.LastError = capString(err.Error())
		backoff := m.uploadRetry() << min(e.Attempts-1, 16)
		if backoff <= 0 || backoff > maxUploadBackoff {
			backoff = maxUploadBackoff
		}
		e.NextAttempt = m.now().Add(backoff).UTC()
		m.logf("collect: upload of bundle %s for command %s failed (attempt %d, next in %s): %v",
			name, e.CommandID, e.Attempts, backoff, err)
		if serr := m.saveUploads(); serr != nil {
			m.logf("collect: saving upload state: %v", serr)
		}
		return
	}
	// Record the ref before deleting, so a crash in between only repeats
	// the clean-up.
	e.State, e.Ref = uploadUploaded, ref
	if serr := m.saveUploads(); serr != nil {
		m.logf("collect: saving upload state: %v", serr)
	}
	if rerr := os.Remove(path); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		m.logf("collect: deleting uploaded bundle %s: %v", name, rerr)
		return // keep the entry; the next pass retries the delete
	}
	delete(m.uploads.Bundles, name)
	if serr := m.saveUploads(); serr != nil {
		m.logf("collect: saving upload state: %v", serr)
	}
	m.logf("collect: bundle %s for command %s uploaded as artefact_ref %s (%d bytes, sha256 %s); local copy deleted",
		name, e.CommandID, ref, e.Size, e.SHA256)
}

// sendBundle checks the file still matches what was reported and uploads it,
// bounded by the upload deadline.
func (m *Module) sendBundle(ctx context.Context, up module.ArtefactUploads, path string, e uploadEntry) (ref string, err error) {
	defer func() {
		if r := recover(); r != nil {
			ref, err = "", fmt.Errorf("uploader panicked: %v", r)
		}
	}()
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	if fi.Size() != e.Size {
		return "", fmt.Errorf("bundle is %d bytes, %d recorded", fi.Size(), e.Size)
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(f, 0, e.Size)); err != nil {
		return "", err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != e.SHA256 {
		return "", fmt.Errorf("bundle sha256 %s does not match the recorded %s", got, e.SHA256)
	}
	uctx, cancel := context.WithDeadline(ctx, e.Deadline)
	defer cancel()
	ref, err = up.UploadArtefact(uctx, e.CommandID, f, e.Size, e.SHA256)
	if err == nil && strings.TrimSpace(ref) == "" {
		err = errors.New("upload returned no artefact_ref")
	}
	return ref, err
}
