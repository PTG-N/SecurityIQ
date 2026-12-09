package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/controlplane"
)

// Artefact uploads (WIRE.md "Artefact upload"). Each upload lives in
// <dir>/uploads/<command_id>/: meta.json, chunk-NNNNNN files while it is in
// progress, and bundle once complete (the chunks are then removed).

const (
	maxUploadBytes = 200 << 20 // the server default in WIRE.md
	uploadChunk    = controlplane.UploadChunkSize
)

var (
	uploadIDRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	hexSHA256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// uploadMeta is meta.json.
type uploadMeta struct {
	CommandID   string    `json:"command_id"`
	DeviceID    string    `json:"device_id"`
	Size        int64     `json:"size"`
	SHA256      string    `json:"sha256"`
	ChunkSHA256 []string  `json:"chunk_sha256"` // "" = not held yet
	StartedAt   time.Time `json:"started_at"`
	Complete    bool      `json:"complete"`
	ArtefactRef string    `json:"artefact_ref,omitempty"`
	CompletedAt time.Time `json:"completed_at,omitempty"`
}

func (m *uploadMeta) next() int {
	for i, h := range m.ChunkSHA256 {
		if h == "" {
			return i
		}
	}
	return len(m.ChunkSHA256)
}

func uploadDir(dir, id string) string { return filepath.Join(dir, "uploads", id) }

func chunkPath(dir, id string, i int) string {
	return filepath.Join(uploadDir(dir, id), fmt.Sprintf("chunk-%06d", i))
}

func readUploadMeta(dir, id string) (*uploadMeta, error) {
	raw, err := os.ReadFile(filepath.Join(uploadDir(dir, id), "meta.json"))
	if err != nil {
		return nil, err
	}
	var m uploadMeta
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("meta.json: %w", err)
	}
	return &m, nil
}

func (s *server) saveUploadMeta(m *uploadMeta) error {
	raw, _ := json.MarshalIndent(m, "", "  ")
	return writeFile0600(filepath.Join(uploadDir(s.opts.Dir, m.CommandID), "meta.json"), raw)
}

// collectCommand checks that id is a COLLECT_ARTEFACT of device d whose
// latest reported status is accepted or succeeded, and returns the sha256
// of its final result output when that has arrived. An upload already
// started by this device stays authorised (devcp keeps results in memory
// only, so after a restart meta.json is the record).
func (s *server) collectCommand(d *device, id string, meta *uploadMeta) (finalSHA string, code int, msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var last *controlplane.CommandResult
	for i := range s.records {
		rec := s.records[i]
		if rec.Kind != "command_result" || rec.Result == nil || rec.Result.CommandID != id {
			continue
		}
		if rec.DeviceID != d.DeviceID {
			return "", http.StatusNotFound, "unknown command"
		}
		last = rec.Result
		if rec.Result.Status == "COMMAND_STATUS_SUCCEEDED" {
			if v, ok := rec.Result.Output["sha256"].(string); ok {
				finalSHA = v
			}
		}
	}
	if last == nil {
		if meta != nil && meta.DeviceID == d.DeviceID {
			return finalSHA, 0, ""
		}
		return "", http.StatusNotFound, "unknown command (no result reported for it yet)"
	}
	if last.Type != string(command.CollectArtefact) {
		return "", http.StatusBadRequest, "command is not a COLLECT_ARTEFACT"
	}
	if last.Status != "COMMAND_STATUS_ACCEPTED" && last.Status != "COMMAND_STATUS_SUCCEEDED" {
		return "", http.StatusBadRequest, "command is " + last.Status
	}
	return finalSHA, 0, ""
}

// handleUpload serves the three upload routes.
func (s *server) handleUpload(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, apiPrefix+"artefact-uploads/")
	parts := strings.Split(rest, "/")
	if len(parts) == 0 || !uploadIDRe.MatchString(parts[0]) {
		http.NotFound(w, r)
		return
	}
	id := parts[0]
	var (
		d    *device
		body []byte
		ok   bool
	)
	switch r.Method {
	case http.MethodGet:
		d, ok = s.authGET(w, r)
	case http.MethodPost:
		var pub ed25519.PublicKey
		body, pub, ok = readSigned(w, r)
		if ok {
			if d, ok = s.deviceForRequest(r, pub); !ok {
				http.Error(w, "unauthorised", http.StatusUnauthorized)
			}
		}
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !ok {
		return
	}
	s.upMu.Lock()
	defer s.upMu.Unlock()
	switch {
	case r.Method == http.MethodGet && len(parts) == 1:
		s.uploadStatus(w, r, d, id)
	case r.Method == http.MethodPost && len(parts) == 3 && parts[1] == "chunks":
		idx, err := strconv.Atoi(parts[2])
		if err != nil || idx < 0 || strconv.Itoa(idx) != parts[2] {
			http.Error(w, "bad chunk index", http.StatusBadRequest)
			return
		}
		s.uploadChunk(w, r, d, id, idx, body)
	case r.Method == http.MethodPost && len(parts) == 2 && parts[1] == "complete":
		s.uploadComplete(w, d, id, body)
	default:
		http.NotFound(w, r)
	}
}

// authGET checks the request signature over the request URI, then mTLS.
func (s *server) authGET(w http.ResponseWriter, r *http.Request) (*device, bool) {
	pub, err1 := hex.DecodeString(r.Header.Get("X-SecurityIQ-PublicKey"))
	sig, err2 := hex.DecodeString(r.Header.Get("X-SecurityIQ-Signature"))
	if err1 != nil || err2 != nil || len(pub) != ed25519.PublicKeySize ||
		!ed25519.Verify(pub, []byte(r.URL.RequestURI()), sig) {
		http.Error(w, "unauthorised", http.StatusUnauthorized)
		return nil, false
	}
	d, ok := s.deviceForRequest(r, pub)
	if !ok {
		http.Error(w, "unauthorised", http.StatusUnauthorized)
	}
	return d, ok
}

func (s *server) uploadStatus(w http.ResponseWriter, r *http.Request, d *device, id string) {
	meta, err := readUploadMeta(s.opts.Dir, id)
	if err != nil {
		meta = nil
	}
	if _, code, msg := s.collectCommand(d, id, meta); code != 0 {
		http.Error(w, msg, code)
		return
	}
	if meta == nil {
		http.NotFound(w, r)
		return
	}
	if meta.DeviceID != d.DeviceID {
		http.Error(w, "unknown command", http.StatusNotFound)
		return
	}
	writeJSON(w, controlplane.UploadStatus{Next: meta.next(), Size: meta.Size, SHA256: meta.SHA256, Complete: meta.Complete})
}

func (s *server) uploadChunk(w http.ResponseWriter, r *http.Request, d *device, id string, idx int, body []byte) {
	size, err := strconv.ParseInt(r.Header.Get(controlplane.HeaderUploadTotalSize), 10, 64)
	total := r.Header.Get(controlplane.HeaderUploadSHA256)
	chunkSum := r.Header.Get(controlplane.HeaderChunkSHA256)
	if err != nil || size <= 0 || !hexSHA256Re.MatchString(total) || !hexSHA256Re.MatchString(chunkSum) {
		http.Error(w, "missing or malformed upload headers", http.StatusBadRequest)
		return
	}
	if size > maxUploadBytes {
		http.Error(w, fmt.Sprintf("upload exceeds %d bytes", maxUploadBytes), http.StatusRequestEntityTooLarge)
		return
	}
	chunks := int((size + uploadChunk - 1) / uploadChunk)
	if idx >= chunks {
		http.Error(w, fmt.Sprintf("chunk %d beyond the %d chunks of a %d byte upload", idx, chunks, size), http.StatusBadRequest)
		return
	}
	want := int64(uploadChunk)
	if idx == chunks-1 {
		want = size - int64(idx)*uploadChunk
	}
	if int64(len(body)) != want {
		http.Error(w, fmt.Sprintf("chunk %d is %d bytes, want %d", idx, len(body), want), http.StatusBadRequest)
		return
	}
	got := sha256.Sum256(body)
	if hex.EncodeToString(got[:]) != chunkSum {
		http.Error(w, "chunk does not match X-SecurityIQ-Chunk-Sha256", http.StatusBadRequest)
		return
	}
	meta, err := readUploadMeta(s.opts.Dir, id)
	if err != nil {
		meta = nil
	}
	if _, code, msg := s.collectCommand(d, id, meta); code != 0 {
		http.Error(w, msg, code)
		return
	}
	if meta != nil && meta.DeviceID != d.DeviceID {
		http.Error(w, "unknown command", http.StatusNotFound)
		return
	}
	if meta != nil && (meta.Size != size || meta.SHA256 != total) {
		http.Error(w, "this command already has an upload of a different bundle", http.StatusConflict)
		return
	}
	if s.uploadFault != nil {
		if code := s.uploadFault(id, idx); code != 0 {
			s.say("UPLOAD %s %s chunk %d: injected %d", d.DeviceID, id, idx, code)
			http.Error(w, "injected failure", code)
			return
		}
	}
	if meta == nil {
		meta = &uploadMeta{CommandID: id, DeviceID: d.DeviceID, Size: size, SHA256: total,
			ChunkSHA256: make([]string, chunks), StartedAt: time.Now().UTC()}
		if err := os.MkdirAll(uploadDir(s.opts.Dir, id), 0o700); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		s.say("UPLOAD %s %s started: %d bytes in %d chunks, sha256 %s", d.DeviceID, id, size, chunks, total)
	}
	switch held := meta.ChunkSHA256[idx]; {
	case held == chunkSum:
		writeJSON(w, controlplane.UploadChunkAck{Received: idx, Next: idx + 1}) // idempotent retry
		return
	case held != "":
		s.say("UPLOAD %s %s chunk %d: CONFLICT, different bytes", d.DeviceID, id, idx)
		http.Error(w, "chunk already holds different bytes", http.StatusConflict)
		return
	}
	if err := writeFile0600(chunkPath(s.opts.Dir, id, idx), body); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	meta.ChunkSHA256[idx] = chunkSum
	if err := s.saveUploadMeta(meta); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, controlplane.UploadChunkAck{Received: idx, Next: idx + 1})
}

func (s *server) uploadComplete(w http.ResponseWriter, d *device, id string, body []byte) {
	var req controlplane.UploadComplete
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	meta, err := readUploadMeta(s.opts.Dir, id)
	if err != nil || meta.DeviceID != d.DeviceID {
		http.Error(w, "no upload for this command", http.StatusNotFound)
		return
	}
	finalSHA, code, msg := s.collectCommand(d, id, meta)
	if code != 0 {
		http.Error(w, msg, code)
		return
	}
	if req.Size != meta.Size || req.SHA256 != meta.SHA256 {
		// One upload per command: this names another bundle.
		http.Error(w, "complete names a different bundle than this command's upload", http.StatusConflict)
		return
	}
	if req.Format != controlplane.UploadFormat || req.Chunks != len(meta.ChunkSHA256) {
		http.Error(w, "complete does not match the upload", http.StatusBadRequest)
		return
	}
	if finalSHA != "" && finalSHA != meta.SHA256 {
		s.say("UPLOAD %s %s REFUSED: sha256 %s differs from the command result's %s", d.DeviceID, id, meta.SHA256, finalSHA)
		http.Error(w, "sha256 differs from the command's final result", http.StatusConflict)
		return
	}
	if meta.Complete {
		writeJSON(w, controlplane.UploadCompleteAck{ArtefactRef: meta.ArtefactRef})
		return
	}
	if n := meta.next(); n != len(meta.ChunkSHA256) {
		http.Error(w, fmt.Sprintf("chunk %d is missing", n), http.StatusBadRequest)
		return
	}
	if err := s.assemble(meta); err != nil {
		s.say("UPLOAD %s %s REFUSED: %v", d.DeviceID, id, err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	meta.Complete, meta.CompletedAt = true, time.Now().UTC()
	meta.ArtefactRef = "devcp-artefact-" + meta.SHA256[:16]
	if err := s.saveUploadMeta(meta); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	for i := range meta.ChunkSHA256 {
		_ = os.Remove(chunkPath(s.opts.Dir, id, i))
	}
	s.say("UPLOAD %s %s complete: %d bytes, sha256 %s, ref %s (devcp upload get %s <file>)",
		d.DeviceID, id, meta.Size, meta.SHA256, meta.ArtefactRef, id)
	writeJSON(w, controlplane.UploadCompleteAck{ArtefactRef: meta.ArtefactRef})
}

// assemble concatenates the chunks into bundle, streaming, and checks every
// chunk hash, the total size and the whole SHA-256.
func (s *server) assemble(m *uploadMeta) (err error) {
	final := filepath.Join(uploadDir(s.opts.Dir, m.CommandID), "bundle")
	f, err := os.OpenFile(final+".tmp", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		f.Close()
		if err != nil {
			_ = os.Remove(final + ".tmp")
		}
	}()
	whole := sha256.New()
	var size int64
	for i, want := range m.ChunkSHA256 {
		c, err := os.Open(chunkPath(s.opts.Dir, m.CommandID, i))
		if err != nil {
			return fmt.Errorf("chunk %d: %w", i, err)
		}
		ch := sha256.New()
		n, err := io.Copy(io.MultiWriter(f, whole, ch), io.LimitReader(c, uploadChunk))
		c.Close()
		if err != nil {
			return err
		}
		if hex.EncodeToString(ch.Sum(nil)) != want {
			return fmt.Errorf("chunk %d changed on disk", i)
		}
		size += n
	}
	if size != m.Size {
		return fmt.Errorf("assembled %d bytes, want %d", size, m.Size)
	}
	if got := hex.EncodeToString(whole.Sum(nil)); got != m.SHA256 {
		return fmt.Errorf("assembled sha256 %s, want %s", got, m.SHA256)
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(final+".tmp", final)
}

// ── CLI: devcp uploads, devcp upload get ─────────────────────────────────

func listUploads(dir string) ([]*uploadMeta, error) {
	entries, err := os.ReadDir(filepath.Join(dir, "uploads"))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []*uploadMeta
	for _, e := range entries {
		if !e.IsDir() || !uploadIDRe.MatchString(e.Name()) {
			continue
		}
		if m, err := readUploadMeta(dir, e.Name()); err == nil {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt.Before(out[j].StartedAt) })
	return out, nil
}

func cmdUploads(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("uploads", flag.ContinueOnError)
	dir := dirFlag(fs)
	asJSON := fs.Bool("json", false, "print JSON")
	if _, err := parseArgs(fs, args); err != nil {
		return err
	}
	list, err := listUploads(*dir)
	if err != nil {
		return err
	}
	if *asJSON {
		if list == nil {
			list = []*uploadMeta{}
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(list)
	}
	if len(list) == 0 {
		fmt.Fprintln(out, "no artefact uploads yet")
		return nil
	}
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "COMMAND\tDEVICE\tBYTES\tCHUNKS\tSTATE\tREF\tSHA256")
	for _, m := range list {
		state := "incomplete"
		if m.Complete {
			state = "complete"
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%d/%d\t%s\t%s\t%s\n", m.CommandID, m.DeviceID, m.Size,
			m.next(), len(m.ChunkSHA256), state, orDash(m.ArtefactRef), m.SHA256)
	}
	return tw.Flush()
}

func cmdUpload(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] != "get" {
		return errors.New("usage: devcp upload get <command_id> <out-file> [-dir D]")
	}
	fs := flag.NewFlagSet("upload get", flag.ContinueOnError)
	dir := dirFlag(fs)
	pos, err := parseArgs(fs, args[1:])
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New("usage: devcp upload get <command_id> <out-file> [-dir D]")
	}
	id, dst := pos[0], pos[1]
	if !uploadIDRe.MatchString(id) {
		return fmt.Errorf("invalid command id %q", id)
	}
	m, err := readUploadMeta(*dir, id)
	if err != nil {
		return fmt.Errorf("no upload for %s: %v", id, err)
	}
	if !m.Complete {
		return fmt.Errorf("upload %s is incomplete (%d of %d chunks)", id, m.next(), len(m.ChunkSHA256))
	}
	sum, n, err := copyHashed(filepath.Join(uploadDir(*dir, id), "bundle"), dst, maxUploadBytes)
	if err != nil {
		return err
	}
	if hex.EncodeToString(sum) != m.SHA256 || n != m.Size {
		_ = os.Remove(dst)
		return fmt.Errorf("stored bundle does not match its sha256 %s", m.SHA256)
	}
	fmt.Fprintf(out, "saved %s (%d bytes, sha256 %s) from device %s\n", dst, n, m.SHA256, m.DeviceID)
	return nil
}
