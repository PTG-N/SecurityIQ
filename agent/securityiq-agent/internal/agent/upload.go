package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/controlplane"
)

// Artefact upload (WIRE.md "Artefact upload", module.ArtefactUploads).
//
// The agent hashes the whole reader once, streaming, and refuses at once if
// it does not match the given SHA-256. It then asks the server for `next`,
// re-reads chunks 0..n-1 with ReaderAt (hashing every one, so the final
// check covers the bytes actually read for sending) and POSTs chunks from
// `next` on. Only one 4 MiB chunk buffer is ever held. 5xx and network
// errors are retried with backoff, resuming from the server's `next`; 4xx
// answers are not retried, and 409 is a hard failure.

// DefaultMaxUploadBytes caps one artefact upload (Config.MaxUploadBytes).
const DefaultMaxUploadBytes int64 = 200 << 20

// ErrUploadConflict is a 409: the server holds different bytes for a chunk
// (or refuses the upload's state). It is never retried.
var ErrUploadConflict = errors.New("artefact upload conflict")

// ErrUploadBusy means an upload for the same command id is already running.
var ErrUploadBusy = errors.New("an upload for this command is already in progress")

var uploadCommandIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// uploadClient is the part of controlplane.Client the uploader uses.
type uploadClient interface {
	UploadStatus(ctx context.Context, commandID string) (*controlplane.UploadStatus, error)
	UploadChunk(ctx context.Context, commandID string, index int, chunk []byte, h controlplane.UploadHeaders) (*controlplane.UploadChunkAck, error)
	CompleteUpload(ctx context.Context, commandID string, req controlplane.UploadComplete) (*controlplane.UploadCompleteAck, error)
}

// uploader runs artefact uploads; one per command id at a time.
type uploader struct {
	client   uploadClient
	maxBytes int64
	// Retry: up to maxAttempts consecutive failed attempts without progress,
	// waiting minBackoff, doubling up to maxBackoff.
	maxAttempts int
	minBackoff  time.Duration
	maxBackoff  time.Duration
	chunkSize   int
	// beforeSend, when set, runs after the local hash check and before the
	// first request (the agent waits there for the command's results).
	beforeSend func(ctx context.Context, commandID string) error

	mu     sync.Mutex
	active map[string]bool
}

func newUploader(c uploadClient, maxBytes int64) *uploader {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxUploadBytes
	}
	return &uploader{client: c, maxBytes: maxBytes, maxAttempts: 8,
		minBackoff: time.Second, maxBackoff: time.Minute,
		chunkSize: controlplane.UploadChunkSize, active: map[string]bool{}}
}

// permanentError stops the retry loop.
type permanentError struct{ err error }

func (p *permanentError) Error() string { return p.err.Error() }
func (p *permanentError) Unwrap() error { return p.err }

func permanent(err error) error { return &permanentError{err} }

// maxRetryAfter caps how long one server Retry-After can pause an upload.
const maxRetryAfter = 15 * time.Minute

// classify marks which control-plane errors must not be retried.
func classify(err error) error {
	if err == nil {
		return nil
	}
	var he *controlplane.HTTPError
	switch {
	case errors.Is(err, controlplane.ErrUnauthorized):
		return permanent(err)
	case errors.As(err, &he) && he.Status == http.StatusTooManyRequests:
		return err // rate limited: retry after Retry-After (WIRE.md)
	case errors.As(err, &he) && he.Status == http.StatusConflict:
		return permanent(fmt.Errorf("%w: %v", ErrUploadConflict, err))
	case errors.As(err, &he) && he.Status >= 400 && he.Status < 500:
		return permanent(err)
	}
	return err // 5xx, network, timeout: retry
}

// Upload implements module.ArtefactUploads.
func (u *uploader) Upload(ctx context.Context, commandID string, r io.ReaderAt, size int64, sum string) (string, error) {
	if !uploadCommandIDRe.MatchString(commandID) {
		return "", errors.New("invalid command id")
	}
	if r == nil {
		return "", errors.New("no artefact reader")
	}
	if size <= 0 {
		return "", errors.New("artefact is empty")
	}
	if size > u.maxBytes {
		return "", fmt.Errorf("artefact is %d bytes, above the %d byte upload limit (max_artefact_upload_bytes)", size, u.maxBytes)
	}
	if !hexSHA256Re.MatchString(sum) {
		return "", errors.New("sha256 must be 64 lower-case hex characters")
	}
	u.mu.Lock()
	if u.active[commandID] {
		u.mu.Unlock()
		return "", ErrUploadBusy
	}
	u.active[commandID] = true
	u.mu.Unlock()
	defer func() {
		u.mu.Lock()
		delete(u.active, commandID)
		u.mu.Unlock()
	}()

	buf := make([]byte, u.chunkSize)
	if err := u.checkWhole(ctx, r, size, sum, buf); err != nil {
		return "", err
	}
	if u.beforeSend != nil {
		if err := u.beforeSend(ctx, commandID); err != nil {
			return "", err
		}
	}
	chunks := int((size + int64(u.chunkSize) - 1) / int64(u.chunkSize))

	backoff := u.minBackoff
	failures := 0
	for {
		ref, progressed, err := u.attempt(ctx, commandID, r, size, sum, chunks, buf)
		if err == nil {
			return ref, nil
		}
		var p *permanentError
		if errors.As(err, &p) {
			return "", p.err
		}
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if progressed {
			failures, backoff = 0, u.minBackoff
		}
		failures++
		if failures >= u.maxAttempts {
			return "", fmt.Errorf("artefact upload failed after %d attempts: %w", failures, err)
		}
		wait := backoff
		var he *controlplane.HTTPError
		if errors.As(err, &he) && he.RetryAfter > wait {
			wait = he.RetryAfter
			if wait > maxRetryAfter {
				wait = maxRetryAfter
			}
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return "", ctx.Err()
		case <-t.C:
		}
		if backoff *= 2; backoff > u.maxBackoff {
			backoff = u.maxBackoff
		}
	}
}

// checkWhole hashes exactly size bytes of r, streaming through buf, and
// fails if r is shorter or longer, or the hash differs from sum.
func (u *uploader) checkWhole(ctx context.Context, r io.ReaderAt, size int64, sum string, buf []byte) error {
	h := sha256.New()
	for off := int64(0); off < size; {
		if err := ctx.Err(); err != nil {
			return err
		}
		n := int64(len(buf))
		if size-off < n {
			n = size - off
		}
		m, err := r.ReadAt(buf[:n], off)
		if int64(m) != n {
			if err == nil {
				err = io.ErrUnexpectedEOF
			}
			return fmt.Errorf("artefact shorter than %d bytes: %w", size, err)
		}
		h.Write(buf[:m])
		off += n
	}
	var one [1]byte
	if m, _ := r.ReadAt(one[:], size); m > 0 {
		return fmt.Errorf("artefact longer than %d bytes", size)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != sum {
		return fmt.Errorf("artefact sha256 %s does not match the expected %s; not uploaded", got, sum)
	}
	return nil
}

// attempt runs one pass: status, chunks from next, local re-hash, complete.
// progressed reports whether the server acknowledged at least one chunk.
func (u *uploader) attempt(ctx context.Context, commandID string, r io.ReaderAt, size int64, sum string, chunks int, buf []byte) (ref string, progressed bool, err error) {
	st, err := u.client.UploadStatus(ctx, commandID)
	if err != nil {
		return "", false, classify(err)
	}
	if st.SHA256 != "" && (st.SHA256 != sum || st.Size != size) {
		return "", false, permanent(fmt.Errorf("%w: the server holds a different bundle for this command (%d bytes, sha256 %s)", ErrUploadConflict, st.Size, st.SHA256))
	}
	next := st.Next
	if next < 0 || next > chunks {
		return "", false, permanent(fmt.Errorf("server asks for chunk %d of %d", next, chunks))
	}
	whole := sha256.New()
	for i := 0; i < chunks; i++ {
		if err := ctx.Err(); err != nil {
			return "", progressed, err
		}
		off := int64(i) * int64(u.chunkSize)
		n := int64(u.chunkSize)
		if size-off < n {
			n = size - off
		}
		chunk := buf[:n]
		if m, rerr := r.ReadAt(chunk, off); int64(m) != n {
			if rerr == nil {
				rerr = io.ErrUnexpectedEOF
			}
			return "", progressed, permanent(fmt.Errorf("reading chunk %d: %w", i, rerr))
		}
		whole.Write(chunk)
		if i < next {
			continue // the server holds it; hashed only for the final check
		}
		cs := sha256.Sum256(chunk)
		ack, err := u.client.UploadChunk(ctx, commandID, i, chunk, controlplane.UploadHeaders{
			TotalSize: size, TotalSHA256: sum, ChunkSHA256: hex.EncodeToString(cs[:])})
		if err != nil {
			return "", progressed, classify(err)
		}
		if ack.Received != i || ack.Next != i+1 {
			return "", progressed, permanent(fmt.Errorf("server acknowledged chunk %d (next %d) for chunk %d", ack.Received, ack.Next, i))
		}
		progressed = true
	}
	// The bytes read for sending must be the bytes that were checked.
	if got := hex.EncodeToString(whole.Sum(nil)); got != sum {
		return "", progressed, permanent(fmt.Errorf("artefact changed while uploading (sha256 %s, expected %s); not completed", got, sum))
	}
	ack, err := u.client.CompleteUpload(ctx, commandID, controlplane.UploadComplete{
		Chunks: chunks, Size: size, SHA256: sum, Format: controlplane.UploadFormat})
	if err != nil {
		return "", progressed, classify(err)
	}
	if ack.ArtefactRef == "" {
		return "", progressed, permanent(errors.New("server completed the upload without an artefact_ref"))
	}
	return ack.ArtefactRef, progressed, nil
}

// ResultWait bounds how long an upload waits for the command's results to
// reach the server (the next session poll; the server holds one up to 25 s).
var ResultWait = 2 * time.Minute

// awaitResults implements "the agent completes the command with its summary
// first, then uploads" (WIRE.md): the server accepts chunks only for a
// command it knows is accepted or succeeded, so an upload waits until the
// command's queued results have been delivered. After ResultWait it goes
// ahead and lets the server decide.
func (a *Agent) awaitResults(ctx context.Context, commandID string) error {
	deadline := time.Now().Add(ResultWait)
	for a.resultsPending(commandID) && time.Now().Before(deadline) {
		t := time.NewTimer(50 * time.Millisecond)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
	return nil
}

// uploadArtefact is Host.Uploads. It refuses before enrolment.
func (a *Agent) uploadArtefact(ctx context.Context, commandID string, r io.ReaderAt, size int64, sum string) (string, error) {
	if !a.Enrolled() || a.client == nil {
		return "", errors.New("not enrolled with the control plane yet")
	}
	return a.uploads.Upload(ctx, commandID, r, size, sum)
}
