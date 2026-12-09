package controlplane

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Artefact upload (docs/agent/WIRE.md "Artefact upload"): a collected
// bundle travels in 4 MiB chunks bound to its COLLECT_ARTEFACT command.

// UploadChunkSize is the size of every chunk except the last.
const UploadChunkSize = 4 << 20

// UploadFormat is the only bundle format the agent uploads.
const UploadFormat = "securityiq.collect.bundle/v1"

// Upload header names.
const (
	HeaderUploadTotalSize = "X-SecurityIQ-Upload-Total-Size"
	HeaderUploadSHA256    = "X-SecurityIQ-Upload-Sha256"
	HeaderChunkSHA256     = "X-SecurityIQ-Chunk-Sha256"
)

// Timeouts for the three upload routes. A chunk is at most 4 MiB, so two
// minutes allows ~35 KB/s; the caller's context bounds the whole upload.
var (
	UploadChunkTimeout    = 2 * time.Minute
	UploadStatusTimeout   = 30 * time.Second
	UploadCompleteTimeout = 2 * time.Minute
)

// UploadChunkAck is the answer to a chunk POST.
type UploadChunkAck struct {
	Received int `json:"received"`
	Next     int `json:"next"`
}

// UploadStatus is the answer to GET artefact-uploads/{command_id}.
type UploadStatus struct {
	Next int `json:"next"`
	// Size and SHA256 are what the first chunk declared; Complete is true
	// once the upload was completed. Empty from servers before this field.
	Size     int64  `json:"size,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
	Complete bool   `json:"complete,omitempty"`
}

// UploadComplete is the body of POST artefact-uploads/{command_id}/complete.
type UploadComplete struct {
	Chunks int    `json:"chunks"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	Format string `json:"format"`
}

// UploadCompleteAck is the answer to complete.
type UploadCompleteAck struct {
	ArtefactRef string `json:"artefact_ref"`
}

// UploadHeaders are the three per-chunk headers.
type UploadHeaders struct {
	TotalSize   int64
	TotalSHA256 string // lower-case hex of the whole bundle
	ChunkSHA256 string // lower-case hex of this chunk
}

func uploadPath(commandID string) string {
	return "artefact-uploads/" + url.PathEscape(commandID)
}

// UploadChunk POSTs one chunk. The request signature covers the raw chunk
// bytes. A non-2xx answer is an *HTTPError (or ErrUnauthorized).
func (c *Client) UploadChunk(ctx context.Context, commandID string, index int, chunk []byte, h UploadHeaders) (*UploadChunkAck, error) {
	if index < 0 {
		return nil, errors.New("negative chunk index")
	}
	path := apiPrefix + uploadPath(commandID) + "/chunks/" + strconv.Itoa(index)
	hdr := http.Header{}
	hdr.Set("Content-Type", "application/octet-stream")
	hdr.Set(HeaderUploadTotalSize, strconv.FormatInt(h.TotalSize, 10))
	hdr.Set(HeaderUploadSHA256, h.TotalSHA256)
	hdr.Set(HeaderChunkSHA256, h.ChunkSHA256)
	var ack UploadChunkAck
	if err := c.send(ctx, http.MethodPost, path, chunk, chunk, hdr, &ack, UploadChunkTimeout); err != nil {
		return nil, err
	}
	return &ack, nil
}

// UploadStatus asks which chunk the server needs next. A 404 (no upload yet)
// is returned as Next 0.
func (c *Client) UploadStatus(ctx context.Context, commandID string) (*UploadStatus, error) {
	path := apiPrefix + uploadPath(commandID)
	var st UploadStatus
	err := c.send(ctx, http.MethodGet, path, nil, []byte(path), nil, &st, UploadStatusTimeout)
	var he *HTTPError
	if errors.As(err, &he) && he.Status == http.StatusNotFound {
		return &UploadStatus{Next: 0}, nil
	}
	if err != nil {
		return nil, err
	}
	return &st, nil
}

// CompleteUpload finishes an upload and returns the server's artefact ref.
func (c *Client) CompleteUpload(ctx context.Context, commandID string, req UploadComplete) (*UploadCompleteAck, error) {
	var ack UploadCompleteAck
	if err := c.do(ctx, http.MethodPost, uploadPath(commandID)+"/complete", req, &ack, UploadCompleteTimeout); err != nil {
		return nil, err
	}
	return &ack, nil
}

// send performs one signed request with a raw body. signed is what the
// device key signs: the body for POST, the request URI for GET.
func (c *Client) send(ctx context.Context, method, path string, body, signed []byte, hdr http.Header, out interface{}, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c.mu.Lock()
	u := strings.TrimRight(c.opts.BaseURL, "/") + path
	hc := c.http
	c.mu.Unlock()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	req.Header.Set("User-Agent", "securityiq-agent")
	req.Header.Set("X-SecurityIQ-Device", c.opts.DeviceID)
	req.Header.Set("X-SecurityIQ-PublicKey", hex.EncodeToString(c.opts.Key.Public()))
	req.Header.Set("X-SecurityIQ-Signature", hex.EncodeToString(c.opts.Key.Sign(signed)))
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("%w (%d)", ErrUnauthorized, resp.StatusCode)
	}
	if resp.StatusCode >= 300 {
		he := &HTTPError{Status: resp.StatusCode, Body: strings.TrimSpace(string(data))}
		if secs, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && secs > 0 {
			he.RetryAfter = time.Duration(secs) * time.Second
		}
		return he
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("malformed control-plane answer: %w", err)
	}
	return nil
}
