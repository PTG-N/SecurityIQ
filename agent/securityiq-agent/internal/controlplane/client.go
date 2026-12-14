package controlplane

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/securityiq/agent/internal/sigkey"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/events"
)

// Signer is the device key. identity.Identity satisfies it; a TPM-backed key
// will too. SigningKey must return a key usable for TLS and CSRs.
type Signer interface {
	Public() ed25519.PublicKey
	Sign(message []byte) []byte
	SigningKey() ed25519.PrivateKey
}

// Options configures a Client.
type Options struct {
	BaseURL  string // https:// only, e.g. https://siq.example.com — the API prefix is added
	DeviceID string
	Key      Signer
	// RootCAs pins the control plane's CA. Required: nil is refused
	// (ErrNoCAPin); the system pool is never used.
	RootCAs *x509.CertPool
	// ClientCertPEM is the certificate issued at enrolment; empty before it.
	ClientCertPEM []byte
	// Insecure skips server verification. Refused unless the binary was
	// built with the devtls tag (devtls_on.go).
	Insecure bool
	// SessionTimeout bounds one long poll (server holds up to 25 s).
	SessionTimeout time.Duration
}

// Client talks to /api/v1/agent-control/.
type Client struct {
	opts Options
	mu   sync.Mutex
	http *http.Client
}

const apiPrefix = "/api/v1/agent-control/"

// ErrUnauthorized means the server rejected the device's credentials; the
// agent must re-enrol rather than retry.
var ErrUnauthorized = errors.New("control plane rejected device credentials")

// New builds a client. With ClientCertPEM set, every request presents it.
func New(opts Options) (*Client, error) {
	if opts.SessionTimeout <= 0 {
		opts.SessionTimeout = 35 * time.Second
	}
	c := &Client{opts: opts}
	if err := c.rebuild(); err != nil {
		return nil, err
	}
	return c, nil
}

// SetClientCertificate swaps in a new certificate (after enrol or renew).
func (c *Client) SetClientCertificate(pemChain []byte) error {
	c.mu.Lock()
	c.opts.ClientCertPEM = pemChain
	c.mu.Unlock()
	return c.rebuild()
}

func (c *Client) rebuild() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	tlsCfg, err := TrustConfig(c.opts.BaseURL, c.opts.RootCAs, c.opts.Insecure, tls.VersionTLS13)
	if err != nil {
		return err
	}
	if len(c.opts.ClientCertPEM) > 0 {
		var chain [][]byte
		rest := c.opts.ClientCertPEM
		for {
			var blk *pem.Block
			blk, rest = pem.Decode(rest)
			if blk == nil {
				break
			}
			if blk.Type == "CERTIFICATE" {
				chain = append(chain, blk.Bytes)
			}
		}
		if len(chain) == 0 {
			return errors.New("client certificate PEM contains no certificate")
		}
		leaf, err := x509.ParseCertificate(chain[0])
		if err != nil {
			return fmt.Errorf("client certificate: %w", err)
		}
		pub, ok := leaf.PublicKey.(ed25519.PublicKey)
		if !ok || !pub.Equal(c.opts.Key.Public()) {
			return errors.New("client certificate does not match the device key")
		}
		tlsCfg.Certificates = []tls.Certificate{{Certificate: chain, PrivateKey: c.opts.Key.SigningKey(), Leaf: leaf}}
	}
	tr := &http.Transport{
		TLSClientConfig:     tlsCfg,
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        4,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	c.http = &http.Client{Transport: tr, CheckRedirect: NoRedirects}
	return nil
}

// CSR builds the PKCS#10 request for the device key, CN = device id.
func CSR(deviceID string, key Signer) ([]byte, error) {
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: deviceID, Organization: []string{"SecurityIQ agent"}},
	}, key.SigningKey())
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// Enrol registers the device. Callable without a client certificate.
func (c *Client) Enrol(ctx context.Context, req EnrolRequest) (*EnrolResponse, error) {
	var resp EnrolResponse
	if err := c.do(ctx, http.MethodPost, "enrol", req, &resp, 30*time.Second); err != nil {
		return nil, err
	}
	if !resp.Accepted {
		return nil, fmt.Errorf("enrolment refused: %s", resp.Message)
	}
	if _, err := sigkey.Parse(resp.CommandPublicKey); err != nil {
		return nil, fmt.Errorf("enrolment response: %w", err)
	}
	return &resp, nil
}

// Renew requests a fresh certificate.
func (c *Client) Renew(ctx context.Context, csr []byte) (*RenewResponse, error) {
	var resp RenewResponse
	return &resp, c.do(ctx, http.MethodPost, "renew", RenewRequest{CSR: csr}, &resp, 30*time.Second)
}

// Session performs one long poll.
func (c *Client) Session(ctx context.Context, req SessionRequest) (*SessionResponse, error) {
	var resp SessionResponse
	return &resp, c.do(ctx, http.MethodPost, "session", req, &resp, c.opts.SessionTimeout)
}

// UploadEvents ships one batch.
func (c *Client) UploadEvents(ctx context.Context, b events.Batch) (*UploadAck, error) {
	var ack UploadAck
	return &ack, c.do(ctx, http.MethodPost, "events", b, &ack, 60*time.Second)
}

// HTTPError carries a non-2xx response.
type HTTPError struct {
	Status int
	Body   string
	// RetryAfter is the server's Retry-After on a 429 or 503 (zero if absent).
	RetryAfter time.Duration
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("control plane returned %d: %s", e.Status, e.Body)
}

// PostureReportPath is where full posture reports go: the authenticated
// agent-control route (security review SR-01), over this client with the
// pinned CA, mTLS client certificate and request signature like every other
// call. The server takes the tenant and device from the authenticated
// device, never from the body (WIRE.md "Posture reports"). The old
// unauthenticated v1 path /api/v1/agent/report is no longer used by serve.
const PostureReportPath = apiPrefix + "posture"

// PostureAck is the v1 ingest answer.
type PostureAck struct {
	Accepted int    `json:"accepted"`
	Message  string `json:"message"`
}

// ReportPosture ships one batch of full posture reports
// ({device_id, reports[]}, the v1 body) over the mTLS session.
func (c *Client) ReportPosture(ctx context.Context, batch interface{}) (*PostureAck, error) {
	var ack PostureAck
	if err := c.doPath(ctx, http.MethodPost, PostureReportPath, batch, &ack, 60*time.Second); err != nil {
		return nil, err
	}
	return &ack, nil
}

func (c *Client) do(ctx context.Context, method, path string, body, out interface{}, timeout time.Duration) error {
	return c.doPath(ctx, method, apiPrefix+path, body, out, timeout)
}

// doPath sends a signed JSON request to an absolute API path.
func (c *Client) doPath(ctx context.Context, method, path string, body, out interface{}, timeout time.Duration) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c.mu.Lock()
	url := strings.TrimRight(c.opts.BaseURL, "/") + path
	hc := c.http
	c.mu.Unlock()
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "securityiq-agent")
	// Request signature over the exact body bytes (docs/agent/WIRE.md).
	req.Header.Set("X-SecurityIQ-Device", c.opts.DeviceID)
	req.Header.Set("X-SecurityIQ-PublicKey", hex.EncodeToString(c.opts.Key.Public()))
	req.Header.Set("X-SecurityIQ-Signature", hex.EncodeToString(c.opts.Key.Sign(raw)))

	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("%w (%d)", ErrUnauthorized, resp.StatusCode)
	}
	if resp.StatusCode >= 300 {
		return &HTTPError{Status: resp.StatusCode, Body: strings.TrimSpace(string(data))}
	}
	if out == nil || len(data) == 0 {
		return nil
	}
	return json.Unmarshal(data, out)
}

// FetchArtifact downloads a signed artefact into memory and returns its
// bytes and the signature from X-SecurityIQ-Artifact-Signature. The caller
// verifies. For small artefacts only; packages use FetchArtifactTo.
func (c *Client) FetchArtifact(ctx context.Context, kind, version, platform, arch string, maxBytes int64) ([]byte, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	var buf bytes.Buffer
	_, sig, err := c.FetchArtifactTo(ctx, kind, version, platform, arch, &buf, maxBytes)
	if err != nil {
		return nil, nil, err
	}
	if len(sig) == 0 {
		return nil, nil, errors.New("artifact carries no valid signature header")
	}
	return buf.Bytes(), sig, nil
}

// ArtifactIdleTimeout aborts a download that makes no progress for this
// long. A whole-download deadline would cut off large packages on slow
// links, so FetchArtifactTo bounds stalls instead; the caller's ctx bounds
// the total.
var ArtifactIdleTimeout = 2 * time.Minute

// FetchArtifactTo streams an artefact into w without holding it in memory.
// It writes at most maxBytes and fails, having written no more than that,
// if the body is longer. It returns the number of bytes written and the
// decoded X-SecurityIQ-Artifact-Signature header, or nil when the header is
// absent (whether a signature is required is the caller's decision: a
// software package is bound by its signed manifest instead, WIRE.md
// "Software packages"). A malformed header is an error. The caller verifies
// everything and discards w's contents on any error.
func (c *Client) FetchArtifactTo(ctx context.Context, kind, version, platform, arch string, w io.Writer, maxBytes int64) (int64, []byte, error) {
	if maxBytes <= 0 {
		return 0, nil, errors.New("artifact size limit must be positive")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c.mu.Lock()
	base := strings.TrimRight(c.opts.BaseURL, "/") + apiPrefix
	hc := c.http
	c.mu.Unlock()
	path := "artifacts/" + url.PathEscape(kind) + "/" + url.PathEscape(version) +
		"?platform=" + url.QueryEscape(platform) + "&arch=" + url.QueryEscape(arch)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
	if err != nil {
		return 0, nil, err
	}
	signed := apiPrefix + path
	req.Header.Set("User-Agent", "securityiq-agent")
	req.Header.Set("X-SecurityIQ-Device", c.opts.DeviceID)
	req.Header.Set("X-SecurityIQ-PublicKey", hex.EncodeToString(c.opts.Key.Public()))
	req.Header.Set("X-SecurityIQ-Signature", hex.EncodeToString(c.opts.Key.Sign([]byte(signed))))

	idle := time.AfterFunc(ArtifactIdleTimeout, cancel)
	defer idle.Stop()
	resp, err := hc.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return 0, nil, fmt.Errorf("%w (%d)", ErrUnauthorized, resp.StatusCode)
	}
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return 0, nil, &HTTPError{Status: resp.StatusCode, Body: strings.TrimSpace(string(msg))}
	}
	var sig []byte
	if h := resp.Header.Get("X-SecurityIQ-Artifact-Signature"); h != "" {
		if sig, err = base64.StdEncoding.DecodeString(h); err != nil || len(sig) == 0 {
			return 0, nil, errors.New("artifact signature header is not valid base64")
		}
	}
	if resp.ContentLength > maxBytes {
		return 0, nil, fmt.Errorf("artifact exceeds %d bytes", maxBytes)
	}
	body := &idleReader{r: resp.Body, t: idle, d: ArtifactIdleTimeout}
	n, err := io.Copy(w, io.LimitReader(body, maxBytes))
	if err != nil {
		if ctx.Err() != nil && body.stalled() {
			return n, nil, fmt.Errorf("artifact download stalled for %s", ArtifactIdleTimeout)
		}
		return n, nil, err
	}
	// One more byte would mean the body is longer than allowed.
	var one [1]byte
	if m, _ := io.ReadFull(body, one[:]); m > 0 {
		return n, nil, fmt.Errorf("artifact exceeds %d bytes", maxBytes)
	}
	return n, sig, nil
}

// idleReader pushes the idle deadline forward on every read that makes
// progress.
type idleReader struct {
	r    io.Reader
	t    *time.Timer
	d    time.Duration
	mu   sync.Mutex
	last time.Time
}

func (r *idleReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if n > 0 {
		r.t.Reset(r.d)
		r.mu.Lock()
		r.last = time.Now()
		r.mu.Unlock()
	}
	return n, err
}

func (r *idleReader) stalled() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.last.IsZero() || time.Since(r.last) >= r.d
}

// Call sends a signed JSON request to apiPrefix+path (for example
// "access-gateway/session"), with the same pinned CA, client certificate
// and request signature as every other call. Used by cmd/accessgw.
func (c *Client) Call(ctx context.Context, method, path string, body, out interface{}, timeout time.Duration) error {
	return c.do(ctx, method, path, body, out, timeout)
}
