package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/controlplane"
)

// scannerAPI is the scanner's routes under /api/v1/agent-control/ (WIRE.md
// "Network scanner"). They are agent-control routes: the same mTLS proxy,
// client certificate from enrolment and request signature as every agent
// call, so the same AgentRequestGuard authenticates them.
const scannerAPI = "/api/v1/agent-control/scanner/"

// signer is the scanner's device key (identity.Identity).
type signer interface {
	Public() ed25519.PublicKey
	Sign(message []byte) []byte
	SigningKey() ed25519.PrivateKey
}

// apiClient sends signed JSON over mTLS to the pinned control plane.
type apiClient struct {
	base     string
	deviceID string
	key      signer
	http     *http.Client
}

// newAPIClient builds the mTLS client: https only, the pinned CA only,
// TLS 1.3, the enrolment certificate, no redirects.
func newAPIClient(base string, roots *x509.CertPool, deviceID string, key signer, certPEM []byte) (*apiClient, error) {
	cfg, err := controlplane.TrustConfig(base, roots, false, tls.VersionTLS13)
	if err != nil {
		return nil, err
	}
	var chain [][]byte
	rest := certPEM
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
		return nil, errors.New("the stored client certificate has no certificate")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return nil, fmt.Errorf("client certificate: %w", err)
	}
	if pub, ok := leaf.PublicKey.(ed25519.PublicKey); !ok || !pub.Equal(key.Public()) {
		return nil, errors.New("client certificate does not match the scanner key")
	}
	cfg.Certificates = []tls.Certificate{{Certificate: chain, PrivateKey: key.SigningKey(), Leaf: leaf}}
	tr := &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true, MaxIdleConns: 2, IdleConnTimeout: 90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second}
	return &apiClient{
		base: strings.TrimRight(base, "/"), deviceID: deviceID, key: key,
		http: &http.Client{Transport: tr, CheckRedirect: controlplane.NoRedirects, Timeout: 2 * time.Minute},
	}, nil
}

// errRevoked: the server no longer accepts this scanner's credentials.
var errRevoked = errors.New("the control plane refused the scanner's credentials (revoked, not a scanner, or not enrolled)")

// post sends body as signed JSON and decodes the answer into out.
func (c *apiClient) post(ctx context.Context, route string, body, out interface{}) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+scannerAPI+route, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "securityiq-scanner")
	req.Header.Set("X-SecurityIQ-Device", c.deviceID)
	req.Header.Set("X-SecurityIQ-PublicKey", hex.EncodeToString(c.key.Public()))
	req.Header.Set("X-SecurityIQ-Signature", hex.EncodeToString(c.key.Sign(raw)))
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("%w (%d)", errRevoked, resp.StatusCode)
	}
	if resp.StatusCode >= 300 {
		return &controlplane.HTTPError{Status: resp.StatusCode, Body: strings.TrimSpace(string(data))}
	}
	if out == nil || len(data) == 0 {
		return nil
	}
	return json.Unmarshal(data, out)
}
