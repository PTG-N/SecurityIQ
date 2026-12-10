// Package transport ships evidence to the SecurityIQ ingest API.
package transport

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/controlplane"
	"github.com/securityiq/agent/internal/identity"
)

type Client struct {
	baseURL string
	http    *http.Client
	id      *identity.Identity
}

// New builds the legacy v1 client. Like the control-plane client it accepts
// only https:// and the pinned CA (controlplane.TrustConfig, SR-05), and
// never follows a redirect (SR-16).
func New(baseURL string, id *identity.Identity, roots *x509.CertPool, insecure bool) (*Client, error) {
	tlsCfg, err := controlplane.TrustConfig(baseURL, roots, insecure, tls.VersionTLS12)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		TLSClientConfig:     tlsCfg,
		MaxIdleConns:        4,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		http:    &http.Client{Timeout: 30 * time.Second, Transport: tr, CheckRedirect: controlplane.NoRedirects},
		id:      id,
	}, nil
}

type EnrolRequest struct {
	DeviceID   string `json:"device_id"`
	PublicKey  string `json:"public_key"`
	Hostname   string `json:"hostname"`
	Platform   string `json:"platform"`
	AgentVer   string `json:"agent_version"`
	Token      string `json:"enrolment_token"`
	KeyBackend string `json:"key_backend"`
}

type EnrolResponse struct {
	TenantID string `json:"tenant_id"`
	DeviceID string `json:"device_id"`
	Accepted bool   `json:"accepted"`
	Message  string `json:"message"`
}

func (c *Client) Enrol(req EnrolRequest) (*EnrolResponse, error) {
	var resp EnrolResponse
	if err := c.post("/api/v1/agent/enrol", req, &resp); err != nil {
		return nil, err
	}
	if !resp.Accepted {
		return nil, fmt.Errorf("enrolment refused: %s", resp.Message)
	}
	return &resp, nil
}

type ReportAck struct {
	Accepted int    `json:"accepted"`
	Message  string `json:"message"`
}

// Report ships a batch. The whole batch is signed with the device key so the
// server can prove the evidence came from the device that claims to have
// produced it, independent of transport-level authentication.
func (c *Client) Report(payload interface{}) (*ReportAck, error) {
	var ack ReportAck
	if err := c.post("/api/v1/agent/report", payload, &ack); err != nil {
		return nil, err
	}
	return &ack, nil
}

// get performs a signed read. The agent signs the path so the server can prove
// the request came from the device whose record it is asking for.
func (c *Client) get(path string, out interface{}) error {
	req, err := http.NewRequest(http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "securityiq-agent")
	if c.id != nil {
		req.Header.Set("X-SecurityIQ-Device", c.id.DeviceID)
		req.Header.Set("X-SecurityIQ-Signature", hex.EncodeToString(c.id.Sign([]byte(path))))
		req.Header.Set("X-SecurityIQ-PublicKey", c.id.PublicKey)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s returned %d: %s", path, resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return json.Unmarshal(respBody, out)
}

func (c *Client) post(path string, body interface{}, out interface{}) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, c.baseURL+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "securityiq-agent")
	if c.id != nil {
		req.Header.Set("X-SecurityIQ-Device", c.id.DeviceID)
		req.Header.Set("X-SecurityIQ-Signature", hex.EncodeToString(c.id.Sign(raw)))
		req.Header.Set("X-SecurityIQ-PublicKey", c.id.PublicKey)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s returned %d: %s", path, resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(respBody, out)
}
