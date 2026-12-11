package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// seen is what the fake API received.
type seen struct {
	mu   sync.Mutex
	reqs []*http.Request
	body [][]byte
}

func (s *seen) last(t *testing.T) (*http.Request, []byte) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.reqs) == 0 {
		t.Fatal("nothing reached the API")
	}
	return s.reqs[len(s.reqs)-1], s.body[len(s.body)-1]
}

func (s *seen) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.reqs)
}

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t *testing.T, cn string) testCA {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: randSerial(), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return testCA{c, k}
}

// deviceCert issues an Ed25519 client certificate, as the API does.
func (ca testCA) deviceCert(t *testing.T) tls.Certificate {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: randSerial(),
		Subject:   pkix.Name{CommonName: "DEV-0123456789ABCDEF"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}},
		ca.cert, pub, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func (ca testCA) serverCert(t *testing.T) tls.Certificate {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: randSerial(),
		Subject: pkix.Name{CommonName: "proxy"}, DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
		ca.cert, &k.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

type rig struct {
	api      *seen
	proxyURL string
	tlsCA    testCA
	deviceCA testCA
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{api: &seen{}, tlsCA: newTestCA(t, "tls ca"), deviceCA: newTestCA(t, "device ca")}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		r.api.mu.Lock()
		r.api.reqs = append(r.api.reqs, req)
		r.api.body = append(r.api.body, b)
		r.api.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"ok":true,"len":%d}`, len(b))
	}))
	t.Cleanup(upstream.Close)
	u, _ := url.Parse(upstream.URL)
	pool := x509.NewCertPool()
	pool.AddCert(r.deviceCA.cert)
	px := httptest.NewUnstartedServer(proxyHandler(u, t.Logf))
	px.TLS = serverTLSConfig(r.tlsCA.serverCert(t), pool)
	px.StartTLS()
	t.Cleanup(px.Close)
	r.proxyURL = px.URL
	return r
}

func (r *rig) client(certs ...tls.Certificate) *http.Client {
	roots := x509.NewCertPool()
	roots.AddCert(r.tlsCA.cert)
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: certs, ServerName: "localhost"}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (r *rig) do(t *testing.T, c *http.Client, method, path string, body []byte, hdr map[string]string) (*http.Response, error) {
	t.Helper()
	req, _ := http.NewRequest(method, r.proxyURL+path, bytes.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	return resp, err
}

var spoof = map[string]string{
	"X-Client-Cert-Sha256":  strings.Repeat("ab", 32),
	"x-client-cert-subject": "CN=evil",
	"X-Forwarded-For":       "6.6.6.6",
	"Forwarded":             "for=6.6.6.6",
}

func TestEnrolWithoutCertificateIsForwardedUnauthenticated(t *testing.T) {
	r := newRig(t)
	resp, err := r.do(t, r.client(), http.MethodPost, "/api/v1/agent-control/enrol", []byte(`{"x":1}`), spoof)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("enrol: %v %v", resp, err)
	}
	req, body := r.api.last(t)
	if string(body) != `{"x":1}` {
		t.Fatalf("body %q", body)
	}
	for k := range req.Header {
		if strings.HasPrefix(strings.ToLower(k), "x-client-cert") {
			t.Fatalf("client-supplied %s reached the API: an unauthenticated request must never look authenticated", k)
		}
	}
	if got := req.Header.Get("X-Forwarded-For"); got != "127.0.0.1" {
		t.Fatalf("X-Forwarded-For = %q, want the peer only", got)
	}
	if req.Header.Get("Forwarded") != "" {
		t.Fatal("client Forwarded header passed through")
	}
}

func TestVerifiedCertificateFingerprintIsForwarded(t *testing.T) {
	r := newRig(t)
	cert := r.deviceCA.deviceCert(t)
	resp, err := r.do(t, r.client(cert), http.MethodPost, "/api/v1/agent-control/session?x=1", []byte("{}"), spoof)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("session: %v %v", resp, err)
	}
	req, _ := r.api.last(t)
	sum := sha256.Sum256(cert.Certificate[0])
	if got, want := req.Header.Get(certHeader), hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("%s = %q, want %q (the spoofed value must be replaced)", certHeader, got, want)
	}
	if len(req.Header.Values(certHeader)) != 1 || req.Header.Get("X-Client-Cert-Subject") != "" {
		t.Fatal("client cert headers not stripped")
	}
	if req.URL.RawQuery != "x=1" {
		t.Fatalf("query %q", req.URL.RawQuery)
	}
}

func TestCertificateFromAnotherCAIsRefused(t *testing.T) {
	r := newRig(t)
	rogue := newTestCA(t, "rogue").deviceCert(t)
	c := r.client()
	// Present the certificate whatever CAs the proxy names (a Go client
	// would otherwise just send none).
	c.Transport.(*http.Transport).TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return &rogue, nil
	}
	if _, err := r.do(t, c, http.MethodPost, "/api/v1/agent-control/session", []byte("{}"), nil); err == nil {
		t.Fatal("a client certificate from another CA was accepted")
	}
	if r.api.count() != 0 {
		t.Fatal("request reached the API")
	}
}

func TestOnlyAgentPathsAreForwarded(t *testing.T) {
	r := newRig(t)
	c := r.client(r.deviceCA.deviceCert(t))
	for _, p := range []string{
		"/api/v1/agent-control/admin/devices",
		"/api/v1/agent-control/admin",
		"/api/v1/agent-control/../agent-control/admin/devices",
		"/api/v1/agent-control/%61dmin/devices",
		"/api/v1/agent-control//admin/devices",
		"/api/v1/agent-control/./admin/devices",
		"/api/v1/auth/dev-login",
		"/health",
		"/",
		"/api/v1/agent-control",
	} {
		req, _ := http.NewRequest(http.MethodGet, r.proxyURL+"/", nil)
		req.URL.Opaque = p // send the path exactly as written
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", p, resp.StatusCode)
		}
	}
	if n := r.api.count(); n != 0 {
		t.Fatalf("%d refused request(s) reached the API", n)
	}
}

func TestBodiesAreStreamedAndCapped(t *testing.T) {
	r := newRig(t)
	c := r.client(r.deviceCA.deviceCert(t))
	big := bytes.Repeat([]byte("a"), 4<<20)
	resp, err := r.do(t, c, http.MethodPost, "/api/v1/agent-control/artefact-uploads/c1/chunks/0", big, nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("4 MiB chunk: %v %v", resp, err)
	}
	if _, body := r.api.last(t); len(body) != len(big) {
		t.Fatalf("forwarded %d bytes", len(body))
	}
	resp, err = r.do(t, c, http.MethodPost, "/api/v1/agent-control/events", bytes.Repeat([]byte("a"), maxBody+1), nil)
	if err != nil || resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body: %v %v", resp, err)
	}
}

func TestRefusesProduction(t *testing.T) {
	t.Setenv("NODE_ENV", "production")
	var out, errb bytes.Buffer
	if code := run(context.Background(), []string{"pilot-init", "-state", t.TempDir()}, &out, &errb); code != 2 {
		t.Fatalf("exit %d in production", code)
	}
}

func TestServeFailsClosedWithoutKeys(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run(context.Background(), []string{"serve", "-listen", "127.0.0.1:0"}, &out, &errb); code == 0 {
		t.Fatal("serve started without certificate, key and device CA")
	}
}

func TestPilotInit(t *testing.T) {
	dir := t.TempDir()
	agents := t.TempDir()
	_ = os.WriteFile(filepath.Join(agents, "securityiq-agent-linux-amd64"), []byte("bin"), 0o755)
	_ = os.WriteFile(filepath.Join(agents, "other"), []byte("x"), 0o644)
	_ = os.MkdirAll(filepath.Join(agents, "rules"), 0o755)
	_ = os.WriteFile(filepath.Join(agents, "rules", "baseline.json"), []byte("{}"), 0o644)
	initArgs := []string{"pilot-init", "-state", dir, "-hosts", "192.0.2.10, pilot.example", "-api-uid", "-1", "-proxy-uid", "-1", "-db-uid", "-1", "-agents", agents}
	var out, errb bytes.Buffer
	if code := run(context.Background(), initArgs, &out, &errb); code != 0 {
		t.Fatalf("pilot-init: %s", errb.String())
	}
	for _, f := range []string{"api/command-key.pem", "api/device-ca.pem", "api/device-ca-key.pem", "api/secrets.json",
		"proxy/server.pem", "proxy/server-key.pem", "proxy/device-ca.pem", "db/postgres-password",
		"agent/ca.pem", "agent/securityiq-agent-linux-amd64", "agent/rules/baseline.json", "ca/agent-tls-ca-key.pem"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "agent/other")); err == nil {
		t.Error("copied a file that is not an agent binary")
	}
	if st, _ := os.Stat(filepath.Join(dir, "api/command-key.pem")); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("command key mode %v", st.Mode().Perm())
	}
	ca, err := readCert(filepath.Join(dir, "agent/ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := tls.LoadX509KeyPair(filepath.Join(dir, "proxy/server.pem"), filepath.Join(dir, "proxy/server-key.pem"))
	if err != nil || !serverCertCovers(srv, ca, []string{"localhost", "192.0.2.10", "pilot.example", "agentproxy"}) {
		t.Fatalf("server certificate does not cover the hosts: %v", err)
	}
	if _, err := loadCertPool(filepath.Join(dir, "proxy/device-ca.pem")); err != nil {
		t.Fatal(err)
	}
	var s1, s2 pilotSecrets
	raw, _ := os.ReadFile(filepath.Join(dir, "api/secrets.json"))
	_ = json.Unmarshal(raw, &s1)
	pg, _ := os.ReadFile(filepath.Join(dir, "db/postgres-password"))
	if s1.PostgresPassword == "" || string(pg) != s1.PostgresPassword || len(s1.JWTDevSecret) < 64 {
		t.Fatalf("secrets %+v", s1)
	}
	key1, _ := os.ReadFile(filepath.Join(dir, "api/command-key.pem"))

	// Second run: same keys and secrets (enrolled agents keep working).
	if code := run(context.Background(), initArgs, &out, &errb); code != 0 {
		t.Fatalf("second pilot-init: %s", errb.String())
	}
	raw, _ = os.ReadFile(filepath.Join(dir, "api/secrets.json"))
	_ = json.Unmarshal(raw, &s2)
	key2, _ := os.ReadFile(filepath.Join(dir, "api/command-key.pem"))
	if s1 != s2 || !bytes.Equal(key1, key2) {
		t.Fatal("pilot-init replaced existing secrets or keys")
	}

	// A new host reissues only the server certificate.
	initArgs[4] = "192.0.2.11"
	if code := run(context.Background(), initArgs, &out, &errb); code != 0 {
		t.Fatalf("third pilot-init: %s", errb.String())
	}
	srv, _ = tls.LoadX509KeyPair(filepath.Join(dir, "proxy/server.pem"), filepath.Join(dir, "proxy/server-key.pem"))
	if !serverCertCovers(srv, ca, []string{"192.0.2.11"}) {
		t.Fatal("server certificate not reissued for the new host")
	}

	if code := run(context.Background(), []string{"pilot-init", "-state", dir, "-wipe"}, &out, &errb); code != 0 {
		t.Fatalf("wipe: %s", errb.String())
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("wipe left %d entries", len(ents))
	}
}
