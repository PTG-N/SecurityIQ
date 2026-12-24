package agent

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
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/controlplane"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/policy"
)

// ── Fake control plane ───────────────────────────────────────────────────

type fakeCP struct {
	t       *testing.T
	srv     *httptest.Server
	caCert  *x509.Certificate
	caKey   ed25519.PrivateKey
	cmdPub  ed25519.PublicKey
	cmdPriv ed25519.PrivateKey
	// cmdKeyBytes is sent at enrolment; sign signs with the matching key.
	// Ed25519 by default; useP256 switches both to ECDSA P-256 (ES256).
	cmdKeyBytes []byte
	sign        func([]byte) []byte
	token       string
	mu          sync.Mutex
	enrols      int
	queue       []controlplane.ServerMessage
	results     []controlplane.CommandResult
	acks        []controlplane.PolicyAck
	hellos      []controlplane.Hello
	batches     []events.Batch
	updates     []controlplane.UpdateStatus
	deviceID    string
}

func newFakeCP(t *testing.T) *fakeCP {
	f := &fakeCP{t: t, token: "single-use-token"}
	caPub, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test device CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, caPub, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	f.caCert, _ = x509.ParseCertificate(der)
	f.caKey = caPriv
	f.cmdPub, f.cmdPriv, _ = ed25519.GenerateKey(rand.Reader)
	f.cmdKeyBytes = f.cmdPub
	f.sign = func(m []byte) []byte { return ed25519.Sign(f.cmdPriv, m) }

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agent-control/enrol", f.enrol)
	mux.HandleFunc("/api/v1/agent-control/session", f.authed(f.session))
	mux.HandleFunc("/api/v1/agent-control/events", f.authed(f.events))
	// Lane idp: user sign-in for private access (module.UserSignIn).
	mux.HandleFunc("/api/v1/agent-control/access-user/start", f.authed(func(w http.ResponseWriter, body []byte) {
		var req module.UserSignInStart
		_ = json.Unmarshal(body, &req)
		if !module.ValidLoopbackRedirect(req.RedirectURI) {
			http.Error(w, "bad redirect", http.StatusBadRequest)
			return
		}
		json.NewEncoder(w).Encode(module.UserSignInStarted{RequestID: "req-1", SignInURL: "https://cp.example/auth/device-login?request=req-1",
			ExpiresAt: time.Now().Add(10 * time.Minute)})
	}))
	mux.HandleFunc("/api/v1/agent-control/access-user/redeem", f.authed(func(w http.ResponseWriter, body []byte) {
		var req module.UserSignInRedeem
		_ = json.Unmarshal(body, &req)
		if req.Code != "code-1" || req.CodeVerifier == "" {
			http.Error(w, "refused", http.StatusForbidden)
			return
		}
		json.NewEncoder(w).Encode(module.UserAccessTicket{Ticket: "ticket-secret", TicketID: "t1", User: "a@example.test", MFA: true,
			ExpiresAt: time.Now().Add(time.Hour)})
	}))
	f.srv = httptest.NewUnstartedServer(mux)
	pool := x509.NewCertPool()
	pool.AddCert(f.caCert)
	f.srv.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool}
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeCP) rootCAs() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(f.srv.Certificate())
	return p
}

func readSigned(f *fakeCP, w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, _ := io.ReadAll(r.Body)
	pub, err := hex.DecodeString(r.Header.Get("X-SecurityIQ-PublicKey"))
	sig, err2 := hex.DecodeString(r.Header.Get("X-SecurityIQ-Signature"))
	if err != nil || err2 != nil || len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, body, sig) {
		http.Error(w, "bad request signature", http.StatusUnauthorized)
		return nil, false
	}
	return body, true
}

func (f *fakeCP) enrol(w http.ResponseWriter, r *http.Request) {
	body, ok := readSigned(f, w, r)
	if !ok {
		return
	}
	var req controlplane.EnrolRequest
	_ = json.Unmarshal(body, &req)
	f.mu.Lock()
	defer f.mu.Unlock()
	if req.EnrolmentToken != f.token {
		json.NewEncoder(w).Encode(controlplane.EnrolResponse{Accepted: false, Message: "bad token"})
		return
	}
	f.token = "" // single use
	blk, _ := pem.Decode(req.CSR)
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil || csr.CheckSignature() != nil || csr.Subject.CommonName != req.DeviceID {
		http.Error(w, "bad csr", http.StatusBadRequest)
		return
	}
	if !bytes.Equal(csr.PublicKey.(ed25519.PublicKey), req.PublicKey) {
		http.Error(w, "csr key mismatch", http.StatusBadRequest)
		return
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: req.DeviceID},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, f.caCert, csr.PublicKey, f.caKey)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	f.enrols++
	f.deviceID = req.DeviceID
	json.NewEncoder(w).Encode(controlplane.EnrolResponse{
		Accepted: true, TenantID: "tenant-1", CommandPublicKey: f.cmdKeyBytes,
		ClientCertificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	})
}

// authed requires the mTLS certificate and a matching request signature.
func (f *fakeCP) authed(next func(http.ResponseWriter, []byte)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 ||
			r.TLS.PeerCertificates[0].Subject.CommonName != r.Header.Get("X-SecurityIQ-Device") {
			http.Error(w, "client certificate required", http.StatusUnauthorized)
			return
		}
		body, ok := readSigned(f, w, r)
		if !ok {
			return
		}
		next(w, body)
	}
}

// authedGet checks mTLS and the signature over the request path and query.
func (f *fakeCP) authedGet(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pub, _ := hex.DecodeString(r.Header.Get("X-SecurityIQ-PublicKey"))
		sig, _ := hex.DecodeString(r.Header.Get("X-SecurityIQ-Signature"))
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(pub) != ed25519.PublicKeySize ||
			!ed25519.Verify(pub, []byte(r.URL.RequestURI()), sig) {
			http.Error(w, "unauthorised", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (f *fakeCP) session(w http.ResponseWriter, body []byte) {
	var req controlplane.SessionRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	f.mu.Lock()
	if req.Hello != nil {
		f.hellos = append(f.hellos, *req.Hello)
	}
	f.results = append(f.results, req.CommandResults...)
	if req.PolicyAck != nil {
		f.acks = append(f.acks, *req.PolicyAck)
	}
	f.updates = append(f.updates, req.UpdateStatus...)
	msgs := f.queue
	f.queue = nil
	f.mu.Unlock()
	if len(msgs) == 0 {
		time.Sleep(30 * time.Millisecond) // a tiny long poll
	}
	json.NewEncoder(w).Encode(controlplane.SessionResponse{Messages: msgs})
}

func (f *fakeCP) events(w http.ResponseWriter, body []byte) {
	var b events.Batch
	_ = json.Unmarshal(body, &b)
	f.mu.Lock()
	f.batches = append(f.batches, b)
	f.mu.Unlock()
	json.NewEncoder(w).Encode(controlplane.UploadAck{Accepted: uint32(len(b.Events))})
}

func (f *fakeCP) push(m controlplane.ServerMessage) {
	f.mu.Lock()
	f.queue = append(f.queue, m)
	f.mu.Unlock()
}

func (f *fakeCP) signedCommand(id string, typ command.Type, params map[string]string) *command.Command {
	f.mu.Lock()
	dev := f.deviceID
	f.mu.Unlock()
	c := command.Command{ID: id, Type: typ, DeviceID: dev, Params: params, ApprovalRef: "gate-1",
		IssuedAt: time.Now().Add(-time.Second), ExpiresAt: time.Now().Add(5 * time.Minute)}
	c.Signature = f.sign(c.SigningBytes())
	return &c
}

func (f *fakeCP) signedPolicy(version string, sections map[string]string) *controlplane.WirePolicy {
	d := policy.Document{Version: version, Sections: map[string]json.RawMessage{}}
	w := &controlplane.WirePolicy{Version: version, Sections: map[string][]byte{}}
	for k, v := range sections {
		d.Sections[k] = json.RawMessage(v)
		w.Sections[k] = []byte(v)
	}
	w.Signature = f.sign(d.SigningBytes())
	return w
}

func (f *fakeCP) waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		f.mu.Lock()
		ok := cond()
		f.mu.Unlock()
		if ok {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// ── A fake respond module ────────────────────────────────────────────────

type killer struct {
	mu       sync.Mutex
	rt       module.Runtime
	policy   string
	executed []string
}

func (k *killer) Name() string     { return "respond" }
func (k *killer) Supported() error { return nil }
func (k *killer) Start(_ context.Context, rt module.Runtime) error {
	k.mu.Lock()
	k.rt = rt
	k.mu.Unlock()
	return nil
}
func (k *killer) Stop(context.Context) error { return nil }
func (k *killer) Health() module.Health      { return module.Health{State: module.Healthy} }
func (k *killer) Handles() []command.Type    { return []command.Type{command.TerminateProcess} }
func (k *killer) ApplyPolicy(sec json.RawMessage) error {
	k.mu.Lock()
	k.policy = string(sec)
	k.mu.Unlock()
	return nil
}
func (k *killer) Execute(_ context.Context, c command.Command) command.Result {
	k.mu.Lock()
	k.executed = append(k.executed, c.ID)
	rt := k.rt
	k.mu.Unlock()
	_ = rt.Emit(events.Event{Type: events.ResponseAction, Severity: events.SevHigh, OccurredAt: time.Now(),
		CommandID: c.ID, ResponseStatus: events.RespBlocked,
		Process: &events.Process{Name: c.Params["processName"]}})
	return command.Result{Status: command.Succeeded}
}

// ── The test ─────────────────────────────────────────────────────────────

func TestAgentEndToEnd(t *testing.T) {
	cp := newFakeCP(t)
	state := t.TempDir()
	k := &killer{}
	newAgent := func(token string) *Agent {
		a, err := New(Config{
			ServerURL: cp.srv.URL, StateDir: state, EnrolmentToken: token, RootCAs: cp.rootCAs(),
			Modules: []module.Module{k}, Logger: log.New(io.Discard, "", 0),
			UploadInterval: 50 * time.Millisecond, MaxBackoff: 200 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}

	a := newAgent("single-use-token")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()

	cp.waitFor(t, "enrolment and hello", func() bool { return cp.enrols == 1 && len(cp.hellos) == 1 })
	if h := cp.hellos[0]; len(h.Modules) != 3 || !contains(h.Modules, "agentctl") || !contains(h.SupportedCommands, "TERMINATE_PROCESS") {
		t.Fatalf("hello = %+v", h)
	}

	// Signed policy reaches the module and is acknowledged.
	cp.push(controlplane.ServerMessage{Policy: cp.signedPolicy("1", map[string]string{"respond": `{"allow_hosts":["10.0.0.1:443"]}`})})
	cp.waitFor(t, "policy ack", func() bool { return len(cp.acks) == 1 })
	if cp.acks[0].Version != "1" || len(cp.acks[0].ModuleErrors) != 0 {
		t.Fatalf("ack = %+v", cp.acks[0])
	}

	// A forged policy is refused.
	forged := cp.signedPolicy("2", map[string]string{"respond": `{}`})
	forged.Sections["respond"] = []byte(`{"allow_hosts":["0.0.0.0/0"]}`)
	cp.push(controlplane.ServerMessage{Policy: forged})
	cp.waitFor(t, "forged policy rejection", func() bool { return len(cp.acks) == 2 })
	if cp.acks[1].ModuleErrors["agent"] == "" {
		t.Fatalf("forged policy accepted: %+v", cp.acks[1])
	}

	// A good command runs; a forged one is rejected; a replay is rejected.
	good := cp.signedCommand("cmd-good", command.TerminateProcess, map[string]string{"pid": "4242", "processName": "evil.exe"})
	bad := cp.signedCommand("cmd-bad", command.TerminateProcess, map[string]string{"pid": "4242", "processName": "evil.exe"})
	bad.Params["pid"] = "5555"
	cp.push(controlplane.ServerMessage{Command: good})
	cp.push(controlplane.ServerMessage{Command: bad})
	cp.waitFor(t, "two command results", func() bool { return len(cp.results) == 2 })
	cp.push(controlplane.ServerMessage{Command: good})
	cp.waitFor(t, "replay result", func() bool { return len(cp.results) == 3 })

	status := map[string][]string{}
	for _, r := range cp.results {
		status[r.CommandID] = append(status[r.CommandID], r.Status)
	}
	if got := status["cmd-good"]; len(got) != 2 || got[0] != "COMMAND_STATUS_SUCCEEDED" || got[1] != "COMMAND_STATUS_REJECTED" {
		t.Fatalf("cmd-good statuses = %v", got)
	}
	if got := status["cmd-bad"]; len(got) != 1 || got[0] != "COMMAND_STATUS_REJECTED" {
		t.Fatalf("cmd-bad statuses = %v", got)
	}
	k.mu.Lock()
	executed, pol := append([]string(nil), k.executed...), k.policy
	k.mu.Unlock()
	if len(executed) != 1 || pol != `{"allow_hosts":["10.0.0.1:443"]}` {
		t.Fatalf("module executed %v with policy %s", executed, pol)
	}

	// The module's response_action event was uploaded, stamped by the runtime.
	cp.waitFor(t, "event upload", func() bool {
		for _, b := range cp.batches {
			for _, e := range b.Events {
				if e.Type == events.ResponseAction && e.CommandID == "cmd-good" && e.Module == "respond" && e.DeviceID == a.DeviceID() {
					return true
				}
			}
		}
		return false
	})

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("run returned %v", err)
	}

	// Restart: no re-enrolment (token already burned), policy restored from
	// disk, and the executed command still cannot replay.
	k2 := &killer{}
	k = k2
	a2 := newAgent("")
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan error, 1)
	go func() { done2 <- a2.Run(ctx2) }()
	cp.waitFor(t, "second hello", func() bool { return len(cp.hellos) == 2 })
	if cp.enrols != 1 || cp.hellos[1].PolicyVersion != "1" {
		t.Fatalf("restart: enrols=%d policy=%q", cp.enrols, cp.hellos[1].PolicyVersion)
	}
	cp.push(controlplane.ServerMessage{Command: good})
	cp.waitFor(t, "replay after restart", func() bool { return len(cp.results) == 4 })
	if r := cp.results[3]; r.Status != "COMMAND_STATUS_REJECTED" || !strings.Contains(r.Detail, "already executed") {
		t.Fatalf("replay after restart: %+v", r)
	}
	cancel2()
	<-done2
}

func TestEnrolRefusesWithoutToken(t *testing.T) {
	cp := newFakeCP(t)
	a, err := New(Config{ServerURL: cp.srv.URL, StateDir: t.TempDir(), RootCAs: cp.rootCAs(),
		Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "no enrolment token") {
		t.Fatalf("expected fail-closed enrolment, got %v", err)
	}
}

func TestUntrustedServerIsRefused(t *testing.T) {
	cp := newFakeCP(t)
	a, err := New(Config{ServerURL: cp.srv.URL, StateDir: t.TempDir(), EnrolmentToken: "single-use-token",
		RootCAs: x509.NewCertPool(), Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if err := a.Enrol(context.Background()); err == nil {
		t.Fatal("enrolled against a server whose certificate is not trusted")
	}
	if cp.enrols != 0 {
		t.Fatal("token reached an untrusted server")
	}
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func TestSignedRuleBundleUpdate(t *testing.T) {
	cp := newFakeCP(t)
	bundle := []byte(`{"bundle_id":"pushed","version":"2","rules":[{"rule_id":"X-1","version":"1","name":"x","severity":"low","status":"active","assert":[]}]}`)
	sum := sha256.Sum256(bundle)
	var tamper bool
	cp.srv.Config.Handler.(*http.ServeMux).HandleFunc("/api/v1/agent-control/artifacts/", cp.authedGet(func(w http.ResponseWriter, r *http.Request) {
		// Signed for this platform and arch (SR-07), over the version asked for.
		version := path.Base(r.URL.Path)
		sig := cp.sign(ArtifactSigningBytes(kindRuleBundle, version, runtime.GOOS, runtime.GOARCH, sum[:]))
		if version == "9" { // signed for another kind: must be refused
			sig = cp.sign(ArtifactSigningBytes(kindYaraSet, version, "", "", sum[:]))
		}
		w.Header().Set("X-SecurityIQ-Artifact-Signature", base64.StdEncoding.EncodeToString(sig))
		if tamper {
			w.Write(append([]byte(nil), bytes.Replace(bundle, []byte("low"), []byte("high"), 1)...))
			return
		}
		w.Write(bundle)
	}))
	state := t.TempDir()
	a, err := New(Config{ServerURL: cp.srv.URL, StateDir: state, EnrolmentToken: "single-use-token",
		RootCAs: cp.rootCAs(), Logger: log.New(io.Discard, "", 0), MaxBackoff: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	defer func() { cancel(); <-done }()
	cp.waitFor(t, "hello", func() bool { return len(cp.hellos) == 1 })

	cp.push(controlplane.ServerMessage{Update: &controlplane.UpdateNotice{Kind: kindRuleBundle, Version: "2", SHA256: sum[:]}})
	cp.waitFor(t, "update status", func() bool { return len(cp.updates) == 1 })
	if s := cp.updates[0]; s.State != "applied" {
		t.Fatalf("status = %+v", s)
	}
	got, _ := os.ReadFile(ArtifactPath(state, kindRuleBundle))
	if !bytes.Equal(got, bundle) {
		t.Fatal("bundle not installed at ArtifactPath")
	}

	tamper = true
	cp.push(controlplane.ServerMessage{Update: &controlplane.UpdateNotice{Kind: kindRuleBundle, Version: "3", SHA256: sum[:]}})
	cp.waitFor(t, "tamper status", func() bool { return len(cp.updates) == 2 })
	if s := cp.updates[1]; s.State != "failed" {
		t.Fatalf("tampered artifact accepted: %+v", s)
	}
	if got, _ := os.ReadFile(ArtifactPath(state, kindRuleBundle)); !bytes.Equal(got, bundle) {
		t.Fatal("tampered artifact replaced the current bundle")
	}
	tamper = false

	// SR-07: the same version again is idempotent; an older one is refused;
	// a signature made for another kind is refused.
	for i, c := range []struct{ version, want string }{{"2", "applied"}, {"1", "failed"}, {"9", "failed"}} {
		cp.push(controlplane.ServerMessage{Update: &controlplane.UpdateNotice{Kind: kindRuleBundle, Version: c.version, SHA256: sum[:]}})
		cp.waitFor(t, "status "+c.version, func() bool { return len(cp.updates) == 3+i })
		if s := cp.updates[2+i]; s.State != c.want {
			t.Fatalf("version %s: status %+v, want %s", c.version, s, c.want)
		}
	}
}

// useP256 switches the fake control plane to an ECDSA P-256 command key
// that signs in the 64-byte r||s form Azure Key Vault returns (decision 8).
func (f *fakeCP) useP256(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	f.cmdKeyBytes = der
	f.sign = func(m []byte) []byte {
		h := sha256.Sum256(m)
		r, s, err := ecdsa.Sign(rand.Reader, priv, h[:])
		if err != nil {
			t.Fatal(err)
		}
		out := make([]byte, 64)
		r.FillBytes(out[:32])
		s.FillBytes(out[32:])
		return out
	}
}

func TestAgentWithP256CommandKey(t *testing.T) {
	cp := newFakeCP(t)
	cp.useP256(t)
	k := &killer{}
	a, err := New(Config{ServerURL: cp.srv.URL, StateDir: t.TempDir(), EnrolmentToken: "single-use-token",
		RootCAs: cp.rootCAs(), Modules: []module.Module{k}, Logger: log.New(io.Discard, "", 0),
		MaxBackoff: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	defer func() { cancel(); <-done }()
	cp.waitFor(t, "hello", func() bool { return len(cp.hellos) == 1 })

	cp.push(controlplane.ServerMessage{Policy: cp.signedPolicy("1", map[string]string{"respond": `{}`})})
	cp.waitFor(t, "policy ack", func() bool { return len(cp.acks) == 1 })
	if len(cp.acks[0].ModuleErrors) != 0 {
		t.Fatalf("P-256 policy refused: %+v", cp.acks[0])
	}
	good := cp.signedCommand("p256-1", command.TerminateProcess, map[string]string{"pid": "4242", "processName": "evil.exe"})
	bad := cp.signedCommand("p256-2", command.TerminateProcess, map[string]string{"pid": "4242", "processName": "evil.exe"})
	bad.Signature[10] ^= 0xff
	cp.push(controlplane.ServerMessage{Command: good})
	cp.push(controlplane.ServerMessage{Command: bad})
	cp.waitFor(t, "two results", func() bool { return len(cp.results) == 2 })
	got := map[string]string{}
	for _, r := range cp.results {
		got[r.CommandID] = r.Status
	}
	if got["p256-1"] != "COMMAND_STATUS_SUCCEEDED" || got["p256-2"] != "COMMAND_STATUS_REJECTED" {
		t.Fatalf("results = %v", got)
	}
}

// The runtime handed to modules offers the control plane's endpoints from
// the configured server URL (SR2-03, respond's isolation agent permit).
func TestModulesGetControlPlaneEndpoints(t *testing.T) {
	cp := newFakeCP(t)
	a, err := New(Config{ServerURL: cp.srv.URL, StateDir: t.TempDir(), RootCAs: cp.rootCAs(),
		Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close() // an open replay log stops TempDir cleanup on Windows
	rt, ok := a.host.ForModule(probeModule("respond")).(module.ControlPlaneEndpoints)
	if !ok {
		t.Fatal("module runtime lacks module.ControlPlaneEndpoints")
	}
	eps, err := rt.ControlPlaneEndpoints(context.Background())
	if err != nil || len(eps) != 1 || "https://"+eps[0].String() != cp.srv.URL {
		t.Fatalf("endpoints %v %v, want %s", eps, err, cp.srv.URL)
	}
}

type probeModule string

func (p probeModule) Name() string                              { return string(p) }
func (probeModule) Supported() error                            { return nil }
func (probeModule) Start(context.Context, module.Runtime) error { return nil }
func (probeModule) Stop(context.Context) error                  { return nil }
func (probeModule) Health() module.Health                       { return module.Health{State: module.Healthy} }

// The runtime routes automatic quarantine (decision 10) to the registry,
// which fails closed when no quarantine provider is registered.
func TestModulesLocalQuarantineIsRoutedAndFailsClosed(t *testing.T) {
	cp := newFakeCP(t)
	a, err := New(Config{ServerURL: cp.srv.URL, StateDir: t.TempDir(), RootCAs: cp.rootCAs(),
		Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close() // an open replay log stops TempDir cleanup on Windows
	if a.host.Quarantine == nil {
		t.Fatal("host has no quarantine route")
	}
	rt, ok := a.host.ForModule(probeModule("prevent")).(module.LocalQuarantine)
	if !ok {
		t.Fatal("module runtime lacks module.LocalQuarantine")
	}
	d := module.Detection{Name: "SIQ_Test_Marker", Severity: "high"}
	if _, err := rt.QuarantineDetected(context.Background(), "/tmp/x", strings.Repeat("a", 64), d); !errors.Is(err, module.ErrNoQuarantine) {
		t.Fatalf("no provider registered: err = %v", err)
	}
}
