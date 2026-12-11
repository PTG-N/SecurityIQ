package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/agent"
	"github.com/securityiq/agent/internal/controlplane"
	"github.com/securityiq/agent/internal/events"
)

const apiPrefix = "/api/v1/agent-control/"

// serveOptions configures `devcp serve`.
type serveOptions struct {
	Dir              string
	Addr             string // agent API (HTTPS, mTLS)
	AdminAddr        string // admin API for the CLI; loopback only, always
	Hosts            []string
	KeyAlg           string
	Token            string
	AllowNonLoopback bool
	PollHold         time.Duration // how long a session long poll is held (25 s)
	Out              io.Writer
	// HideTokens keeps enrolment tokens out of Out (they stay in the 0600
	// enrolment.token file and `devcp token`). Set when Out is not a
	// terminal, so logs and send-back folders never hold a token.
	HideTokens bool
	// Now, in tests, replaces the clock that decides which command key
	// signs (rotate-key). Default time.Now.
	Now func() time.Time
}

// device is one enrolled agent as devcp knows it.
type device struct {
	DeviceID          string                      `json:"device_id"`
	Hostname          string                      `json:"hostname"`
	Platform          string                      `json:"platform"`
	AgentVersion      string                      `json:"agent_version"`
	KeyBackend        string                      `json:"key_backend"`
	PublicKey         string                      `json:"public_key"` // hex Ed25519
	EnrolledAt        time.Time                   `json:"enrolled_at"`
	LastSeen          time.Time                   `json:"last_seen"`
	PolicyVersion     string                      `json:"policy_version"`
	CommandKeySHA256  string                      `json:"command_key_sha256,omitempty"` // as last reported
	SupportedCommands []string                    `json:"supported_commands,omitempty"`
	Modules           []controlplane.ModuleHealth `json:"modules,omitempty"`
	CPUPercent        float64                     `json:"cpu_percent"`
	RSSBytes          uint64                      `json:"rss_bytes"`
	SpoolDepth        uint32                      `json:"spool_depth"`
	Isolated          bool                        `json:"isolated"`
	Posture           *postureView                `json:"posture,omitempty"`
}

// record is one line of results.jsonl: a command result, a policy ack or an
// update status reported by an agent (or a devcp-side expiry).
type record struct {
	At           time.Time                   `json:"at"`
	DeviceID     string                      `json:"device_id"`
	Kind         string                      `json:"kind"` // command_result | policy_ack | update_status
	Result       *controlplane.CommandResult `json:"result,omitempty"`
	PolicyAck    *controlplane.PolicyAck     `json:"policy_ack,omitempty"`
	UpdateStatus *controlplane.UpdateStatus  `json:"update_status,omitempty"`
}

type server struct {
	opts       serveOptions
	keys       *keyset
	adminToken string

	mu        sync.Mutex
	token     string
	devices   map[string]*device
	queues    map[string][]controlplane.ServerMessage
	wake      map[string]chan struct{}
	records   []record
	polVer    uint64
	eventsLog *os.File
	resLog    *os.File
	// postureLog is posture.jsonl: every full posture report received.
	postureLog *os.File
	out        sync.Mutex
	// upMu serialises artefact upload handling (upload.go).
	upMu sync.Mutex
	// uploadFault, in tests, may fail a chunk POST with a status code.
	uploadFault func(commandID string, index int) int
	// testRotations, in tests, replaces the next key_rotation sent to a
	// device (forged and replayed rotations). Nothing else sets it.
	testRotations map[string]*controlplane.KeyRotation

	agentLn, adminLn   net.Listener
	agentSrv, adminSrv *http.Server
}

// newServer prepares state, keys and listeners. It does not serve yet.
func newServer(o serveOptions) (*server, error) {
	if err := refuseProduction(); err != nil {
		return nil, err
	}
	if o.Out == nil {
		o.Out = os.Stdout
	}
	if o.PollHold <= 0 {
		o.PollHold = 25 * time.Second
	}
	if o.KeyAlg == "" {
		o.KeyAlg = "p256"
	}
	if err := checkListenAddr(o.Addr, o.AllowNonLoopback); err != nil {
		return nil, err
	}
	if !isLoopbackAddr(o.AdminAddr) {
		return nil, fmt.Errorf("-admin-addr %q: the admin API only ever listens on loopback", o.AdminAddr)
	}
	fmt.Fprint(o.Out, banner)
	keys, err := loadOrCreateKeys(o.Dir, o.KeyAlg, o.Hosts, o.Out)
	if err != nil {
		return nil, err
	}
	if o.Now != nil {
		keys.now = o.Now
	}
	s := &server{opts: o, keys: keys, devices: map[string]*device{},
		queues: map[string][]controlplane.ServerMessage{}, wake: map[string]chan struct{}{}}
	// Release every file and listener opened below if a later step fails:
	// Windows cannot delete a directory while a log in it is open.
	ok := false
	defer func() {
		if !ok {
			s.close()
		}
	}()
	if err := s.loadState(); err != nil {
		return nil, err
	}
	s.token = o.Token
	if s.token == "" {
		s.token = randomToken()
	}
	if err := writeFile0600(filepath.Join(o.Dir, "enrolment.token"), []byte(s.token+"\n")); err != nil {
		return nil, err
	}
	s.adminToken = randomToken()
	if err := writeFile0600(filepath.Join(o.Dir, "admin.token"), []byte(s.adminToken+"\n")); err != nil {
		return nil, err
	}
	if s.eventsLog, err = openAppend(filepath.Join(o.Dir, "events.jsonl")); err != nil {
		return nil, err
	}
	if s.resLog, err = openAppend(filepath.Join(o.Dir, "results.jsonl")); err != nil {
		return nil, err
	}
	if s.postureLog, err = openAppend(filepath.Join(o.Dir, "posture.jsonl")); err != nil {
		return nil, err
	}

	pool := x509.NewCertPool()
	pool.AddCert(keys.caCert)
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{keys.serverTLS},
		// Enrolment is the only call without a client certificate; every
		// other handler requires one (authed), verified against our CA here.
		ClientAuth: tls.VerifyClientCertIfGiven,
		ClientCAs:  pool,
		NextProtos: []string{"h2", "http/1.1"},
	}
	mux := http.NewServeMux()
	mux.HandleFunc(apiPrefix+"enrol", s.handleEnrol)
	mux.HandleFunc(apiPrefix+"renew", s.authed(s.handleRenew))
	mux.HandleFunc(apiPrefix+"session", s.authed(s.handleSession))
	mux.HandleFunc(apiPrefix+"events", s.authed(s.handleEvents))
	mux.HandleFunc(apiPrefix+"artifacts/", s.handleArtifact)
	mux.HandleFunc(apiPrefix+"artefact-uploads/", s.handleUpload)
	// Posture reports on the authenticated agent-control route (SR-01).
	mux.HandleFunc(controlplane.PostureReportPath, s.authed(s.handlePostureReport))

	if s.agentLn, err = net.Listen("tcp", o.Addr); err != nil {
		return nil, err
	}
	s.agentSrv = &http.Server{Handler: mux, TLSConfig: tlsCfg, ReadHeaderTimeout: 10 * time.Second}
	if s.adminLn, err = net.Listen("tcp", o.AdminAddr); err != nil {
		return nil, err
	}
	if err := writeFile0600(filepath.Join(o.Dir, "admin.addr"), []byte(s.adminLn.Addr().String()+"\n")); err != nil {
		return nil, err
	}
	s.adminSrv = &http.Server{Handler: s.adminMux(), ReadHeaderTimeout: 10 * time.Second}
	ok = true
	return s, nil
}

// close releases the listeners and log files that are open. It is used
// when newServer fails part-way, after Serve, and by tests that build a
// server without serving it.
func (s *server) close() {
	for _, ln := range []net.Listener{s.agentLn, s.adminLn} {
		if ln != nil {
			ln.Close()
		}
	}
	for _, f := range []*os.File{s.eventsLog, s.resLog, s.postureLog} {
		if f != nil {
			f.Close()
		}
	}
}

const banner = `
==================================================================
   TEST CONTROL PLANE - NOT FOR PRODUCTION
   devcp skips the decision gates and keeps its keys in files.
   Use it only on a disposable test VM.
==================================================================
`

// URL is the agent API base URL.
func (s *server) URL() string {
	host, port, _ := net.SplitHostPort(s.agentLn.Addr().String())
	if ip := net.ParseIP(host); ip == nil || ip.IsUnspecified() {
		host = "127.0.0.1"
		if len(s.opts.Hosts) > 0 {
			host = s.opts.Hosts[0]
		}
	}
	return "https://" + net.JoinHostPort(host, port)
}

// Serve runs both listeners until ctx is cancelled.
func (s *server) Serve(ctx context.Context) error {
	errc := make(chan error, 2)
	go func() { errc <- s.agentSrv.ServeTLS(s.agentLn, "", "") }()
	go func() { errc <- s.adminSrv.Serve(s.adminLn) }()
	go s.expireLoop(ctx)
	s.printInstructions()
	var err error
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = s.agentSrv.Shutdown(sctx)
	_ = s.adminSrv.Shutdown(sctx)
	s.close()
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}

func (s *server) printInstructions() {
	ca, _ := filepath.Abs(filepath.Join(s.opts.Dir, caCertFile))
	s.mu.Lock()
	tok := s.token
	s.mu.Unlock()
	if s.opts.HideTokens {
		tok = "<hidden: run 'devcp token'>"
	}
	fmt.Fprintf(s.opts.Out, `
devcp is listening.
  agent API     %s   (command key %s)
  admin API     http://%s   (loopback only, token in %s)
  CA to pin     %s
  enrolment token (single use; a new one is printed after each enrolment):
                %s

Start the agent in an elevated shell, from agent/securityiq-agent:
%s
TEST MODE: approval_ref values are dummy UUIDs; the decision gates are skipped.
`, s.URL(), s.keys.alg(), s.adminLn.Addr(), filepath.Join(s.opts.Dir, "admin.token"), ca, tok, agentCommandLines(s.URL(), ca, tok))
}

// agentCommandLines is exactly what the user types to run the agent
// against devcp; the flags are cmd/agent's: --server, --ca, --state, with
// the token in SECURITYIQ_ENROLMENT_SECRET.
func agentCommandLines(url, ca, token string) string {
	return fmt.Sprintf(`  Windows PowerShell (Run as administrator):
    $env:SECURITYIQ_ENROLMENT_SECRET = "%[3]s"
    .\securityiq-agent.exe serve --server %[1]s --ca "%[2]s" --state C:\siq-test\agent-state
  macOS / Linux:
    sudo env SECURITYIQ_ENROLMENT_SECRET=%[3]s ./securityiq-agent serve --server %[1]s --ca "%[2]s" --state /var/tmp/siq-agent-state
`, url, ca, token)
}

func (s *server) say(format string, a ...interface{}) {
	s.out.Lock()
	defer s.out.Unlock()
	fmt.Fprintf(s.opts.Out, time.Now().Format("15:04:05")+" "+format+"\n", a...)
}

// ── State ────────────────────────────────────────────────────────────────

func (s *server) loadState() error {
	raw, err := os.ReadFile(filepath.Join(s.opts.Dir, "devices.json"))
	if err == nil {
		var list []*device
		if err := json.Unmarshal(raw, &list); err != nil {
			return fmt.Errorf("devices.json: %w", err)
		}
		for _, d := range list {
			s.devices[d.DeviceID] = d
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if raw, err := os.ReadFile(filepath.Join(s.opts.Dir, "policy.version")); err == nil {
		fmt.Sscanf(strings.TrimSpace(string(raw)), "%d", &s.polVer)
	}
	return nil
}

// saveDevicesLocked persists the device list. Caller holds s.mu.
func (s *server) saveDevicesLocked() {
	raw, _ := json.MarshalIndent(s.sortedDevicesLocked(), "", "  ")
	if err := writeFile0600(filepath.Join(s.opts.Dir, "devices.json"), raw); err != nil {
		s.say("WARN could not save devices.json: %v", err)
	}
}

func (s *server) sortedDevicesLocked() []*device {
	out := make([]*device, 0, len(s.devices))
	for _, d := range s.devices {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].EnrolledAt.Before(out[j].EnrolledAt) })
	return out
}

func policyPath(dir, deviceID string) string {
	return filepath.Join(dir, "policies", deviceID+".json")
}

func (s *server) storedPolicy(deviceID string) *controlplane.WirePolicy {
	raw, err := os.ReadFile(policyPath(s.opts.Dir, deviceID))
	if err != nil {
		return nil
	}
	var w controlplane.WirePolicy
	if json.Unmarshal(raw, &w) != nil {
		return nil
	}
	return &w
}

func (s *server) appendRecord(r record) {
	s.mu.Lock()
	s.records = append(s.records, r)
	s.mu.Unlock()
	line, _ := json.Marshal(r)
	s.out.Lock()
	_, _ = s.resLog.Write(append(line, '\n'))
	s.out.Unlock()
	s.say("%s", summariseRecord(r))
}

// ── Queue ────────────────────────────────────────────────────────────────

func (s *server) push(deviceID string, m controlplane.ServerMessage) {
	s.mu.Lock()
	s.queues[deviceID] = append(s.queues[deviceID], m)
	ch := s.wakeLocked(deviceID)
	s.mu.Unlock()
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (s *server) wakeLocked(deviceID string) chan struct{} {
	ch := s.wake[deviceID]
	if ch == nil {
		ch = make(chan struct{}, 1)
		s.wake[deviceID] = ch
	}
	return ch
}

// take pops the device's queue, dropping commands that expired before
// delivery (the real server marks them expired and never sends them).
func (s *server) take(deviceID string) []controlplane.ServerMessage {
	s.mu.Lock()
	msgs := s.queues[deviceID]
	delete(s.queues, deviceID)
	s.mu.Unlock()
	var out []controlplane.ServerMessage
	for _, m := range msgs {
		if m.Command != nil && time.Now().After(m.Command.ExpiresAt) {
			s.expire(deviceID, m.Command.ID, string(m.Command.Type))
			continue
		}
		out = append(out, m)
	}
	return out
}

func (s *server) expire(deviceID, id, typ string) {
	s.appendRecord(record{At: time.Now().UTC(), DeviceID: deviceID, Kind: "command_result",
		Result: &controlplane.CommandResult{CommandID: id, Type: typ, Status: "COMMAND_STATUS_EXPIRED",
			Detail: "devcp: expired before the agent collected it; never sent", FinishedAt: time.Now().UTC()}})
}

func (s *server) expireLoop(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		type exp struct{ dev, id, typ string }
		var gone []exp
		s.mu.Lock()
		for dev, q := range s.queues {
			kept := q[:0]
			for _, m := range q {
				if m.Command != nil && time.Now().After(m.Command.ExpiresAt) {
					gone = append(gone, exp{dev, m.Command.ID, string(m.Command.Type)})
					continue
				}
				kept = append(kept, m)
			}
			s.queues[dev] = kept
		}
		s.mu.Unlock()
		for _, e := range gone {
			s.expire(e.dev, e.id, e.typ)
		}
	}
}

// ── Agent API ────────────────────────────────────────────────────────────

const maxBody = 8 << 20

// readSigned reads the body and checks the Ed25519 request signature with
// the key in X-SecurityIQ-PublicKey.
func readSigned(w http.ResponseWriter, r *http.Request) ([]byte, ed25519.PublicKey, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
		return nil, nil, false
	}
	pub, err1 := hex.DecodeString(r.Header.Get("X-SecurityIQ-PublicKey"))
	sig, err2 := hex.DecodeString(r.Header.Get("X-SecurityIQ-Signature"))
	if err1 != nil || err2 != nil || len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, body, sig) {
		http.Error(w, "unauthorised", http.StatusUnauthorized)
		return nil, nil, false
	}
	return body, pub, true
}

// deviceForRequest checks the mTLS client certificate (verified against the
// devcp CA by the TLS layer), that its CN names the device in the header and
// that header and certificate keys are the key recorded at enrolment.
func (s *server) deviceForRequest(r *http.Request, pub ed25519.PublicKey) (*device, bool) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		return nil, false
	}
	leaf := r.TLS.PeerCertificates[0]
	id := r.Header.Get("X-SecurityIQ-Device")
	if leaf.Subject.CommonName != id {
		return nil, false
	}
	certKey, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok || !certKey.Equal(pub) {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.devices[id]
	if d == nil || d.PublicKey != hex.EncodeToString(pub) {
		return nil, false
	}
	return d, true
}

func (s *server) authed(next func(http.ResponseWriter, *http.Request, *device, []byte)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, pub, ok := readSigned(w, r)
		if !ok {
			return
		}
		d, ok := s.deviceForRequest(r, pub)
		if !ok {
			http.Error(w, "unauthorised", http.StatusUnauthorized)
			return
		}
		next(w, r, d, body)
	}
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (s *server) handleEnrol(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, pub, ok := readSigned(w, r)
	if !ok {
		return
	}
	var req controlplane.EnrolRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !bytes.Equal(pub, req.PublicKey) {
		http.Error(w, "unauthorised", http.StatusUnauthorized)
		return
	}
	s.mu.Lock()
	tokOK := s.token != "" && subtle.ConstantTimeCompare([]byte(req.EnrolmentToken), []byte(s.token)) == 1
	s.mu.Unlock()
	if !tokOK {
		s.say("ENROL refused for %s (%s): wrong or already used token", req.DeviceID, req.Hostname)
		writeJSON(w, controlplane.EnrolResponse{Accepted: false, Message: "enrolment token not valid"})
		return
	}
	blk, _ := pem.Decode(req.CSR)
	if blk == nil {
		http.Error(w, "bad csr", http.StatusBadRequest)
		return
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil || csr.CheckSignature() != nil || csr.Subject.CommonName != req.DeviceID || req.DeviceID == "" {
		http.Error(w, "bad csr", http.StatusBadRequest)
		return
	}
	csrKey, ok := csr.PublicKey.(ed25519.PublicKey)
	if !ok || !csrKey.Equal(ed25519.PublicKey(req.PublicKey)) {
		http.Error(w, "csr key mismatch", http.StatusBadRequest)
		return
	}
	certPEM, notAfter, err := s.keys.issueClientCert(req.DeviceID, csrKey)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.mu.Lock()
	if subtle.ConstantTimeCompare([]byte(req.EnrolmentToken), []byte(s.token)) != 1 {
		s.mu.Unlock() // burned by a concurrent enrolment
		writeJSON(w, controlplane.EnrolResponse{Accepted: false, Message: "enrolment token not valid"})
		return
	}
	s.token = randomToken() // single use: burn and issue the next one
	next := s.token
	s.devices[req.DeviceID] = &device{DeviceID: req.DeviceID, Hostname: req.Hostname, Platform: req.Platform,
		AgentVersion: req.AgentVersion, KeyBackend: req.KeyBackend, PublicKey: hex.EncodeToString(req.PublicKey),
		EnrolledAt: time.Now().UTC(), LastSeen: time.Now().UTC()}
	s.saveDevicesLocked()
	s.mu.Unlock()
	_ = writeFile0600(filepath.Join(s.opts.Dir, "enrolment.token"), []byte(next+"\n"))
	writeJSON(w, controlplane.EnrolResponse{Accepted: true, TenantID: "devcp-test-tenant",
		ClientCertificate: certPEM, CommandPublicKey: s.keys.activePub(), CertificateExpiresAt: notAfter.UTC()})
	shown := next
	if s.opts.HideTokens {
		shown = "<hidden: run 'devcp token'>"
	}
	s.say("ENROL %s (%s, %s, agent %s) enrolled; next enrolment token: %s",
		req.DeviceID, req.Hostname, req.Platform, req.AgentVersion, shown)
}

func (s *server) handleRenew(w http.ResponseWriter, _ *http.Request, d *device, body []byte) {
	var req controlplane.RenewRequest
	if json.Unmarshal(body, &req) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	blk, _ := pem.Decode(req.CSR)
	if blk == nil {
		http.Error(w, "bad csr", http.StatusBadRequest)
		return
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil || csr.CheckSignature() != nil || csr.Subject.CommonName != d.DeviceID {
		http.Error(w, "bad csr", http.StatusBadRequest)
		return
	}
	key, ok := csr.PublicKey.(ed25519.PublicKey)
	if !ok || hex.EncodeToString(key) != d.PublicKey {
		http.Error(w, "csr key mismatch", http.StatusBadRequest)
		return
	}
	certPEM, notAfter, err := s.keys.issueClientCert(d.DeviceID, key)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, controlplane.RenewResponse{ClientCertificate: certPEM, CertificateExpiresAt: notAfter.UTC()})
	s.say("RENEW %s certificate renewed", d.DeviceID)
}

func (s *server) handleSession(w http.ResponseWriter, r *http.Request, d *device, body []byte) {
	var req controlplane.SessionRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	now := time.Now().UTC()
	s.mu.Lock()
	d.LastSeen = now
	keyChanged := req.CommandKeySHA256 != "" && d.CommandKeySHA256 != "" && req.CommandKeySHA256 != d.CommandKeySHA256
	if req.CommandKeySHA256 != d.CommandKeySHA256 {
		d.CommandKeySHA256 = req.CommandKeySHA256
		s.saveDevicesLocked()
	}
	hb := req.Heartbeat
	d.Modules, d.CPUPercent, d.RSSBytes, d.SpoolDepth, d.Isolated = hb.Modules, hb.CPUPercent, hb.RSSBytes, hb.SpoolDepth, hb.Isolated
	if h := req.Hello; h != nil {
		d.AgentVersion, d.PolicyVersion, d.SupportedCommands = h.AgentVersion, h.PolicyVersion, h.SupportedCommands
		s.saveDevicesLocked()
	}
	s.mu.Unlock()

	if h := req.Hello; h != nil {
		s.say("HELLO %s agent %s, policy %q, modules %v", d.DeviceID, h.AgentVersion, h.PolicyVersion, h.Modules)
		// The real server resends the current policy when the agent
		// announces an older one (this is what REFRESH_POLICY triggers).
		if p := s.storedPolicy(d.DeviceID); p != nil && p.Version != h.PolicyVersion {
			s.push(d.DeviceID, controlplane.ServerMessage{Policy: p})
		}
	}
	if keyChanged {
		s.say("KEY %s now uses command key %s", d.DeviceID, shortHash(req.CommandKeySHA256))
		s.resignPolicy(d.DeviceID)
	}
	for i := range req.CommandResults {
		res := req.CommandResults[i]
		s.appendRecord(record{At: now, DeviceID: d.DeviceID, Kind: "command_result", Result: &res})
	}
	if a := req.PolicyAck; a != nil {
		s.mu.Lock()
		if len(a.ModuleErrors) == 0 {
			d.PolicyVersion = a.Version
		}
		s.mu.Unlock()
		s.appendRecord(record{At: now, DeviceID: d.DeviceID, Kind: "policy_ack", PolicyAck: a})
	}
	for i := range req.UpdateStatus {
		u := req.UpdateStatus[i]
		s.appendRecord(record{At: now, DeviceID: d.DeviceID, Kind: "update_status", UpdateStatus: &u})
	}

	msgs := s.take(d.DeviceID)
	if len(msgs) == 0 {
		s.mu.Lock()
		ch := s.wakeLocked(d.DeviceID)
		s.mu.Unlock()
		t := time.NewTimer(s.opts.PollHold)
		select {
		case <-ch:
			msgs = s.take(d.DeviceID)
		case <-t.C:
		case <-r.Context().Done():
			t.Stop()
			return
		}
		t.Stop()
	}
	for _, m := range msgs {
		switch {
		case m.Command != nil:
			s.say("SENT %s command %s %s", d.DeviceID, m.Command.Type, m.Command.ID)
		case m.Policy != nil:
			s.say("SENT %s policy version %s", d.DeviceID, m.Policy.Version)
		case m.Update != nil:
			s.say("SENT %s update notice %s/%s", d.DeviceID, m.Update.Kind, m.Update.Version)
		}
	}
	if msgs == nil {
		msgs = []controlplane.ServerMessage{}
	}
	resp := controlplane.SessionResponse{Messages: msgs}
	rot, err := s.keys.rotationFor(d.DeviceID, req.CommandKeySHA256)
	if err != nil {
		s.say("WARN key rotation for %s: %v", d.DeviceID, err)
	}
	if extra := s.takeTestRotation(d.DeviceID); extra != nil {
		rot = extra
	}
	if rot != nil {
		resp.KeyRotation = rot
		s.say("SENT %s key rotation to %s (not_before %s)", d.DeviceID, shortHash(agent.KeySHA256(rot.NewPublicKey)),
			time.Unix(int64(rot.NotBefore), 0).UTC().Format(time.RFC3339))
	}
	writeJSON(w, resp)
}

func shortHash(h string) string {
	if len(h) > 16 {
		return h[:16]
	}
	return h
}

// resignPolicy re-sends the device's policy in force, same version, signed
// by the key now in force, so it still verifies after the old key's grace
// period (WIRE.md "Command key rotation").
func (s *server) resignPolicy(deviceID string) {
	p := s.storedPolicy(deviceID)
	if p == nil {
		return
	}
	doc := p.Document()
	sig, err := s.keys.sign(doc.SigningBytes())
	if err != nil {
		s.say("WARN re-signing policy for %s: %v", deviceID, err)
		return
	}
	p.Signature = sig
	raw, _ := json.MarshalIndent(p, "", "  ")
	if err := writeFile0600(policyPath(s.opts.Dir, deviceID), raw); err != nil {
		s.say("WARN %v", err)
	}
	s.push(deviceID, controlplane.ServerMessage{Policy: p})
	s.say("QUEUED %s policy version %s re-signed with the current command key", deviceID, p.Version)
}

// takeTestRotation returns a key_rotation queued by a test (forged or
// replayed messages), once.
func (s *server) takeTestRotation(deviceID string) *controlplane.KeyRotation {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.testRotations[deviceID]
	delete(s.testRotations, deviceID)
	return r
}

func (s *server) handleEvents(w http.ResponseWriter, _ *http.Request, d *device, body []byte) {
	var b events.Batch
	if err := json.Unmarshal(body, &b); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var ack controlplane.UploadAck
	var lines bytes.Buffer
	for i := range b.Events {
		e := b.Events[i]
		if e.DeviceID != d.DeviceID {
			ack.Rejected++
			ack.RejectionReasons = append(ack.RejectionReasons, "event for another device")
			continue
		}
		if err := e.Validate(); err != nil {
			ack.Rejected++
			ack.RejectionReasons = append(ack.RejectionReasons, err.Error())
			continue
		}
		ack.Accepted++
		line, _ := json.Marshal(e)
		lines.Write(line)
		lines.WriteByte('\n')
		s.say("%s", summariseEvent(e))
	}
	s.out.Lock()
	_, _ = s.eventsLog.Write(lines.Bytes())
	s.out.Unlock()
	if ack.Rejected > 0 {
		s.say("EVENTS %s: %d rejected: %v", d.DeviceID, ack.Rejected, ack.RejectionReasons)
	}
	writeJSON(w, ack)
}

var (
	kindRe    = regexp.MustCompile(`^ARTIFACT_KIND_[A-Z_]{1,40}$`)
	versionRe = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$`)
)

const (
	kindManifest = "ARTIFACT_KIND_SOFTWARE_MANIFEST"
	kindPackage  = "ARTIFACT_KIND_SOFTWARE_PACKAGE"
	maxArtifact  = 200 << 20
	// maxPackageFile matches the agent's default package cap (2 GB).
	maxPackageFile = agent.DefaultMaxPackageBytes
)

// servePackage streams a software package from disk. It carries no
// signature of its own: the agent accepts the bytes only when their size and
// SHA-256 match the signed manifest (WIRE.md "Software packages"), so devcp
// never reads the whole package into memory.
func (s *server) servePackage(w http.ResponseWriter, r *http.Request, d *device, version string) {
	path := filepath.Join(s.opts.Dir, "artifacts", kindPackage, version)
	f, err := os.Open(path)
	if err != nil {
		s.say("ARTIFACT %s asked for %s/%s: not found in %s", d.DeviceID, kindPackage, version, filepath.Join(s.opts.Dir, "artifacts"))
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxPackageFile {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	n, err := io.Copy(w, f)
	if err != nil {
		s.say("ARTIFACT %s %s/%s: stopped after %d of %d bytes: %v", d.DeviceID, kindPackage, version, n, st.Size(), err)
		return
	}
	s.say("ARTIFACT %s fetched %s/%s (%d bytes streamed, platform=%s arch=%s)", d.DeviceID, kindPackage, version, n,
		r.URL.Query().Get("platform"), r.URL.Query().Get("arch"))
}

// handleArtifact serves <dir>/artifacts/<KIND>/<version>, signed on the fly
// with the command key over agent.ArtifactSigningBytes (software manifests
// with their own domain).
func (s *server) handleArtifact(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	pub, err1 := hex.DecodeString(r.Header.Get("X-SecurityIQ-PublicKey"))
	sig, err2 := hex.DecodeString(r.Header.Get("X-SecurityIQ-Signature"))
	if err1 != nil || err2 != nil || len(pub) != ed25519.PublicKeySize ||
		!ed25519.Verify(pub, []byte(r.URL.RequestURI()), sig) {
		http.Error(w, "unauthorised", http.StatusUnauthorized)
		return
	}
	d, ok := s.deviceForRequest(r, pub)
	if !ok {
		http.Error(w, "unauthorised", http.StatusUnauthorized)
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, apiPrefix+"artifacts/"), "/")
	if len(parts) != 2 || !kindRe.MatchString(parts[0]) || !versionRe.MatchString(parts[1]) {
		http.NotFound(w, r)
		return
	}
	kind, version := parts[0], parts[1]
	if kind == kindPackage {
		s.servePackage(w, r, d, version)
		return
	}
	data, err := readLimited(filepath.Join(s.opts.Dir, "artifacts", kind, version), maxArtifact)
	if err != nil {
		s.say("ARTIFACT %s asked for %s/%s: not found in %s", d.DeviceID, kind, version, filepath.Join(s.opts.Dir, "artifacts"))
		http.NotFound(w, r)
		return
	}
	// Manifests keep their own domain; every other kind is signed over
	// ArtifactSigningBytes (WIRE.md, SR-07). devcp artefacts are not
	// platform-specific, so platform and arch are "" (any).
	var signed []byte
	if kind == kindManifest {
		signed = agent.ManifestSigningBytes(data)
	} else {
		sum := sha256.Sum256(data)
		signed = agent.ArtifactSigningBytes(kind, version, "", "", sum[:])
	}
	asig, err := s.keys.sign(signed)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("X-SecurityIQ-Artifact-Signature", base64.StdEncoding.EncodeToString(asig))
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(data)
	s.say("ARTIFACT %s fetched %s/%s (%d bytes, platform=%s arch=%s)", d.DeviceID, kind, version, len(data),
		r.URL.Query().Get("platform"), r.URL.Query().Get("arch"))
}

func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > limit {
		return nil, errors.New("not a regular file within the size limit")
	}
	return io.ReadAll(io.LimitReader(f, limit))
}

// sha256File hashes a file of at most limit bytes without reading it into
// memory.
func sha256File(path string, limit int64) ([]byte, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > limit {
		return nil, 0, errors.New("not a regular file within the size limit")
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, limit+1))
	if err != nil {
		return nil, 0, err
	}
	if n > limit {
		return nil, 0, errors.New("file grew past the size limit")
	}
	return h.Sum(nil), n, nil
}

// ── Helpers ──────────────────────────────────────────────────────────────

func randomToken() string {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

// dummyUUID is a random v4 UUID used as approval_ref in test mode.
func dummyUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func openAppend(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(path, 0o600)
	return f, nil
}

// refuseProduction is the production marker check.
func refuseProduction() error {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("SECURITYIQ_ENV")), "production") {
		return errors.New("SECURITYIQ_ENV=production: devcp is a test control plane and refuses to run here")
	}
	return nil
}

// isLoopbackAddr reports whether host:port binds only to loopback.
func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func checkListenAddr(addr string, allow bool) error {
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return fmt.Errorf("-addr %q: %v", addr, err)
	}
	if !isLoopbackAddr(addr) && !allow {
		return fmt.Errorf("-addr %q is not a loopback address; devcp is a test server: add -i-understand-this-is-a-test-server to listen on it", addr)
	}
	return nil
}
