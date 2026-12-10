package main

import (
	"bytes"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/controlplane"
	"github.com/securityiq/agent/internal/policy"
)

// Admin API: loopback HTTP for the devcp CLI, bearer token from
// <dir>/admin.token. It has no endpoint that accepts keys, certificates or
// anything executable: only catalogue commands, policy JSON and references
// to artefacts already in <dir>/artifacts. rotate-key generates a new
// command key itself; it never takes one.

type sendRequest struct {
	Device   string            `json:"device"`
	Type     string            `json:"type"`
	Params   map[string]string `json:"params"`
	Lifetime int               `json:"lifetime_seconds"`
}

type sendResponse struct {
	Command command.Command `json:"command"`
	Note    string          `json:"note"`
}

type policyRequest struct {
	Device   string                     `json:"device"`
	Sections map[string]json.RawMessage `json:"sections"`
}

type updateRequest struct {
	Device  string `json:"device"`
	Kind    string `json:"kind"`
	Version string `json:"version"`
}

func (s *server) adminMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/devices", s.adminAuth(s.adminDevices))
	mux.HandleFunc("/admin/commands", s.adminAuth(s.adminSend))
	mux.HandleFunc("/admin/policy", s.adminAuth(s.adminPolicy))
	mux.HandleFunc("/admin/update", s.adminAuth(s.adminUpdate))
	mux.HandleFunc("/admin/rotate-key", s.adminAuth(s.adminRotateKey))
	mux.HandleFunc("/admin/records", s.adminAuth(s.adminRecords))
	mux.HandleFunc("/admin/token", s.adminAuth(s.adminTokenHandler))
	mux.HandleFunc("/admin/status", s.adminAuth(s.adminStatusHandler))
	return mux
}

func (s *server) adminAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.adminToken)) != 1 {
			http.Error(w, "unauthorised", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func adminError(w http.ResponseWriter, code int, format string, a ...interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": fmt.Sprintf(format, a...)})
}

func decodeAdmin(w http.ResponseWriter, r *http.Request, v interface{}) bool {
	if r.Method != http.MethodPost {
		adminError(w, http.StatusMethodNotAllowed, "POST only")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		adminError(w, http.StatusBadRequest, "bad request: %v", err)
		return false
	}
	return true
}

// resolveDevice accepts "first" (earliest enrolled), a device id, a unique
// id prefix or a unique hostname.
func (s *server) resolveDevice(ref string) (*device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.sortedDevicesLocked()
	if len(list) == 0 {
		return nil, fmt.Errorf("no device has enrolled yet")
	}
	if ref == "first" || ref == "" {
		return list[0], nil
	}
	if d := s.devices[ref]; d != nil {
		return d, nil
	}
	var hits []*device
	for _, d := range list {
		if strings.HasPrefix(strings.ToUpper(d.DeviceID), strings.ToUpper(ref)) || strings.EqualFold(d.Hostname, ref) {
			hits = append(hits, d)
		}
	}
	if len(hits) == 1 {
		return hits[0], nil
	}
	if len(hits) > 1 {
		return nil, fmt.Errorf("%q matches %d devices; use the full device id", ref, len(hits))
	}
	return nil, fmt.Errorf("no device matches %q (try `devcp devices`)", ref)
}

func (s *server) adminDevices(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	list := s.sortedDevicesLocked()
	out := make([]device, len(list))
	for i, d := range list {
		out[i] = *d
	}
	s.mu.Unlock()
	writeJSON(w, out)
}

func (s *server) adminTokenHandler(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	tok := s.token
	s.mu.Unlock()
	writeJSON(w, map[string]string{"enrolment_token": tok})
}

// serverStatus is what a script needs to start an agent against this devcp:
// the agent URL, the CA to pin and the current enrolment token.
type serverStatus struct {
	AgentURL       string `json:"agent_url"`
	CAPath         string `json:"ca_path"`
	EnrolmentToken string `json:"enrolment_token"`
}

func (s *server) adminStatusHandler(w http.ResponseWriter, _ *http.Request) {
	ca, _ := filepath.Abs(filepath.Join(s.opts.Dir, caCertFile))
	s.mu.Lock()
	tok := s.token
	s.mu.Unlock()
	writeJSON(w, serverStatus{AgentURL: s.URL(), CAPath: ca, EnrolmentToken: tok})
}

// buildCommand makes a signed catalogue command and checks it with the
// agent's own command.Verifier, so devcp can only queue what a real agent
// would accept: a known type, declared and well-formed params, approval
// reference where needed, lifetime at most 15 minutes, valid signature.
func (s *server) buildCommand(deviceID, typ string, params map[string]string, lifetime time.Duration) (command.Command, error) {
	t := command.Type(strings.ToUpper(strings.TrimSpace(typ)))
	spec, ok := command.Lookup(t)
	if !ok {
		return command.Command{}, fmt.Errorf("%q is not in the command catalogue", typ)
	}
	if lifetime <= 0 {
		lifetime = 10 * time.Minute
	}
	if lifetime > 15*time.Minute {
		return command.Command{}, fmt.Errorf("lifetime %s exceeds the 15 minute maximum", lifetime)
	}
	now := time.Now()
	c := command.Command{ID: "devcp-" + dummyUUID(), Type: t, DeviceID: deviceID, Params: params,
		IssuedAt: now.Add(-5 * time.Second).Truncate(time.Second), ExpiresAt: now.Add(lifetime).Truncate(time.Second)}
	if len(c.Params) == 0 {
		c.Params = nil
	}
	if spec.NeedsApproval {
		// TEST MODE: a dummy decision-gate evaluation id. The real server
		// sets this only after the eight decision gates pass.
		c.ApprovalRef = dummyUUID()
	}
	sig, err := s.keys.sign(c.SigningBytes())
	if err != nil {
		return command.Command{}, err
	}
	c.Signature = sig
	v := command.Verifier{DeviceID: deviceID, ServerKey: s.keys.verifier()}
	if err := v.Verify(c); err != nil {
		return command.Command{}, err
	}
	return c, nil
}

func (s *server) adminSend(w http.ResponseWriter, r *http.Request) {
	var req sendRequest
	if !decodeAdmin(w, r, &req) {
		return
	}
	d, err := s.resolveDevice(req.Device)
	if err != nil {
		adminError(w, http.StatusNotFound, "%v", err)
		return
	}
	c, err := s.buildCommand(d.DeviceID, req.Type, req.Params, time.Duration(req.Lifetime)*time.Second)
	if err != nil {
		adminError(w, http.StatusBadRequest, "%v", err)
		return
	}
	note := "no approval needed for this type"
	if c.ApprovalRef != "" {
		note = "TEST MODE: approval_ref " + c.ApprovalRef + " is a dummy; the decision gates were skipped"
	}
	s.push(d.DeviceID, controlplane.ServerMessage{Command: &c})
	s.say("QUEUED %s command %s %s params=%v (%s)", d.DeviceID, c.Type, c.ID, c.Params, note)
	writeJSON(w, sendResponse{Command: c, Note: note})
}

// adminPolicy signs a policy document for one device. Versions only ever
// increase (the agent refuses a version that is not newer).
func (s *server) adminPolicy(w http.ResponseWriter, r *http.Request) {
	var req policyRequest
	if !decodeAdmin(w, r, &req) {
		return
	}
	d, err := s.resolveDevice(req.Device)
	if err != nil {
		adminError(w, http.StatusNotFound, "%v", err)
		return
	}
	if len(req.Sections) == 0 {
		adminError(w, http.StatusBadRequest, "the policy has no sections")
		return
	}
	s.mu.Lock()
	v := uint64(time.Now().Unix())
	if v <= s.polVer {
		v = s.polVer + 1
	}
	s.polVer = v
	_ = writeFile0600(filepath.Join(s.opts.Dir, "policy.version"), []byte(strconv.FormatUint(v, 10)+"\n"))
	s.mu.Unlock()
	version := strconv.FormatUint(v, 10)
	doc := policy.Document{Version: version, Sections: map[string]json.RawMessage{}}
	wire := controlplane.WirePolicy{Version: version, Sections: map[string][]byte{}}
	for name, raw := range req.Sections {
		var buf bytes.Buffer
		if err := json.Compact(&buf, raw); err != nil {
			adminError(w, http.StatusBadRequest, "section %q is not valid JSON: %v", name, err)
			return
		}
		doc.Sections[name] = json.RawMessage(buf.Bytes())
		wire.Sections[name] = buf.Bytes()
	}
	sig, err := s.keys.sign(doc.SigningBytes())
	if err != nil {
		adminError(w, http.StatusInternalServerError, "%v", err)
		return
	}
	doc.Signature, wire.Signature = sig, sig
	if err := policy.Verify(doc, s.keys.verifier()); err != nil {
		adminError(w, http.StatusInternalServerError, "self-check: %v", err)
		return
	}
	raw, _ := json.MarshalIndent(wire, "", "  ")
	if err := writeFile0600(policyPath(s.opts.Dir, d.DeviceID), raw); err != nil {
		adminError(w, http.StatusInternalServerError, "%v", err)
		return
	}
	s.push(d.DeviceID, controlplane.ServerMessage{Policy: &wire})
	s.say("QUEUED %s policy version %s (sections %v)", d.DeviceID, version, sortedKeys(req.Sections))
	writeJSON(w, map[string]string{"device_id": d.DeviceID, "version": version})
}

// adminUpdate sends an UpdateNotice for an artefact already in
// <dir>/artifacts/<KIND>/<version>. Software packages are never pushed.
func (s *server) adminUpdate(w http.ResponseWriter, r *http.Request) {
	var req updateRequest
	if !decodeAdmin(w, r, &req) {
		return
	}
	d, err := s.resolveDevice(req.Device)
	if err != nil {
		adminError(w, http.StatusNotFound, "%v", err)
		return
	}
	if !kindRe.MatchString(req.Kind) || !versionRe.MatchString(req.Version) {
		adminError(w, http.StatusBadRequest, "invalid kind or version")
		return
	}
	if req.Kind == kindPackage || req.Kind == kindManifest {
		adminError(w, http.StatusBadRequest, "software packages are fetched by INSTALL_SOFTWARE, never pushed")
		return
	}
	sum, _, err := sha256File(filepath.Join(s.opts.Dir, "artifacts", req.Kind, req.Version), maxArtifact)
	if err != nil {
		adminError(w, http.StatusNotFound, "artefact %s/%s: %v", req.Kind, req.Version, err)
		return
	}
	n := controlplane.UpdateNotice{Kind: req.Kind, Version: req.Version, Ring: "test", SHA256: sum}
	s.push(d.DeviceID, controlplane.ServerMessage{Update: &n})
	s.say("QUEUED %s update notice %s/%s sha256=%s", d.DeviceID, req.Kind, req.Version, hex.EncodeToString(sum))
	writeJSON(w, map[string]string{"device_id": d.DeviceID})
}

// adminRecords returns results/acks/update statuses received since this
// server started, filtered by command_id, device, kind or policy version.
func (s *server) adminRecords(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.mu.Lock()
	var out []record
	for _, rec := range s.records {
		if v := q.Get("command_id"); v != "" && (rec.Result == nil || rec.Result.CommandID != v) {
			continue
		}
		if v := q.Get("version"); v != "" && (rec.PolicyAck == nil || rec.PolicyAck.Version != v) {
			continue
		}
		if v := q.Get("kind"); v != "" && rec.Kind != v {
			continue
		}
		if v := q.Get("device"); v != "" && rec.DeviceID != v {
			continue
		}
		out = append(out, rec)
	}
	s.mu.Unlock()
	if out == nil {
		out = []record{}
	}
	writeJSON(w, out)
}

func sortedKeys(m map[string]json.RawMessage) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
