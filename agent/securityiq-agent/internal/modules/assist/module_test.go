package assist

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/accesstest"
	"github.com/securityiq/agent/internal/agent"
	"github.com/securityiq/agent/internal/assistrelay"
	"github.com/securityiq/agent/internal/assistwire"
	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

const testDevice = "DEV-ASSIST0000000001"

type world struct {
	t      *testing.T
	dir    string
	dev    *accesstest.Device
	other  *accesstest.Device
	gw     *accesstest.Gateway
	relay  *assistrelay.Relay
	addr   string
	view   *httptest.Server
	rt     *moduletest.Runtime
	mod    *Module
	mu     sync.Mutex
	tokens map[string]string
	docs   []assistwire.RelaySession
}

func newWorld(t *testing.T) *world {
	t.Helper()
	ca := accesstest.NewCA()
	w := &world{t: t, dir: t.TempDir(), dev: ca.Device(testDevice), other: ca.Device("DEV-OTHER00000000001"),
		gw: accesstest.NewGateway("relay.test", "127.0.0.1"), relay: &assistrelay.Relay{GatewayID: "gw-1"}, tokens: map[string]string{}}
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{w.gw.TLSCert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, NextProtos: []string{"h2"}}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	w.addr = l.Addr().String()
	srv := &http.Server{Handler: w.relay, TLSConfig: cfg}
	go func() { _ = srv.Serve(tls.NewListener(l, cfg)) }()
	t.Cleanup(func() { _ = srv.Close() })
	w.view = httptest.NewServer(w.relay.ViewHandler())
	t.Cleanup(w.view.Close)

	w.rt = &moduletest.Runtime{Device: testDevice, Dir: t.TempDir(), Module: Name,
		Gateway: func(ctx context.Context, tg module.GatewayTarget) (*tls.Conn, error) {
			c, err := agent.GatewayTLSConfig(tg, w.dev.ChainPEM, w.dev.Key)
			if err != nil {
				return nil, err
			}
			return agent.DialGatewayTLS(ctx, tg, c)
		}}
	w.mod = newWith(newFixture(w.dir), time.Now)
	w.policy(map[string]interface{}{"enabled": true, "consent_timeout_seconds": 15})
	if err := w.mod.Start(context.Background(), w.rt); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.mod.Stop(context.Background()) })
	return w
}

func (w *world) policy(extra map[string]interface{}) {
	w.t.Helper()
	sec := map[string]interface{}{"relays": []map[string]string{{"id": "gw-1", "address": w.addr, "server_name": "relay.test",
		"certificate_pem": string(w.gw.PEM)}}}
	for k, v := range extra {
		sec[k] = v
	}
	raw, _ := json.Marshal(sec)
	if err := w.mod.ApplyPolicy(raw); err != nil {
		w.t.Fatal(err)
	}
}

// allow puts a session for this device into the relay's document, as the
// control plane does when it issues START.
func (w *world) allow(id string, ends time.Time) {
	tok := hex.EncodeToString([]byte(id + "-viewer-token-0123456789abcdef"))
	sum := sha256.Sum256([]byte(tok))
	w.mu.Lock()
	w.tokens[id] = tok
	w.docs = append(w.docs, assistwire.RelaySession{SessionID: id, DeviceID: testDevice, CertSHA256: []string{w.dev.CertSHA},
		Technician: "pilot-admin@securityiq.dev", EndsAt: ends.Unix(), ViewerTokenSHA256: hex.EncodeToString(sum[:])})
	docs := append([]assistwire.RelaySession(nil), w.docs...)
	w.mu.Unlock()
	w.setDoc(docs)
}

func (w *world) setDoc(s []assistwire.RelaySession) {
	now := time.Now()
	w.relay.SetDocument(&assistwire.RelayDocument{Format: assistwire.RelayFormat, GatewayID: "gw-1", Version: strconv.FormatInt(now.UnixNano(), 10),
		IssuedAt: now.Unix(), ExpiresAt: now.Add(2 * time.Minute).Unix(), Sessions: s})
}

func (w *world) start(id string, ends time.Time) command.Result {
	w.allow(id, ends)
	return w.mod.Execute(context.Background(), command.Command{ID: "cmd-" + id, Type: command.StartAssistSession, DeviceID: testDevice,
		Params: map[string]string{"sessionId": id, "relayId": "gw-1", "technician": "pilot-admin@securityiq.dev",
			"reason": "Outlook crashes on start", "ticket": "INC0012345", "endsAt": strconv.FormatInt(ends.Unix(), 10)}})
}

func (w *world) end(id string) command.Result {
	return w.mod.Execute(context.Background(), command.Command{ID: "end-" + id, Type: command.EndAssistSession, DeviceID: testDevice,
		Params: map[string]string{"sessionId": id}})
}

func (w *world) file(name string) string {
	raw, _ := os.ReadFile(filepath.Join(w.dir, name))
	return string(raw)
}

func (w *world) put(name, content string) {
	if err := os.WriteFile(filepath.Join(w.dir, name), []byte(content), 0o644); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) wait(what string, secs int, f func() bool) {
	w.t.Helper()
	end := time.Now().Add(time.Duration(secs) * time.Second)
	for time.Now().Before(end) {
		if f() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	w.t.Fatalf("timed out waiting for %s", what)
}

func (w *world) completed(id string) command.Result {
	w.t.Helper()
	var res command.Result
	w.wait("the START of "+id+" to complete", 20, func() bool {
		for _, r := range w.rt.Completed() {
			if r.CommandID == "cmd-"+id {
				res = r
				return true
			}
		}
		return false
	})
	return res
}

func (w *world) viewGet(id, token string) (int, assistrelay.View) {
	req, _ := http.NewRequest(http.MethodGet, w.view.URL+assistwire.ViewPath+"?session="+id+"&after=0", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	var v assistrelay.View
	_ = json.NewDecoder(resp.Body).Decode(&v)
	return resp.StatusCode, v
}

func (w *world) eventsFor(id string) map[events.Type][]events.Event {
	out := map[events.Type][]events.Event{}
	for _, e := range w.rt.Events() {
		if e.Raw["session_id"] == id {
			out[e.Type] = append(out[e.Type], e)
		}
	}
	return out
}

func (w *world) noInvalid() {
	w.t.Helper()
	if inv := w.rt.Invalid(); len(inv) > 0 {
		w.t.Fatalf("invalid events: %v", inv)
	}
}

// No frames before consent; accepted streams frames to the viewer through
// the relay; Stop on the indicator ends it.
func TestConsentThenStreamThenStop(t *testing.T) {
	w := newWorld(t)
	res := w.start("s-accept", time.Now().Add(10*time.Minute))
	if res.Status != command.Accepted {
		t.Fatalf("START: %+v", res)
	}
	w.wait("the consent prompt", 10, func() bool { return w.file("prompt.json") != "" })
	prompt := w.file("prompt.json")
	for _, want := range []string{"pilot-admin@securityiq.dev", "Outlook crashes on start", "INC0012345", "VIEW", "cannot control"} {
		if !strings.Contains(prompt, want) {
			t.Errorf("prompt lacks %q", want)
		}
	}
	time.Sleep(time.Second)
	if c := w.file("captures.txt"); c != "" {
		t.Fatalf("captured %s frames before consent", c)
	}
	if _, ok := w.relay.Stats()["s-accept"]; ok {
		t.Fatal("the relay saw a stream before consent")
	}
	if code, v := w.viewGet("s-accept", w.tokens["s-accept"]); code != 200 || v.State != assistrelay.StateWaiting || len(v.Tiles) != 0 {
		t.Fatalf("viewer before consent: %d %+v", code, v)
	}

	w.put("consent", "accept")
	w.wait("frames at the relay", 15, func() bool { return w.relay.Stats()["s-accept"].Frames >= 3 })
	code, v := w.viewGet("s-accept", w.tokens["s-accept"])
	if code != 200 || v.State != assistrelay.StateStreaming || v.Width != 320 || v.Height != 192 || len(v.Tiles) != 6 {
		t.Fatalf("viewer: %d state %s %dx%d %d tiles", code, v.State, v.Width, v.Height, len(v.Tiles))
	}
	if code, _ := w.viewGet("s-accept", strings.Repeat("0", 64)); code != http.StatusForbidden {
		t.Fatalf("a wrong viewer token got %d", code)
	}
	if !strings.Contains(w.file("indicator.json"), `"visible": true`) {
		t.Fatal("no indicator while sharing")
	}
	if h := w.mod.Health(); h.State != module.Healthy || !strings.Contains(h.Detail, "s-accept") {
		t.Fatalf("health %+v", h)
	}

	w.put("stop", "")
	res = w.completed("s-accept")
	if res.Status != command.Succeeded || res.Output["end_reason"] != assistwire.EndUserStop || res.Output["consent"] != assistwire.ConsentAccepted {
		t.Fatalf("completion: %+v", res)
	}
	w.wait("the relay to see the end", 5, func() bool { return w.relay.Stats()["s-accept"].State == assistrelay.StateEnded })
	if st := w.relay.Stats()["s-accept"]; st.EndReason != assistwire.EndUserStop {
		t.Fatalf("relay end reason %q", st.EndReason)
	}
	if _, v := w.viewGet("s-accept", w.tokens["s-accept"]); v.State != assistrelay.StateEnded || len(v.Tiles) != 0 {
		t.Fatalf("frames kept after the end: %+v", v)
	}
	if !strings.Contains(w.file("indicator.json"), `"visible": false`) {
		t.Fatal("indicator still shown after the end")
	}
	ev := w.eventsFor("s-accept")
	if len(ev[events.AssistSessionConsent]) != 1 || ev[events.AssistSessionConsent][0].Raw["outcome"] != assistwire.ConsentAccepted ||
		len(ev[events.AssistSessionStart]) != 1 || len(ev[events.AssistSessionEnd]) != 1 ||
		ev[events.AssistSessionEnd][0].Raw["reason"] != assistwire.EndUserStop {
		t.Fatalf("events: %+v", ev)
	}
	if ev[events.AssistSessionEnd][0].CommandID != "cmd-s-accept" {
		t.Fatal("end event not bound to the START command")
	}
	w.noInvalid()
	if h := w.mod.Health(); strings.Contains(h.Detail, "s-accept") {
		t.Fatalf("still active: %+v", h)
	}
}

// Declined consent yields nothing: no capture, no stream.
func TestDeclinedYieldsNothing(t *testing.T) {
	w := newWorld(t)
	w.put("consent", "decline")
	if res := w.start("s-decline", time.Now().Add(10*time.Minute)); res.Status != command.Accepted {
		t.Fatalf("%+v", res)
	}
	res := w.completed("s-decline")
	if res.Status != command.Failed || res.Output["consent"] != assistwire.ConsentDeclined || res.Output["frames"] != 0 {
		t.Fatalf("%+v", res)
	}
	if w.file("captures.txt") != "" || w.file("indicator.json") != "" {
		t.Fatal("captured or showed the indicator after a decline")
	}
	if _, ok := w.relay.Stats()["s-decline"]; ok {
		t.Fatal("the relay saw a stream after a decline")
	}
	ev := w.eventsFor("s-decline")
	if len(ev[events.AssistSessionConsent]) != 1 || ev[events.AssistSessionConsent][0].ResponseStatus != events.RespBlocked ||
		len(ev[events.AssistSessionStart]) != 0 {
		t.Fatalf("events %+v", ev)
	}
	w.noInvalid()
}

// END_ASSIST_SESSION and the signed endsAt both end a running session.
func TestTechnicianEndAndExpiry(t *testing.T) {
	w := newWorld(t)
	w.put("consent", "accept")
	w.start("s-end", time.Now().Add(10*time.Minute))
	w.wait("frames", 15, func() bool { return w.relay.Stats()["s-end"].Frames >= 1 })
	if res := w.end("s-end"); res.Status != command.Succeeded {
		t.Fatalf("END: %+v", res)
	}
	if res := w.completed("s-end"); res.Output["end_reason"] != assistwire.EndTechnician {
		t.Fatalf("%+v", res)
	}

	w.put("consent", "accept")
	w.start("s-expire", time.Now().Add(4*time.Second))
	res := w.completed("s-expire")
	if res.Output["end_reason"] != assistwire.EndExpired || res.Status != command.Succeeded {
		t.Fatalf("%+v", res)
	}
	w.noInvalid()
}

// A session id is used once; an END for a session that never started
// stops it from ever starting.
func TestSingleUse(t *testing.T) {
	w := newWorld(t)
	w.put("consent", "decline")
	w.start("s-once", time.Now().Add(10*time.Minute))
	w.completed("s-once")
	if res := w.start("s-once", time.Now().Add(10*time.Minute)); res.Status != command.Failed || !strings.Contains(res.Detail, "single use") {
		t.Fatalf("second START: %+v", res)
	}
	if res := w.end("s-never"); res.Status != command.Succeeded {
		t.Fatalf("%+v", res)
	}
	if res := w.start("s-never", time.Now().Add(10*time.Minute)); res.Status != command.Failed {
		t.Fatalf("START after END: %+v", res)
	}
	// The store survives a restart.
	m2 := newWith(newFixture(w.dir), time.Now)
	if err := m2.Start(context.Background(), w.rt); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]interface{}{"enabled": true, "relays": []map[string]string{{"id": "gw-1", "address": w.addr,
		"server_name": "relay.test", "certificate_pem": string(w.gw.PEM)}}})
	_ = m2.ApplyPolicy(raw)
	res := m2.Execute(context.Background(), command.Command{ID: "x", Type: command.StartAssistSession, DeviceID: testDevice,
		Params: map[string]string{"sessionId": "s-once", "relayId": "gw-1", "technician": "a@b.example", "reason": "r",
			"endsAt": strconv.FormatInt(time.Now().Add(time.Minute).Unix(), 10)}})
	if res.Status != command.Failed {
		t.Fatalf("after restart: %+v", res)
	}
}

func TestStartRefusals(t *testing.T) {
	w := newWorld(t)
	cases := map[string]func() command.Result{
		"too far": func() command.Result { return w.start("s-far", time.Now().Add(5*time.Hour)) },
		"past":    func() command.Result { return w.start("s-past", time.Now().Add(-time.Minute)) },
		"relay": func() command.Result {
			return w.mod.Execute(context.Background(), command.Command{ID: "c", Type: command.StartAssistSession, DeviceID: testDevice,
				Params: map[string]string{"sessionId": "s-relay", "relayId": "gw-9", "technician": "a@b.example", "reason": "r",
					"endsAt": strconv.FormatInt(time.Now().Add(time.Minute).Unix(), 10)}})
		},
	}
	for name, f := range cases {
		if res := f(); res.Status != command.Failed {
			t.Errorf("%s: %+v", name, res)
		}
	}
	w.policy(map[string]interface{}{"enabled": false})
	if res := w.start("s-off", time.Now().Add(time.Minute)); res.Status != command.Failed || !strings.Contains(res.Detail, "disabled") {
		t.Fatalf("disabled: %+v", res)
	}
	if h := w.mod.Health(); h.State != module.Disabled {
		t.Fatalf("health %+v", h)
	}
}

func TestOneSessionAtATimeAndPolicyOff(t *testing.T) {
	w := newWorld(t)
	w.put("consent", "accept")
	w.start("s-a", time.Now().Add(10*time.Minute))
	w.wait("frames", 15, func() bool { return w.relay.Stats()["s-a"].Frames >= 1 })
	if res := w.start("s-b", time.Now().Add(10*time.Minute)); res.Status != command.Failed || !strings.Contains(res.Detail, "another") {
		t.Fatalf("second session: %+v", res)
	}
	w.policy(map[string]interface{}{"enabled": false})
	if res := w.completed("s-a"); res.Output["end_reason"] != assistwire.EndPolicyDisabled {
		t.Fatalf("%+v", res)
	}
}

// The control plane removes the session from the relay document (server
// timeout or END): the relay resets the stream and the device ends.
func TestRelayRevokes(t *testing.T) {
	w := newWorld(t)
	w.put("consent", "accept")
	w.start("s-rev", time.Now().Add(10*time.Minute))
	w.wait("frames", 15, func() bool { return w.relay.Stats()["s-rev"].Frames >= 1 })
	w.mu.Lock()
	w.docs = nil
	w.mu.Unlock()
	w.setDoc(nil)
	if res := w.completed("s-rev"); res.Output["end_reason"] != assistwire.EndRelayClosed {
		t.Fatalf("%+v", res)
	}
	if st := w.relay.Stats()["s-rev"]; st.EndReason != "removed" {
		t.Fatalf("relay %+v", st)
	}
}

func TestNoUser(t *testing.T) {
	w := newWorld(t)
	w.put("nouser", "")
	w.start("s-nouser", time.Now().Add(10*time.Minute))
	res := w.completed("s-nouser")
	if res.Status != command.Failed || res.Output["consent"] != assistwire.ConsentNoUser {
		t.Fatalf("%+v", res)
	}
	w.noInvalid()
}

// The relay refuses another device's stream and a second stream of the
// same session.
func TestRelayRefusesOtherDeviceAndReplay(t *testing.T) {
	w := newWorld(t)
	w.allow("s-r", time.Now().Add(10*time.Minute))
	dial := func(dev *accesstest.Device) int {
		tg := module.GatewayTarget{Address: w.addr, ServerName: "relay.test", CertificatePEM: w.gw.PEM}
		tr := &http.Transport{ForceAttemptHTTP2: true, DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, err := agent.GatewayTLSConfig(tg, dev.ChainPEM, dev.Key)
			if err != nil {
				return nil, err
			}
			return agent.DialGatewayTLS(ctx, tg, c)
		}}
		defer tr.CloseIdleConnections()
		req, _ := http.NewRequest(http.MethodPost, "https://relay.test"+assistwire.StreamPath, strings.NewReader(""))
		req.Header.Set(assistwire.HeaderSession, "s-r")
		resp, err := (&http.Client{Transport: tr}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := dial(w.other); code != http.StatusForbidden {
		t.Fatalf("other device: %d", code)
	}
	if code := dial(w.dev); code != http.StatusOK {
		t.Fatalf("own device: %d", code)
	}
	w.wait("the first stream to end", 5, func() bool { return w.relay.Stats()["s-r"].State == assistrelay.StateEnded })
	if code := dial(w.dev); code != http.StatusConflict {
		t.Fatalf("second stream: %d", code)
	}
}

func TestPolicyRefusesUnknownKeys(t *testing.T) {
	for _, raw := range []string{`{"enabled":true,"allow_control":true}`, `{"remote_control":true}`, `{"relays":[{"id":"Bad"}]}`,
		`{"relays":[{"id":"r","address":"x","server_name":"s","certificate_pem":"x"}]}`} {
		if _, err := parseConfig([]byte(raw)); err == nil {
			t.Errorf("%s accepted", raw)
		}
	}
	c, err := parseConfig([]byte(`{"enabled":true,"max_fps":50,"consent_timeout_seconds":1,"max_session_minutes":9999}`))
	if err != nil || c.MaxFPS != maxFPS || c.ConsentTimeoutSeconds != minConsentSeconds || c.MaxSessionMinutes != maxMaxMinutes {
		t.Fatalf("%+v %v", c, err)
	}
	if c, _ := parseConfig(nil); c.Enabled || c.MaxFPS != defaultFPS {
		t.Fatalf("defaults %+v", c)
	}
}

// Release builds cannot select the fake desktop: without the assistfixture
// tag, New ignores SECURITYIQ_ASSIST_FIXTURE.
func TestFixtureNotInReleaseBuilds(t *testing.T) {
	if fixtureDesktop != nil {
		t.Skip("built with the assistfixture tag")
	}
	t.Setenv(FixtureEnv, t.TempDir())
	m := New()
	if m.desk != nil && m.desk.Name() == "fixture" {
		t.Fatal("fixture desktop selected in a build without the assistfixture tag")
	}
	if fmt.Sprint(m.Supported() == nil) != fmt.Sprint(platformDesktop() != nil) {
		t.Fatalf("Supported %v on a platform desktop %v", m.Supported(), platformDesktop())
	}
}

// The relay learns a session from its next signed document; a user who
// accepts before that still gets a session (the device retries).
func TestStreamWaitsForTheRelayDocument(t *testing.T) {
	w := newWorld(t)
	w.put("consent", "accept")
	ends := time.Now().Add(10 * time.Minute)
	res := w.mod.Execute(context.Background(), command.Command{ID: "cmd-s-late", Type: command.StartAssistSession, DeviceID: testDevice,
		Params: map[string]string{"sessionId": "s-late", "relayId": "gw-1", "technician": "pilot-admin@securityiq.dev",
			"reason": "late document", "endsAt": strconv.FormatInt(ends.Unix(), 10)}})
	if res.Status != command.Accepted {
		t.Fatal(res)
	}
	time.Sleep(2500 * time.Millisecond)
	w.allow("s-late", ends)
	w.wait("frames after the document arrived", 20, func() bool { return w.relay.Stats()["s-late"].Frames >= 1 })
	w.put("stop", "")
	if r := w.completed("s-late"); r.Output["end_reason"] != assistwire.EndUserStop {
		t.Fatalf("%+v", r)
	}
}
