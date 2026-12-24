package bitlocker

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/escrow"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

// fakeServer opens sealed messages like the control plane.
type fakeServer struct {
	mu     sync.Mutex
	priv   *ecdh.PrivateKey
	stored map[string]string // protector id -> password
	lie    bool              // answer a wrong fingerprint
	down   bool
}

func (s *fakeServer) escrow(dev string) func(ctx context.Context, req module.EscrowRequest) (module.EscrowAck, error) {
	return func(_ context.Context, req module.EscrowRequest) (module.EscrowAck, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.down {
			return module.EscrowAck{}, errors.New("503")
		}
		pw, fp, err := escrow.Open(s.priv, escrow.Binding{DeviceID: dev, CommandID: req.CommandID, Volume: req.Volume,
			ProtectorID: req.ProtectorID, KeyID: req.KeyID}, escrow.Sealed{EphemeralPublicKey: req.EphemeralPublicKey, Nonce: req.Nonce, Ciphertext: req.Ciphertext})
		if err != nil {
			return module.EscrowAck{}, err
		}
		s.stored[req.ProtectorID] = string(pw)
		if s.lie {
			fp[0] ^= 1
		}
		return module.EscrowAck{Stored: true, EscrowID: "esc-" + req.ProtectorID[1:9], Fingerprint: fp}, nil
	}
}

type harness struct {
	m   *Module
	rt  *moduletest.Runtime
	fx  *fixture
	srv *fakeServer
	dir string
}

func policyJSON(t *testing.T, s *fakeServer, extra string) json.RawMessage {
	der, err := x509.MarshalPKIXPublicKey(s.priv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return json.RawMessage(`{"enabled": true, "escrow_key_id": "pilot-1", "escrow_public_key": "` + base64.StdEncoding.EncodeToString(der) + `"` + extra + `}`)
}

func setup(t *testing.T, state *fixtureState, pol string) *harness {
	t.Helper()
	priv, _ := ecdh.P256().GenerateKey(rand.Reader)
	h := &harness{srv: &fakeServer{priv: priv, stored: map[string]string{}}, dir: t.TempDir()}
	h.fx = newFixture(h.dir)
	if state != nil {
		if err := h.fx.save(state); err != nil {
			t.Fatal(err)
		}
	}
	h.rt = &moduletest.Runtime{Dir: t.TempDir(), Module: Name}
	h.rt.Escrow = h.srv.escrow(h.rt.DeviceID())
	h.m = New()
	h.m.newBackend = func(string) backend { return h.fx }
	switch pol {
	case "":
	case "off":
		_ = h.m.ApplyPolicy(json.RawMessage(`{"enabled": false}`))
	case "on":
		if err := h.m.ApplyPolicy(policyJSON(t, h.srv, "")); err != nil {
			t.Fatal(err)
		}
	default:
		if err := h.m.ApplyPolicy(policyJSON(t, h.srv, pol)); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.m.Start(context.Background(), h.rt); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.m.Stop(context.Background()) })
	return h
}

const pwA = "111111-222222-333333-444444-555555-666666-777777-888888"
const idA = "{6F1D2C3B-0000-4000-8000-00000000000A}"
const idT = "{6F1D2C3B-0000-4000-8000-0000000000FF}"

func encryptedState() *fixtureState {
	return &fixtureState{TPM: TPM{Present: true, Ready: true}, Volumes: []fixtureVolume{{
		Volume:     Volume{Letter: "C:", VolumeType: 0, Protection: 1, Conversion: 1, Percentage: 100, Method: 7},
		Protectors: []fixtureProtector{{ID: idT, Type: 1}, {ID: idA, Type: 3, Password: pwA}},
	}}}
}

func run(h *harness, typ command.Type, params map[string]string) command.Result {
	return h.m.Execute(context.Background(), command.Command{ID: "cmd-" + string(typ), Type: typ, Params: params, ApprovalRef: "gate-1"})
}

// No event, result or log line may carry a recovery password.
func assertNoSecrets(t *testing.T, h *harness, res ...command.Result) {
	t.Helper()
	all, _ := json.Marshal(h.rt.Events())
	r, _ := json.Marshal(res)
	for _, pw := range append([]string{pwA}, values(h.srv.stored)...) {
		if strings.Contains(string(all), pw) || strings.Contains(string(r), pw) {
			t.Fatalf("a recovery password leaked into events or results")
		}
	}
}

func values(m map[string]string) []string {
	out := []string{}
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func eventsOf(h *harness, typ events.Type) []events.Event {
	var out []events.Event
	for _, e := range h.rt.Events() {
		if e.Type == typ {
			out = append(out, e)
		}
	}
	return out
}

func TestStatusReportsVolumesWithoutSecrets(t *testing.T) {
	h := setup(t, encryptedState(), "off")
	h.m.report(context.Background(), "poll")
	st := eventsOf(h, events.BitLockerStatus)
	if len(st) == 0 {
		t.Fatal("no bitlocker_status")
	}
	raw := st[0].Raw
	if raw["volume"] != "C:" || raw["protection"] != "on" || raw["encryption_method"] != "XTS-AES 256" || raw["recovery_password"] != true {
		t.Fatalf("raw %v", raw)
	}
	n := len(eventsOf(h, events.BitLockerStatus))
	h.m.report(context.Background(), "poll")
	if len(eventsOf(h, events.BitLockerStatus)) != n {
		t.Fatal("unchanged status reported again before it was due")
	}
	assertNoSecrets(t, h)
	if r := run(h, command.EscrowBitLockerKey, nil); r.Status != command.Failed || !strings.Contains(r.Detail, "off by policy") {
		t.Fatalf("escrow with policy off: %+v", r)
	}
}

func TestEscrow(t *testing.T) {
	h := setup(t, encryptedState(), ",\"allow_add_protector\": false")
	r := run(h, command.EscrowBitLockerKey, map[string]string{"volume": "c"})
	if r.Status != command.Succeeded || h.srv.stored[idA] != pwA {
		t.Fatalf("escrow: %+v stored %v", r, len(h.srv.stored))
	}
	esc := eventsOf(h, events.BitLockerEscrow)
	if len(esc) != 1 || esc[0].Raw["outcome"] != "escrowed" || esc[0].Raw["protector_id"] != idA || esc[0].CommandID != "cmd-ESCROW_BITLOCKER_KEY" {
		t.Fatalf("escrow events %+v", esc)
	}
	st := eventsOf(h, events.BitLockerStatus)
	last := st[len(st)-1].Raw["escrowed_protector_ids"].([]interface{})
	if len(last) != 1 || last[0] != idA {
		t.Fatalf("status escrowed ids %v", last)
	}
	// Persisted, without the password.
	b, _ := os.ReadFile(filepath.Join(h.rt.Dir, stateFile))
	if !strings.Contains(string(b), idA) || strings.Contains(string(b), pwA) {
		t.Fatalf("state file %s", b)
	}
	// A wrong fingerprint is a failed escrow.
	h.srv.lie = true
	if r := run(h, command.EscrowBitLockerKey, nil); r.Status != command.Failed || !strings.Contains(r.Detail, "fingerprint") {
		t.Fatalf("lying server: %+v", r)
	}
	h.srv.lie, h.srv.down = false, true
	if r := run(h, command.EscrowBitLockerKey, nil); r.Status != command.Failed {
		t.Fatalf("server down: %+v", r)
	}
	assertNoSecrets(t, h, r)
}

func TestEscrowAddsAProtectorOnlyWhenAllowed(t *testing.T) {
	st := encryptedState()
	st.Volumes[0].Protectors = st.Volumes[0].Protectors[:1] // TPM only
	h := setup(t, st, "")
	if r := run(h, command.EscrowBitLockerKey, map[string]string{"volume": "c"}); r.Status != command.Failed {
		t.Fatalf("no policy: %+v", r)
	}
	h.m.ApplyPolicy(policyJSON(t, h.srv, ""))
	if r := run(h, command.EscrowBitLockerKey, map[string]string{"volume": "c"}); r.Status != command.Failed || !strings.Contains(r.Detail, "no recovery password") {
		t.Fatalf("without addProtector: %+v", r)
	}
	if r := run(h, command.EscrowBitLockerKey, map[string]string{"volume": "c", "addProtector": "yes"}); r.Status != command.Failed || !strings.Contains(r.Detail, "allow_add_protector") {
		t.Fatalf("policy forbids adding: %+v", r)
	}
	h.m.ApplyPolicy(policyJSON(t, h.srv, ",\"allow_add_protector\": true"))
	r := run(h, command.EscrowBitLockerKey, map[string]string{"volume": "c", "addProtector": "yes"})
	if r.Status != command.Succeeded || len(h.srv.stored) != 1 {
		t.Fatalf("add and escrow: %+v", r)
	}
	if e := eventsOf(h, events.BitLockerEscrow); e[len(e)-1].Raw["added"] != true {
		t.Fatalf("added not reported: %v", e[len(e)-1].Raw)
	}
	assertNoSecrets(t, h, r)
}

func TestRotate(t *testing.T) {
	h := setup(t, encryptedState(), "on")
	params := map[string]string{"volume": "c", "protectorId": strings.ToLower(strings.Trim(idA, "{}"))}
	h.srv.down = true
	if r := run(h, command.RotateBitLockerKey, params); r.Status != command.Failed || !strings.Contains(r.Detail, "old one was kept") {
		t.Fatalf("rotate with escrow down: %+v", r)
	}
	s, _ := h.fx.load()
	if len(s.Volumes[0].Protectors) != 3 {
		t.Fatalf("protectors after failed rotation: %d (want old kept)", len(s.Volumes[0].Protectors))
	}
	h.srv.down = false
	r := run(h, command.RotateBitLockerKey, params)
	if r.Status != command.Succeeded {
		t.Fatalf("rotate: %+v", r)
	}
	s, _ = h.fx.load()
	for _, p := range s.Volumes[0].Protectors {
		if p.ID == idA {
			t.Fatal("viewed protector still there")
		}
	}
	newID := r.Output["new_protector_id"].(string)
	if h.srv.stored[newID] == "" {
		t.Fatal("new password not escrowed")
	}
	if r := run(h, command.RotateBitLockerKey, map[string]string{"volume": "c", "protectorId": strings.ToLower(strings.Trim(idT, "{}"))}); r.Status != command.Failed {
		t.Fatalf("rotating the TPM protector: %+v", r)
	}
	assertNoSecrets(t, h, r)
}

func TestEnableEscrowsBeforeEncrypting(t *testing.T) {
	off := &fixtureState{TPM: TPM{Present: true, Ready: false}, Volumes: []fixtureVolume{{Volume: Volume{Letter: "C:"}}}}
	h := setup(t, off, "on")
	if r := run(h, command.EnableBitLocker, map[string]string{"volume": "c"}); r.Status != command.Failed || !strings.Contains(r.Detail, "TPM") {
		t.Fatalf("TPM not ready: %+v", r)
	}
	s, _ := h.fx.load()
	if len(s.Volumes[0].Protectors) != 0 {
		t.Fatal("something changed although the TPM is not ready")
	}
	s.TPM.Ready = true
	_ = h.fx.save(s)
	h.srv.down = true
	if r := run(h, command.EnableBitLocker, map[string]string{"volume": "c"}); r.Status != command.Failed || !strings.Contains(r.Detail, "NOT started") {
		t.Fatalf("escrow down: %+v", r)
	}
	s, _ = h.fx.load()
	for _, c := range s.Calls {
		if c == "encrypt" {
			t.Fatal("encryption started without escrow")
		}
	}
	if s.Volumes[0].Conversion != 0 {
		t.Fatal("volume converted")
	}
	h.srv.down = false
	r := run(h, command.EnableBitLocker, map[string]string{"volume": "c"})
	if r.Status != command.Accepted || len(h.srv.stored) == 0 {
		t.Fatalf("enable: %+v", r)
	}
	if r2 := run(h, command.EnableBitLocker, map[string]string{"volume": "c"}); r2.Status != command.Failed {
		t.Fatalf("second enable while running: %+v", r2)
	}
	for i := 0; i < 3 && len(h.rt.Completed()) == 0; i++ {
		h.m.report(context.Background(), "poll")
	}
	done := h.rt.Completed()
	if len(done) != 1 || done[0].Status != command.Succeeded || done[0].CommandID != "cmd-ENABLE_BITLOCKER" {
		t.Fatalf("completion: %+v", done)
	}
	s, _ = h.fx.load()
	if s.Volumes[0].Protection != 1 || !hasType(Volume{Protectors: []Protector{{Type: s.Volumes[0].Protectors[0].Type}}}, 1) {
		t.Fatalf("after enable: %+v", s.Volumes[0])
	}
	assertNoSecrets(t, h, r)
}

func TestParsePolicy(t *testing.T) {
	for _, bad := range []string{`{"enabled": true}`, `{"enabled": true, "escrow_key_id": "k", "escrow_public_key": "AAAA"}`,
		`{"report_interval": "1m"}`, `{"unknown": 1}`} {
		if _, err := ParsePolicy(json.RawMessage(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if p, err := ParsePolicy(nil); err != nil || p.Enabled || p.interval != defaultReportInterval {
		t.Fatalf("default: %+v %v", p, err)
	}
}

func TestParseRecoveryRefusesMalformedOutput(t *testing.T) {
	if _, err := parseRecovery([]byte(`{"ok":true,"recovery":[{"id":"` + strings.ReplaceAll(idA, `"`, "") + `","password":"12"}]}`)); err == nil || strings.Contains(err.Error(), "12") {
		t.Fatalf("malformed password: %v", err)
	}
	recs, err := parseRecovery([]byte(`{"ok":true,"recovery":[{"id":"` + idA + `","password":"` + pwA + `"}]}`))
	if err != nil || len(recs) != 1 || string(recs[0].Password) != pwA {
		t.Fatalf("%v %v", recs, err)
	}
	clearRecovery(recs)
	if string(recs[0].Password) == pwA {
		t.Fatal("not cleared")
	}
}
