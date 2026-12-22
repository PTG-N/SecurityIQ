package prevent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

// pushRT serves pushed artefacts that a test can change while the module
// runs (moduletest.Runtime.Artefacts is meant to be set before Start).
type pushRT struct {
	*moduletest.Runtime
	mu    sync.Mutex
	arts  map[string]moduletest.Artefact
	reads int
}

func (r *pushRT) set(kind string, a *moduletest.Artefact) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if a == nil {
		delete(r.arts, kind)
		return
	}
	r.arts[kind] = *a
}

func (r *pushRT) ReadVerifiedArtefact(kind string) ([]byte, string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reads++
	a, ok := r.arts[kind]
	switch {
	case !ok:
		return nil, "", module.ErrNoArtefact
	case a.Err != nil:
		return nil, "", a.Err
	}
	return append([]byte(nil), a.Data...), a.Version, nil
}

// noArtefacts is a runtime without the module.VerifiedArtefacts capability.
type noArtefacts struct{ module.Runtime }

const pushOff = `{"canaries":{"enabled":false}}`

func startWith(t *testing.T, rt module.Runtime, poll time.Duration, section string) *Module {
	t.Helper()
	m := New()
	m.artefactPoll = poll
	if err := m.ApplyPolicy(json.RawMessage(section)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := m.Start(ctx, rt); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		sctx, c2 := context.WithTimeout(context.Background(), 10*time.Second)
		defer c2()
		_ = m.Stop(sctx)
		cancel()
	})
	return m
}

func hashSetFor(t *testing.T, sample []byte, name string) []byte {
	t.Helper()
	b, _ := json.Marshal(HashSetPayload{Block: []HashEntry{{SHA256: sha(sample), Name: name}}})
	return b
}

// A pushed hash set, read through module.VerifiedArtefacts, loads without
// policy keys: the agent verified it with the command key.
func TestPushedHashSetLoads(t *testing.T) {
	_, priv := newKey(t)
	sample := []byte("pushed-sample-for-hash-test")
	rt := &moduletest.Runtime{Module: "prevent", Dir: t.TempDir(), Artefacts: map[string]moduletest.Artefact{
		module.ArtefactHashSet: {Data: sign(t, priv, KindHashSet, "p1", hashSetFor(t, sample, "Test.Pushed")), Version: "p1"},
	}}
	m := startWith(t, rt, time.Hour, pushOff)
	if h := m.Health(); h.State != module.Healthy || !strings.Contains(h.Detail, "hash_set:p1") {
		t.Fatalf("health = %+v", h)
	}
	p := filepath.Join(t.TempDir(), "x.bin")
	writeFile(t, p, sample)
	r, err := m.ScanFileNow(p)
	if err != nil || r.Verdict != VerdictMalicious {
		t.Fatalf("scan = %+v, %v", r, err)
	}
	if inv := rt.Invalid(); len(inv) > 0 {
		t.Fatalf("invalid events: %v", inv)
	}
}

// Fail closed: a pushed set that does not verify, a runtime without the
// capability, an envelope of the wrong kind and a pinned key that does not
// match all refuse the signature sets.
func TestPushedSetsFailClosed(t *testing.T) {
	pub, priv := newKey(t)
	_, other := newKey(t)
	payload := hashSetFor(t, []byte("x"), "Test.X")
	pin := `{"canaries":{"enabled":false},"signing_public_keys":["` + base64.StdEncoding.EncodeToString(pub) + `"]}`
	cases := map[string]struct {
		rt      module.Runtime
		section string
	}{
		"agent refused it": {&moduletest.Runtime{Module: "prevent", Dir: t.TempDir(), Artefacts: map[string]moduletest.Artefact{
			module.ArtefactHashSet: {Err: errors.New("signature does not verify")}}}, pushOff},
		"no capability": {noArtefacts{&moduletest.Runtime{Module: "prevent", Dir: t.TempDir()}}, pushOff},
		"wrong kind": {&moduletest.Runtime{Module: "prevent", Dir: t.TempDir(), Artefacts: map[string]moduletest.Artefact{
			module.ArtefactYaraSet: {Data: sign(t, priv, KindHashSet, "p1", payload), Version: "p1"}}}, pushOff},
		"not an envelope": {&moduletest.Runtime{Module: "prevent", Dir: t.TempDir(), Artefacts: map[string]moduletest.Artefact{
			module.ArtefactHashSet: {Data: payload, Version: "p1"}}}, pushOff},
		"pinned key mismatch": {&moduletest.Runtime{Module: "prevent", Dir: t.TempDir(), Artefacts: map[string]moduletest.Artefact{
			module.ArtefactHashSet: {Data: sign(t, other, KindHashSet, "p1", payload), Version: "p1"}}}, pin},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			m := startWith(t, c.rt, time.Hour, c.section)
			if h := m.Health(); h.State != module.Degraded || !strings.Contains(h.Detail, "refused") {
				t.Fatalf("health = %+v", h)
			}
			if m.engine.Load() != nil {
				t.Fatal("engine loaded")
			}
			if _, err := m.ScanFileNow(filepath.Join(t.TempDir(), "x")); err == nil {
				t.Fatal("scan ran without a verified set")
			}
		})
	}
	// The pinned key that matches is accepted.
	rt := &moduletest.Runtime{Module: "prevent", Dir: t.TempDir(), Artefacts: map[string]moduletest.Artefact{
		module.ArtefactHashSet: {Data: sign(t, priv, KindHashSet, "p1", payload), Version: "p1"}}}
	if h := startWith(t, rt, time.Hour, pin).Health(); h.State != module.Healthy {
		t.Fatalf("pinned: health = %+v", h)
	}
}

// A poll picks up a newly pushed set, keeps the verified engine when a
// later push does not verify, does not reload a set that already failed,
// and drops a set the agent removed.
func TestPushedSetPolled(t *testing.T) {
	_, priv := newKey(t)
	rt := &pushRT{Runtime: &moduletest.Runtime{Module: "prevent", Dir: t.TempDir()}, arts: map[string]moduletest.Artefact{}}
	m := startWith(t, rt, time.Hour, pushOff) // polls driven by hand below
	versions := func() string {
		if e := m.engine.Load(); e != nil {
			return strings.Join(e.Versions, ",")
		}
		return ""
	}
	reads := func() int {
		rt.mu.Lock()
		defer rt.mu.Unlock()
		return rt.reads
	}
	if versions() != "" {
		t.Fatal("engine without sets")
	}
	n := reads()
	m.pollPushed()
	if got := reads() - n; got != len(pushedKinds)+1 { // +1: the indicator set (indicators.go)
		t.Fatalf("an unchanged poll read %d times, want one probe", got)
	}

	payload := hashSetFor(t, []byte("y"), "Test.Y")
	rt.set(module.ArtefactHashSet, &moduletest.Artefact{Data: sign(t, priv, KindHashSet, "p1", payload), Version: "p1"})
	m.pollPushed()
	if v := versions(); v != "hash_set:p1" {
		t.Fatalf("versions = %q", v)
	}
	rt.set(module.ArtefactYaraSet, &moduletest.Artefact{Data: sign(t, priv, KindYaraSet, "y1", []byte(`rule T { strings: $a = "zz" condition: $a }`)), Version: "y1"})
	m.pollPushed()
	if v := versions(); v != "hash_set:p1,yara_set:y1" {
		t.Fatalf("versions = %q", v)
	}

	rt.set(module.ArtefactHashSet, &moduletest.Artefact{Err: errors.New("signature does not verify")})
	m.pollPushed()
	if h := m.Health(); h.State != module.Degraded || !strings.Contains(h.Detail, "signature does not verify") {
		t.Fatalf("health = %+v", h)
	}
	if v := versions(); v != "hash_set:p1,yara_set:y1" {
		t.Fatalf("verified engine dropped: %q", v)
	}
	n = reads()
	m.pollPushed()
	if got := reads() - n; got != len(pushedKinds)+1 { // +1: the indicator set (indicators.go)
		t.Fatalf("a failed set was reloaded: %d reads, want one probe", got)
	}

	rt.set(module.ArtefactHashSet, nil)
	m.pollPushed()
	if v, h := versions(), m.Health(); v != "yara_set:y1" || h.State != module.Healthy {
		t.Fatalf("versions = %q, health = %+v", v, h)
	}
}
