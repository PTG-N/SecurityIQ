package devicecontrol

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module/moduletest"
)

// fakeBackend is an in-memory device source and enforcer.
type fakeBackend struct {
	mu        sync.Mutex
	devices   []Device
	listErr   error
	enforceFn func(d Device, action string) error
	enforced  map[string]string
	global    *Global
	calls     []string
}

func newFake(devs ...Device) *fakeBackend {
	return &fakeBackend{devices: devs, enforced: map[string]string{}}
}

func (f *fakeBackend) Name() string { return "fake" }
func (f *fakeBackend) List(context.Context) ([]Device, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Device(nil), f.devices...), f.listErr
}
func (f *fakeBackend) setDevices(d ...Device) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.devices = d
}
func (f *fakeBackend) ApplyGlobal(_ context.Context, g Global, rec *Record) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.global = &g
	rec.Registry = []string{"fake|global"}
	f.calls = append(f.calls, "apply_global")
	return nil
}
func (f *fakeBackend) RemoveGlobal(_ context.Context, rec *Record) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.global != nil {
		f.calls = append(f.calls, "remove_global")
	}
	f.global = nil
	rec.Registry = nil
	return nil
}
func (f *fakeBackend) Enforce(_ context.Context, d Device, action, _ string, rec *Record) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, action+":"+d.Key)
	if f.enforceFn != nil {
		if err := f.enforceFn(d, action); err != nil {
			return "fake", err
		}
	}
	rec.init()
	f.enforced[d.Key] = action
	if action == ActReadOnly {
		rec.ReadOnly[d.Key] = "fake"
	} else {
		rec.Disabled[d.Key] = "fake"
	}
	return "fake", nil
}
func (f *fakeBackend) Release(_ context.Context, key string, rec *Record) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	rec.init()
	f.calls = append(f.calls, "release:"+key)
	delete(f.enforced, key)
	delete(rec.Disabled, key)
	delete(rec.ReadOnly, key)
	return nil
}
func (f *fakeBackend) ConsoleUser() string { return "alice" }
func (f *fakeBackend) state(key string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.enforced[key]
}

var (
	stick    = Device{Key: "stick", VendorID: "0781", ProductID: "5581", Serial: "4C530001", Class: ClassMassStorage, Bus: "usb", Name: "SanDisk Ultra"}
	stick2   = Device{Key: "stick2", VendorID: "0951", ProductID: "1666", Serial: "AA11", Class: ClassMassStorage, Bus: "usb"}
	keyboard = Device{Key: "kbd", VendorID: "046d", ProductID: "c31c", Class: ClassHID, Bus: "usb", HasHID: true}
	combo    = Device{Key: "combo", VendorID: "1234", ProductID: "0001", Class: ClassMassStorage, Bus: "usb", HasHID: true}
	sysdisk  = Device{Key: "boot", VendorID: "0bda", ProductID: "9210", Class: ClassMassStorage, Bus: "usb", Protected: true, ProtectReason: "system disk"}
	phone    = Device{Key: "phone", VendorID: "18d1", ProductID: "4ee1", Class: ClassMTP, Bus: "usb"}
	nic      = Device{Key: "nic", VendorID: "0b95", ProductID: "1790", Class: ClassNetwork, Bus: "usb"}
	printer  = Device{Key: "printer", VendorID: "03f0", ProductID: "0001", Class: ClassPrinter, Bus: "usb"}
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func setup(t *testing.T, be *fakeBackend, dir string) (*Module, *moduletest.Runtime, *clock) {
	t.Helper()
	clk := &clock{t: time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)}
	m := newWith(be, clk.now)
	m.tickEvery = time.Hour // tests drive runOnce
	if dir == "" {
		dir = t.TempDir()
	}
	rt := &moduletest.Runtime{Dir: dir, Module: Name}
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Stop(context.Background()) })
	return m, rt, clk
}

func cmd(id string, typ command.Type, params map[string]string) command.Command {
	return command.Command{ID: id, Type: typ, DeviceID: "DEV-TEST000000000000", Params: params}
}

func applyCmd(id string, section []byte) command.Command {
	return cmd(id, command.ApplyDeviceControl, map[string]string{"policySha256": sectionSHA256(section)})
}

const blockStorage = `{"classes":{"mass_storage":"block","mtp":"block"},"notify_text":"USB storage is blocked by Quest Global policy.","allow_list":[{"id":"0951:1666:AA11","note":"backup disk"}]}`

func eventsOf(rt *moduletest.Runtime, typ events.Type) []events.Event {
	var out []events.Event
	for _, e := range rt.Events() {
		if e.Type == typ {
			out = append(out, e)
		}
	}
	return out
}

func noInvalid(t *testing.T, rt *moduletest.Runtime) {
	t.Helper()
	if inv := rt.Invalid(); len(inv) > 0 {
		t.Fatalf("invalid events: %v", inv)
	}
}

func TestParseConfig(t *testing.T) {
	good := []string{``, `null`, `{}`, blockStorage,
		`{"mode":"audit","default_action":"block","classes":{"hid":"allow","hub":"audit","cd_dvd":"read_only"},"encrypted_models":[{"id":"0951:1666","name":"IronKey"}],"max_exception_hours":168,"poll_interval_seconds":60,"linux_strict":true}`}
	for _, g := range good {
		if _, err := parseConfig(json.RawMessage(g)); err != nil {
			t.Errorf("%s: %v", g, err)
		}
	}
	bad := map[string]string{
		`{"classes":{"hid":"block"}}`:                        "never blocked",
		`{"classes":{"hub":"read_only"}}`:                    "never blocked",
		`{"classes":{"mtp":"read_only"}}`:                    "read_only exists only",
		`{"default_action":"read_only"}`:                     "default_action read_only",
		`{"default_action":"deny"}`:                          "default_action",
		`{"classes":{"usb_stick":"block"}}`:                  "unknown class",
		`{"blockk":true}`:                                    "unknown field",
		`{"mode":"strict"}`:                                  "mode",
		`{"allow_list":[{"id":"0781:55AB"}]}`:                "allow_list[0].id",
		`{"allow_list":[{"id":"0781:5581:a b"}]}`:            "allow_list[0].id",
		`{"encrypted_models":[{"id":"0781:5581:x"}]}`:        "encrypted_models[0].id",
		`{"max_exception_hours":169}`:                        "max_exception_hours",
		`{"poll_interval_seconds":0.5}`:                      "devicecontrol policy",
		`{"notify_text":"` + strings.Repeat("x", 501) + `"}`: "notify_text",
	}
	for in, want := range bad {
		if _, err := parseConfig(json.RawMessage(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", in, err, want)
		}
	}
}

// Without an APPLY the module only reports: a bad or missing policy never blocks.
func TestMonitorOnlyWithoutApply(t *testing.T) {
	be := newFake(stick, keyboard)
	m, rt, _ := setup(t, be, "")
	if err := m.ApplyPolicy(json.RawMessage(blockStorage)); err != nil {
		t.Fatal(err)
	}
	m.runOnce()
	if be.state("stick") != "" {
		t.Fatal("a policy without APPLY_DEVICE_CONTROL blocked a device")
	}
	if n := len(eventsOf(rt, events.DeviceConnect)); n != 2 {
		t.Fatalf("device_connect events: %d", n)
	}
	for _, e := range eventsOf(rt, events.DeviceConnect) {
		if e.ResponseStatus != events.RespAllowed || e.User != "alice" || e.Device == nil {
			t.Errorf("event %+v", e)
		}
	}
	if h := m.Health(); !strings.Contains(h.Detail, "no APPLY_DEVICE_CONTROL") || !strings.Contains(h.Detail, "awaits its APPLY") {
		t.Errorf("health %q", h.Detail)
	}
	// A refused section changes nothing either.
	if err := m.ApplyPolicy(json.RawMessage(`{"classes":{"hid":"block"}}`)); err == nil {
		t.Fatal("hid block accepted")
	}
	noInvalid(t, rt)
}

func TestApplyBlocksOnlyWhatPolicySays(t *testing.T) {
	be := newFake(stick, stick2, keyboard, combo, sysdisk, phone, nic, printer)
	m, rt, _ := setup(t, be, "")
	sec := []byte(blockStorage)
	if err := m.ApplyPolicy(sec); err != nil {
		t.Fatal(err)
	}
	res := m.Execute(context.Background(), applyCmd("c-apply", sec))
	if res.Status != command.Succeeded {
		t.Fatalf("apply: %+v", res)
	}
	want := map[string]string{"stick": ActBlock, "phone": ActBlock}
	for _, d := range []Device{stick, stick2, keyboard, combo, sysdisk, phone, nic, printer} {
		if got := be.state(d.Key); got != want[d.Key] {
			t.Errorf("%s: enforced %q, want %q", d.Key, got, want[d.Key])
		}
	}
	if be.global == nil || be.global.ClassActions[ClassMassStorage] != ActBlock || be.global.ClassActions[ClassHID] != "" {
		t.Fatalf("global %+v", be.global)
	}
	if !strings.Contains(strings.Join(be.global.AllowIDs, ","), "0951:1666:AA11") {
		t.Errorf("allow ids %v", be.global.AllowIDs)
	}
	blocked := eventsOf(rt, events.DeviceBlocked)
	if len(blocked) != 2 {
		t.Fatalf("device_blocked: %d", len(blocked))
	}
	for _, e := range blocked {
		if e.ResponseStatus != events.RespBlocked || e.Raw["notification"] == nil || e.Raw["policy_sha256"] != sectionSHA256(sec) {
			t.Errorf("blocked event %+v", e)
		}
	}
	if !strings.Contains(m.Health().Detail, "enforcing") {
		t.Errorf("health %q", m.Health().Detail)
	}
	// A later plug-in is blocked by the applied state, without a new command.
	extra := Device{Key: "stick3", VendorID: "abcd", ProductID: "0001", Class: ClassMassStorage, Bus: "usb"}
	be.setDevices(stick, keyboard, extra)
	m.runOnce()
	if be.state("stick3") != ActBlock {
		t.Fatal("later plug-in not blocked")
	}
	if n := len(eventsOf(rt, events.DeviceDisconnect)); n < 5 {
		t.Errorf("device_disconnect events: %d", n)
	}
	// A newer policy alone does not change enforcement (rule 7).
	if err := m.ApplyPolicy(json.RawMessage(`{"classes":{"mass_storage":"allow"}}`)); err != nil {
		t.Fatal(err)
	}
	m.runOnce()
	if be.state("stick") != ActBlock {
		t.Fatal("a policy update without APPLY released a device")
	}
	noInvalid(t, rt)
}

func TestApplyWaitsForItsSection(t *testing.T) {
	be := newFake(stick)
	m, rt, clk := setup(t, be, "")
	sec := []byte(blockStorage)
	res := m.Execute(context.Background(), applyCmd("c-early", sec))
	if res.Status != command.Accepted {
		t.Fatalf("early apply: %+v", res)
	}
	if be.state("stick") != "" {
		t.Fatal("enforced before the section arrived")
	}
	if err := m.ApplyPolicy(sec); err != nil {
		t.Fatal(err)
	}
	done := rt.Completed()
	if len(done) != 1 || done[0].CommandID != "c-early" || done[0].Status != command.Succeeded {
		t.Fatalf("completed %+v", done)
	}
	if be.state("stick") != ActBlock {
		t.Fatal("not enforced after the section arrived")
	}
	// A section the module refuses fails its APPLY at once, and a pending one too.
	badSec := []byte(`{"classes":{"hid":"block"}}`)
	_ = m.ApplyPolicy(badSec)
	if r := m.Execute(context.Background(), applyCmd("c-bad", badSec)); r.Status != command.Failed || !strings.Contains(r.Detail, "refused") {
		t.Fatalf("refused section: %+v", r)
	}
	other := []byte(`{"classes":{"cd_dvd":"block"}}`)
	if r := m.Execute(context.Background(), applyCmd("c-late", other)); r.Status != command.Accepted {
		t.Fatalf("%+v", r)
	}
	clk.add(pendingApplyWait + time.Second)
	m.runOnce()
	done = rt.Completed()
	if last := done[len(done)-1]; last.CommandID != "c-late" || last.Status != command.Failed {
		t.Fatalf("timeout: %+v", done)
	}
}

func TestExceptionGrantExpiryAndRestart(t *testing.T) {
	be := newFake(stick, keyboard)
	dir := t.TempDir()
	m, rt, clk := setup(t, be, dir)
	sec := []byte(blockStorage)
	_ = m.ApplyPolicy(sec)
	m.Execute(context.Background(), applyCmd("c-apply", sec))
	if be.state("stick") != ActBlock {
		t.Fatal("not blocked")
	}
	exp := clk.now().Add(2 * time.Hour).Unix()
	grant := cmd("c-grant", command.AllowDeviceTemporarily, map[string]string{"device": "0781:5581:4C530001", "expiresAt": strconv.FormatInt(exp, 10)})
	if r := m.Execute(context.Background(), grant); r.Status != command.Succeeded {
		t.Fatalf("grant: %+v", r)
	}
	if be.state("stick") != "" {
		t.Fatal("exception did not release the device")
	}
	if !strings.Contains(strings.Join(be.global.AllowIDs, ","), "0781:5581:4C530001") {
		t.Errorf("exception not in the OS allow ids: %v", be.global.AllowIDs)
	}
	// Restart with the exception still valid: still allowed, state re-applied.
	_ = m.Stop(context.Background())
	m2, rt2, clk2 := setup(t, be, dir)
	clk2.t = clk.now()
	m2.runOnce()
	if be.state("stick") != "" {
		t.Fatal("exception lost across restart")
	}
	var reapply bool
	for _, e := range eventsOf(rt2, events.ResponseAction) {
		reapply = reapply || (e.Raw["trigger"] == "device_control_reapply" && e.CommandID == "c-apply")
	}
	if !reapply {
		t.Error("no re-apply event at start")
	}
	// Expiry by the module's own clock: no server, no runtime call needed.
	clk2.add(2*time.Hour + time.Second)
	m2.runOnce()
	if be.state("stick") != ActBlock {
		t.Fatal("device not blocked again after the exception expired")
	}
	var expired bool
	for _, e := range eventsOf(rt2, events.ResponseAction) {
		expired = expired || (e.Raw["trigger"] == "exception_expired" && e.CommandID == "c-grant")
	}
	if !expired {
		t.Error("no exception_expired event")
	}
	noInvalid(t, rt)
	noInvalid(t, rt2)
}

// An exception that expired while the agent was stopped is lifted at start.
func TestExceptionExpiredWhileStopped(t *testing.T) {
	be := newFake(stick)
	dir := t.TempDir()
	m, _, clk := setup(t, be, dir)
	sec := []byte(blockStorage)
	_ = m.ApplyPolicy(sec)
	m.Execute(context.Background(), applyCmd("c-apply", sec))
	exp := clk.now().Add(10 * time.Minute).Unix()
	m.Execute(context.Background(), cmd("c-grant", command.AllowDeviceTemporarily, map[string]string{"device": "0781:5581", "expiresAt": strconv.FormatInt(exp, 10)}))
	if be.state("stick") != "" {
		t.Fatal("model-wide exception did not release")
	}
	_ = m.Stop(context.Background())
	clk2 := &clock{t: clk.now().Add(time.Hour)}
	m2 := newWith(be, clk2.now)
	m2.tickEvery = time.Hour
	rt2 := &moduletest.Runtime{Dir: dir, Module: Name}
	if err := m2.Start(context.Background(), rt2); err != nil {
		t.Fatal(err)
	}
	defer m2.Stop(context.Background())
	if be.state("stick") != ActBlock {
		t.Fatal("expired exception still allowed after start")
	}
	var ex []exception
	raw, _ := os.ReadFile(filepath.Join(dir, exceptionsFile))
	_ = json.Unmarshal(raw, &ex)
	if len(ex) != 0 {
		t.Errorf("expired exception still persisted: %+v", ex)
	}
}

func TestExceptionLimitsAndRevoke(t *testing.T) {
	be := newFake(stick)
	m, rt, clk := setup(t, be, "")
	sec := []byte(`{"classes":{"mass_storage":"block"},"max_exception_hours":4}`)
	_ = m.ApplyPolicy(sec)
	m.Execute(context.Background(), applyCmd("c-apply", sec))
	at := func(d time.Duration) string { return strconv.FormatInt(clk.now().Add(d).Unix(), 10) }
	for name, exp := range map[string]string{"past": at(-time.Minute), "over policy": at(5 * time.Hour), "over hard cap": at(8 * 24 * time.Hour)} {
		r := m.Execute(context.Background(), cmd("c-"+name, command.AllowDeviceTemporarily, map[string]string{"device": "0781:5581", "expiresAt": exp}))
		if r.Status != command.Failed {
			t.Errorf("%s: %+v", name, r)
		}
	}
	m.Execute(context.Background(), cmd("c-ok", command.AllowDeviceTemporarily, map[string]string{"device": "0781:5581:4C530001", "expiresAt": at(time.Hour)}))
	if be.state("stick") != "" {
		t.Fatal("not released")
	}
	if r := m.Execute(context.Background(), cmd("c-rev", command.RevokeDeviceException, map[string]string{"device": "0781:5581:4C530001"})); r.Status != command.Succeeded {
		t.Fatalf("revoke %+v", r)
	}
	if be.state("stick") != ActBlock {
		t.Fatal("revoke did not block again")
	}
	if r := m.Execute(context.Background(), cmd("c-rev2", command.RevokeDeviceException, map[string]string{"device": "0781:5581:4C530001"})); r.Status != command.Succeeded {
		t.Fatalf("idempotent revoke %+v", r)
	}
	noInvalid(t, rt)
}

func TestRemoveIsBreakGlass(t *testing.T) {
	be := newFake(stick, phone)
	dir := t.TempDir()
	m, rt, _ := setup(t, be, dir)
	sec := []byte(blockStorage)
	_ = m.ApplyPolicy(sec)
	m.Execute(context.Background(), applyCmd("c-apply", sec))
	if r := m.Execute(context.Background(), cmd("c-rm", command.RemoveDeviceControl, nil)); r.Status != command.Succeeded {
		t.Fatalf("remove %+v", r)
	}
	if be.state("stick") != "" || be.state("phone") != "" || be.global != nil {
		t.Fatal("remove left enforcement")
	}
	if _, err := os.Stat(filepath.Join(dir, appliedFile)); !os.IsNotExist(err) {
		t.Fatal("applied.json kept")
	}
	if _, err := os.Stat(filepath.Join(dir, enforcedFile)); !os.IsNotExist(err) {
		t.Fatal("enforced.json kept with nothing enforced")
	}
	m.runOnce()
	if be.state("stick") != "" {
		t.Fatal("re-blocked after remove")
	}
	noInvalid(t, rt)
}

func TestCorruptAppliedStateEnforcesNothing(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, appliedFile), []byte(`{not json`), 0o600); err != nil {
		t.Fatal(err)
	}
	be := newFake(stick)
	m, _, _ := setup(t, be, dir)
	m.runOnce()
	if be.state("stick") != "" {
		t.Fatal("corrupt state blocked a device")
	}
	if h := m.Health(); h.State != "degraded" || !strings.Contains(h.Detail, "enforcing nothing") {
		t.Fatalf("health %+v", h)
	}
	// A tampered section (hash mismatch) is refused the same way.
	a := appliedState{CommandID: "x", PolicySHA256: sectionSHA256([]byte(blockStorage)), Section: []byte(`{"classes":{"mass_storage":"block"}}`)}
	raw, _ := json.Marshal(a)
	dir2 := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir2, appliedFile), raw, 0o600)
	m2, _, _ := setup(t, newFake(stick), dir2)
	if !strings.Contains(m2.Health().Detail, "does not match") {
		t.Fatalf("health %q", m2.Health().Detail)
	}
}

func TestAuditModeChangesNothing(t *testing.T) {
	be := newFake(stick)
	m, rt, _ := setup(t, be, "")
	sec := []byte(`{"mode":"audit","classes":{"mass_storage":"block"}}`)
	_ = m.ApplyPolicy(sec)
	m.Execute(context.Background(), applyCmd("c", sec))
	be.setDevices(stick, stick2)
	m.runOnce()
	if be.state("stick") != "" || be.state("stick2") != "" || be.global != nil {
		t.Fatal("audit mode enforced")
	}
	var detected int
	for _, e := range eventsOf(rt, events.DeviceBlocked) {
		if e.ResponseStatus == events.RespDetected {
			detected++
		}
	}
	if detected == 0 {
		t.Fatal("no detected event in audit mode")
	}
	noInvalid(t, rt)
}

func TestEncryptedModelsReadOnlyAndFailures(t *testing.T) {
	enc := Device{Key: "enc", VendorID: "0951", ProductID: "1666", Class: ClassMassStorage, Bus: "usb"}
	cd := Device{Key: "cd", VendorID: "13fd", ProductID: "0840", Class: ClassCDDVD, Bus: "usb"}
	be := newFake(enc, cd, stick)
	be.enforceFn = func(d Device, action string) error {
		if d.Key == "stick" {
			return errors.New("access denied")
		}
		return nil
	}
	m, rt, _ := setup(t, be, "")
	sec := []byte(`{"classes":{"mass_storage":"read_only","cd_dvd":"block"},"encrypted_models":[{"id":"0951:1666","name":"Kingston IronKey"}]}`)
	_ = m.ApplyPolicy(sec)
	r := m.Execute(context.Background(), applyCmd("c", sec))
	if r.Status != command.Failed || !strings.Contains(r.Detail, "access denied") {
		t.Fatalf("apply with a failing device: %+v", r)
	}
	if be.state("enc") != "" || be.state("cd") != ActBlock {
		t.Fatalf("enc %q cd %q", be.state("enc"), be.state("cd"))
	}
	var failed bool
	for _, e := range eventsOf(rt, events.DeviceBlocked) {
		failed = failed || (e.ResponseStatus == events.RespFailed && e.Raw["error"] != nil)
	}
	if !failed {
		t.Fatal("no failed device_blocked event")
	}
	if m.Health().State != "degraded" {
		t.Errorf("health %+v", m.Health())
	}
	noInvalid(t, rt)
}

func TestNotStartedAndForeignCommands(t *testing.T) {
	m := newWith(newFake(), time.Now)
	if r := m.Execute(context.Background(), cmd("x", command.RemoveDeviceControl, nil)); r.Status != command.Failed {
		t.Fatalf("%+v", r)
	}
	m2, _, _ := setup(t, newFake(), "")
	if r := m2.Execute(context.Background(), cmd("y", command.ScanPath, nil)); r.Status != command.Rejected {
		t.Fatalf("%+v", r)
	}
	if len(m2.Handles()) != 4 {
		t.Fatal("handles")
	}
}

// Release builds have no fixture backend: the environment variable is ignored.
func TestFixtureNotInReleaseBuild(t *testing.T) {
	if fixtureBackend != nil {
		t.Skip("built with the devctlfixture tag")
	}
	t.Setenv(FixtureEnv, t.TempDir())
	if selectBackend().Name() == "fixture" {
		t.Fatal("fixture backend selected in a build without the devctlfixture tag")
	}
}

// The fixture backend itself (used by the local-pilot e2e).
func TestFixtureBackend(t *testing.T) {
	dir := t.TempDir()
	devs, _ := json.Marshal([]Device{stick, keyboard})
	_ = os.WriteFile(filepath.Join(dir, "devices.json"), devs, 0o600)
	f := newFixture(dir)
	m := newWith(f, time.Now)
	m.tickEvery = time.Hour
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: Name}
	_ = m.Start(context.Background(), rt)
	defer m.Stop(context.Background())
	sec := []byte(blockStorage)
	_ = m.ApplyPolicy(sec)
	if r := m.Execute(context.Background(), applyCmd("c", sec)); r.Status != command.Succeeded {
		t.Fatalf("%+v", r)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "enforcement.json"))
	var st fixtureState
	_ = json.Unmarshal(raw, &st)
	if st.Blocked["stick"] != ActBlock || st.Blocked["kbd"] != "" || st.Global == nil {
		t.Fatalf("fixture state %s", raw)
	}
	noInvalid(t, rt)
}
