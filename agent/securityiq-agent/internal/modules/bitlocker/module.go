// Package bitlocker is the agent's BitLocker module (decision 17, SME
// MGT-02.1; docs/agent/BITLOCKER-RANSOMWARE.md 2): volume status, recovery
// key escrow over the control-plane channel, rotation of a viewed key and
// turning BitLocker on with the escrow first. Windows only; everything goes
// through the embedded fixed script (backend_windows.go). A recovery
// password never reaches an event, a log line or an error message.
package bitlocker

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/escrow"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

// Name is the module name.
const Name = "bitlocker"

// FixtureEnv names the fixture folder (-tags bitlockerfixture builds only).
const FixtureEnv = "SECURITYIQ_BITLOCKER_FIXTURE"

const (
	pollInterval        = 15 * time.Minute
	pendingPollInterval = 20 * time.Second
	stateFile           = "state.json"
)

var (
	_ module.Module         = (*Module)(nil)
	_ module.CommandHandler = (*Module)(nil)
	_ module.PolicyConsumer = (*Module)(nil)
)

type escrowRecord struct {
	EscrowID string    `json:"escrow_id"`
	Volume   string    `json:"volume"`
	At       time.Time `json:"at"`
}

type pendingEnable struct {
	CommandID string    `json:"command_id"`
	Volume    string    `json:"volume"`
	Since     time.Time `json:"since"`
}

type persisted struct {
	Escrowed map[string]escrowRecord `json:"escrowed"`
	Pending  *pendingEnable          `json:"pending_enable,omitempty"`
}

// Module is the bitlocker capability.
type Module struct {
	mu      sync.Mutex
	rt      module.Runtime
	be      backend
	pol     *Policy
	pending *Policy
	st      persisted
	health  module.Health
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	poke    chan struct{}
	// lastSig and lastSent per volume: report on change or when due.
	lastSig  map[string]string
	lastSent map[string]time.Time
	now      func() time.Time
	// newBackend overrides backend selection in tests.
	newBackend func(stateDir string) backend
}

// New returns the module.
func New() *Module {
	return &Module{pol: &Policy{interval: defaultReportInterval}, poke: make(chan struct{}, 1),
		lastSig: map[string]string{}, lastSent: map[string]time.Time{}, now: time.Now,
		health: module.Health{State: module.Degraded, Detail: "not started", Since: time.Now().UTC()}}
}

func (m *Module) Name() string { return Name }

func (m *Module) pickBackend(stateDir string) backend {
	if m.newBackend != nil {
		return m.newBackend(stateDir)
	}
	if fixtureBackend != nil {
		if dir := os.Getenv(FixtureEnv); dir != "" {
			return fixtureBackend(dir)
		}
	}
	if platformBackend != nil {
		return platformBackend(stateDir)
	}
	return nil
}

// Supported: Windows (or the fixture).
func (m *Module) Supported() error {
	if m.newBackend != nil || platformBackend != nil || (fixtureBackend != nil && os.Getenv(FixtureEnv) != "") {
		return nil
	}
	return errors.New("BitLocker is Windows only")
}

func (m *Module) Handles() []command.Type {
	return []command.Type{command.EscrowBitLockerKey, command.RotateBitLockerKey, command.EnableBitLocker}
}

func (m *Module) Health() module.Health {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.health
}

func (m *Module) setHealthLocked(s module.HealthState, d string) {
	if m.health.State != s || m.health.Detail != d {
		m.health = module.Health{State: s, Detail: d, Since: m.now().UTC()}
	}
}

// ApplyPolicy parses the section; a refused section keeps the previous one.
func (m *Module) ApplyPolicy(section json.RawMessage) error {
	p, err := ParsePolicy(section)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		m.setHealthLocked(module.Degraded, "policy refused: "+err.Error())
		return err
	}
	if m.rt == nil {
		m.pending = p
		return nil
	}
	m.pol = p
	m.healthFromPolicyLocked()
	select {
	case m.poke <- struct{}{}:
	default:
	}
	return nil
}

func (m *Module) healthFromPolicyLocked() {
	switch {
	case m.be == nil:
		m.setHealthLocked(module.Unsupported, "BitLocker is Windows only")
	case !m.pol.Enabled:
		m.setHealthLocked(module.Healthy, "status reporting only; escrow off by policy")
	default:
		m.setHealthLocked(module.Healthy, "escrow on (key "+m.pol.EscrowKeyID+"), backend "+m.be.Method())
	}
}

// Start loads state and starts the status loop.
func (m *Module) Start(ctx context.Context, rt module.Runtime) error {
	if rt.StateDir() == "" {
		return errors.New("bitlocker needs a state directory")
	}
	if err := os.MkdirAll(rt.StateDir(), 0o700); err != nil {
		return err
	}
	be := m.pickBackend(rt.StateDir())
	ctx, cancel := context.WithCancel(ctx)
	m.mu.Lock()
	m.rt, m.be, m.cancel = rt, be, cancel
	if m.pending != nil {
		m.pol, m.pending = m.pending, nil
	}
	m.st = persisted{Escrowed: map[string]escrowRecord{}}
	if raw, err := os.ReadFile(filepath.Join(rt.StateDir(), stateFile)); err == nil {
		_ = json.Unmarshal(raw, &m.st)
		if m.st.Escrowed == nil {
			m.st.Escrowed = map[string]escrowRecord{}
		}
	}
	m.healthFromPolicyLocked()
	m.mu.Unlock()
	if be == nil {
		return nil
	}
	m.wg.Add(1)
	go m.loop(ctx)
	return nil
}

func (m *Module) Stop(ctx context.Context) error {
	m.mu.Lock()
	cancel := m.cancel
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	done := make(chan struct{})
	go func() { m.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *Module) saveLocked() {
	b, _ := json.MarshalIndent(m.st, "", "  ")
	p := filepath.Join(m.rt.StateDir(), stateFile)
	tmp := p + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, p)
	}
}

func (m *Module) loop(ctx context.Context) {
	defer m.wg.Done()
	m.report(ctx, "start")
	for {
		m.mu.Lock()
		wait := pollInterval
		if m.st.Pending != nil {
			wait = pendingPollInterval
		}
		m.mu.Unlock()
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-m.poke:
			t.Stop()
			m.report(ctx, "policy")
		case <-t.C:
			m.report(ctx, "poll")
		}
	}
}

// ── status ────────────────────────────────────────────────────────────

func typeName(t int) string {
	if n, ok := protectorTypes[t]; ok {
		return n
	}
	return "unknown"
}

func volumeTypeName(t int) string {
	switch t {
	case 0:
		return "os"
	case 1:
		return "fixed"
	case 2:
		return "removable"
	}
	return "unknown"
}

func protectionName(p int) string {
	switch p {
	case 0:
		return "off"
	case 1:
		return "on"
	}
	return "unknown"
}

func hasType(v Volume, t int) bool {
	for _, p := range v.Protectors {
		if p.Type == t {
			return true
		}
	}
	return false
}

func (m *Module) statusRaw(v Volume, tpm TPM, source string) map[string]interface{} {
	prots := make([]interface{}, 0, len(v.Protectors))
	escrowed := []interface{}{}
	m.mu.Lock()
	for _, p := range v.Protectors {
		prots = append(prots, map[string]interface{}{"id": p.ID, "type": typeName(p.Type)})
		if _, ok := m.st.Escrowed[p.ID]; ok && p.Type == 3 {
			escrowed = append(escrowed, p.ID)
		}
	}
	m.mu.Unlock()
	method, ok := encryptionMethods[v.Method]
	if !ok {
		method = "unknown"
	}
	conv, ok := conversions[v.Conversion]
	if !ok {
		conv = "unknown"
	}
	return map[string]interface{}{
		"volume": v.Letter, "volume_type": volumeTypeName(v.VolumeType), "protection": protectionName(v.Protection),
		"conversion": conv, "encryption_percentage": v.Percentage, "encryption_method": method,
		"protectors": prots, "recovery_password": hasType(v, 3),
		"tpm":                    map[string]interface{}{"present": tpm.Present, "ready": tpm.Ready},
		"escrowed_protector_ids": escrowed, "source": source,
	}
}

func (m *Module) emit(e events.Event) {
	m.mu.Lock()
	rt := m.rt
	m.mu.Unlock()
	if rt == nil {
		return
	}
	now := m.now().UTC()
	e.ID, e.OccurredAt, e.DeviceID, e.Hostname, e.Module = events.NewID(now), now, rt.DeviceID(), rt.Hostname(), Name
	if err := rt.Emit(e); err != nil {
		rt.Logger().Printf("bitlocker: emit %s: %v", e.Type, err)
	}
}

// report reads every volume and emits bitlocker_status for each volume
// that changed or is due; it also completes a pending ENABLE_BITLOCKER.
func (m *Module) report(ctx context.Context, why string) {
	m.mu.Lock()
	be, interval := m.be, m.pol.interval
	m.mu.Unlock()
	if be == nil {
		return
	}
	st, err := be.Status(ctx)
	if err != nil {
		m.mu.Lock()
		m.setHealthLocked(module.Degraded, "status: "+err.Error())
		m.mu.Unlock()
		return
	}
	m.mu.Lock()
	m.healthFromPolicyLocked()
	m.mu.Unlock()
	now := m.now()
	for _, v := range st.Volumes {
		if checkVolume(v.Letter) != nil {
			continue
		}
		raw := m.statusRaw(v, st.TPM, be.Method())
		sigb, _ := json.Marshal(raw)
		sig := string(sigb)
		m.mu.Lock()
		due := m.lastSig[v.Letter] != sig || now.Sub(m.lastSent[v.Letter]) >= interval || why == "command"
		if due {
			m.lastSig[v.Letter], m.lastSent[v.Letter] = sig, now
		}
		m.mu.Unlock()
		if !due {
			continue
		}
		sev := events.SevInfo
		if v.VolumeType == 0 && v.Protection != 1 {
			sev = events.SevMedium
		}
		m.emit(events.Event{Type: events.BitLockerStatus, Severity: sev, Raw: raw})
	}
	m.completePending(st)
}

func findVolume(st Status, letter string) (Volume, bool) {
	for _, v := range st.Volumes {
		if v.Letter == letter {
			return v, true
		}
	}
	return Volume{}, false
}

func (m *Module) completePending(st Status) {
	m.mu.Lock()
	p := m.st.Pending
	rt := m.rt
	m.mu.Unlock()
	if p == nil || rt == nil {
		return
	}
	v, ok := findVolume(st, p.Volume)
	res := command.Result{CommandID: p.CommandID, Type: command.EnableBitLocker, Module: Name}
	switch {
	case !ok:
		res.Status, res.Detail = command.Failed, "volume "+p.Volume+" is gone"
	case v.Conversion == 1 && v.Protection == 1:
		res.Status, res.Detail = command.Succeeded, fmt.Sprintf("%s encrypted (%s) and protected; recovery password escrowed first", p.Volume, encryptionMethods[v.Method])
	case v.Conversion == 2 || v.Conversion == 4:
		return // still encrypting (or paused by Windows)
	default:
		res.Status, res.Detail = command.Failed, fmt.Sprintf("%s did not start encrypting (conversion %s)", p.Volume, conversions[v.Conversion])
	}
	res.FinishedAt = m.now().UTC()
	m.mu.Lock()
	m.st.Pending = nil
	m.saveLocked()
	m.mu.Unlock()
	rt.CompleteCommand(res)
}

// ── commands ──────────────────────────────────────────────────────────

// Execute handles the three BitLocker commands (verified by
// command.Verifier; the guard gated ENABLE_BITLOCKER).
func (m *Module) Execute(ctx context.Context, c command.Command) command.Result {
	res := command.Result{CommandID: c.ID, Type: c.Type, Module: Name}
	defer func() {
		if res.FinishedAt.IsZero() {
			res.FinishedAt = m.now().UTC()
		}
		m.report(ctx, "command")
	}()
	m.mu.Lock()
	be, pol := m.be, m.pol
	m.mu.Unlock()
	fail := func(format string, a ...interface{}) command.Result {
		res.Status, res.Detail = command.Failed, fmt.Sprintf(format, a...)
		return res
	}
	if be == nil {
		res.Status, res.Detail = command.Unsupported, "BitLocker is Windows only"
		return res
	}
	if !pol.Enabled || pol.key == nil {
		return fail("BitLocker escrow is off by policy (no bitlocker section with an escrow key)")
	}
	switch c.Type {
	case command.EscrowBitLockerKey:
		return m.execEscrow(ctx, c, be, pol, res)
	case command.RotateBitLockerKey:
		return m.execRotate(ctx, c, be, pol, res)
	case command.EnableBitLocker:
		return m.execEnable(ctx, c, be, pol, res)
	}
	res.Status, res.Detail = command.Unsupported, "bitlocker does not handle "+string(c.Type)
	return res
}

func (m *Module) execEscrow(ctx context.Context, c command.Command, be backend, pol *Policy, res command.Result) command.Result {
	var vols []string
	if v := c.Params["volume"]; v != "" {
		vol, err := volumeArg(v)
		if err != nil {
			res.Status, res.Detail = command.Failed, err.Error()
			return res
		}
		vols = []string{vol}
	}
	add := c.Params["addProtector"]
	if add != "" && add != "yes" {
		res.Status, res.Detail = command.Failed, "addProtector must be yes"
		return res
	}
	if add == "yes" && !pol.AllowAddProtector {
		res.Status, res.Detail = command.Failed, "policy does not allow adding a recovery password protector (allow_add_protector)"
		return res
	}
	st, err := be.Status(ctx)
	if err != nil {
		res.Status, res.Detail = command.Failed, "status: "+err.Error()
		return res
	}
	if len(vols) == 0 {
		for _, v := range st.Volumes {
			if (v.VolumeType == 0 || v.VolumeType == 1) && (hasType(v, 3) || add == "yes") {
				vols = append(vols, v.Letter)
			}
		}
		if len(vols) == 0 {
			res.Status, res.Detail = command.Failed, "no volume has a recovery password protector"
			return res
		}
	}
	var done, failed []string
	out := map[string]interface{}{}
	for _, vol := range vols {
		if _, ok := findVolume(st, vol); !ok {
			failed = append(failed, vol+": no such volume")
			continue
		}
		ids, err := m.escrowVolume(ctx, be, pol, c.ID, vol, add == "yes", "")
		if err != nil {
			failed = append(failed, vol+": "+err.Error())
			continue
		}
		done = append(done, fmt.Sprintf("%s (%d protector(s))", vol, len(ids)))
		out[vol] = ids
	}
	res.Output = out
	if len(failed) > 0 {
		res.Status, res.Detail = command.Failed, "escrow failed: "+strings.Join(failed, "; ")
		if len(done) > 0 {
			res.Detail += "; escrowed: " + strings.Join(done, ", ")
		}
		return res
	}
	res.Status, res.Detail = command.Succeeded, "escrowed: "+strings.Join(done, ", ")
	return res
}

// escrowVolume escrows every recovery password protector of vol (only
// onlyID when set). With add, one is added first when there is none.
func (m *Module) escrowVolume(ctx context.Context, be backend, pol *Policy, cmdID, vol string, add bool, onlyID string) ([]string, error) {
	recs, err := be.ReadRecovery(ctx, vol)
	if err != nil {
		return nil, err
	}
	defer func() { clearRecovery(recs) }()
	added := false
	if len(recs) == 0 {
		if !add {
			return nil, errors.New("no recovery password protector; policy or command does not allow adding one")
		}
		if _, err := be.AddRecovery(ctx, vol); err != nil {
			return nil, err
		}
		added = true
		if recs, err = be.ReadRecovery(ctx, vol); err != nil {
			return nil, err
		}
		if len(recs) == 0 {
			return nil, errors.New("added a recovery password protector but cannot read it")
		}
	}
	var ids []string
	for _, r := range recs {
		if onlyID != "" && r.ID != onlyID {
			continue
		}
		escrowID, err := m.escrowOne(ctx, pol, cmdID, vol, r)
		raw := map[string]interface{}{"volume": vol, "protector_id": r.ID, "added": added}
		sev := events.SevInfo
		if err != nil {
			raw["outcome"], raw["reason"] = "failed", err.Error()
			sev = events.SevHigh
		} else {
			raw["outcome"], raw["escrow_id"] = "escrowed", escrowID
		}
		m.emit(events.Event{Type: events.BitLockerEscrow, Severity: sev, CommandID: cmdID, Raw: raw})
		if err != nil {
			return ids, err
		}
		ids = append(ids, r.ID)
	}
	if len(ids) == 0 {
		return nil, errors.New("protector not found on the volume")
	}
	return ids, nil
}

// escrowOne seals one password, sends it, checks the fingerprint and
// records the escrow.
func (m *Module) escrowOne(ctx context.Context, pol *Policy, cmdID, vol string, r Recovery) (string, error) {
	m.mu.Lock()
	rt := m.rt
	m.mu.Unlock()
	ke, ok := rt.(module.KeyEscrow)
	if !ok {
		return "", module.ErrNoKeyEscrow
	}
	b := escrow.Binding{DeviceID: rt.DeviceID(), CommandID: cmdID, Volume: vol, ProtectorID: r.ID, KeyID: pol.EscrowKeyID}
	sealed, fp, err := escrow.Seal(pol.key, b, r.Password)
	if err != nil {
		return "", err
	}
	ack, err := ke.EscrowRecoveryKey(ctx, module.EscrowRequest{CommandID: cmdID, Volume: vol, ProtectorID: r.ID, KeyID: pol.EscrowKeyID,
		EphemeralPublicKey: sealed.EphemeralPublicKey, Nonce: sealed.Nonce, Ciphertext: sealed.Ciphertext})
	if err != nil {
		return "", fmt.Errorf("escrow call: %v", err)
	}
	if !ack.Stored || !hmac.Equal(ack.Fingerprint, fp) {
		return "", errors.New("the control plane did not confirm the escrow (stored false or fingerprint mismatch)")
	}
	m.mu.Lock()
	m.st.Escrowed[r.ID] = escrowRecord{EscrowID: ack.EscrowID, Volume: vol, At: m.now().UTC()}
	m.saveLocked()
	m.mu.Unlock()
	return ack.EscrowID, nil
}

func (m *Module) execRotate(ctx context.Context, c command.Command, be backend, pol *Policy, res command.Result) command.Result {
	vol, err := volumeArg(c.Params["volume"])
	if err == nil {
		var old string
		if old, err = protectorArg(c.Params["protectorId"]); err == nil {
			return m.rotate(ctx, c, be, pol, res, vol, old)
		}
	}
	res.Status, res.Detail = command.Failed, err.Error()
	return res
}

func (m *Module) rotate(ctx context.Context, c command.Command, be backend, pol *Policy, res command.Result, vol, old string) command.Result {
	st, err := be.Status(ctx)
	if err != nil {
		res.Status, res.Detail = command.Failed, "status: "+err.Error()
		return res
	}
	v, ok := findVolume(st, vol)
	isRP := false
	for _, p := range v.Protectors {
		if p.ID == old && p.Type == 3 {
			isRP = true
		}
	}
	if !ok || !isRP {
		res.Status, res.Detail = command.Failed, old+" is not a recovery password protector of "+vol
		return res
	}
	newID, err := be.AddRecovery(ctx, vol)
	if err != nil {
		res.Status, res.Detail = command.Failed, "add a new recovery password: "+err.Error()
		return res
	}
	if _, err := m.escrowVolume(ctx, be, pol, c.ID, vol, false, newID); err != nil {
		// Both protectors stay: the viewed one is still valid.
		res.Status, res.Detail = command.Failed, "new recovery password not escrowed, the old one was kept: "+err.Error()
		return res
	}
	if err := be.DeleteProtector(ctx, vol, old); err != nil {
		res.Status, res.Detail = command.Failed, "new recovery password escrowed, but deleting the viewed one failed: "+err.Error()
		return res
	}
	m.mu.Lock()
	delete(m.st.Escrowed, old)
	m.saveLocked()
	m.mu.Unlock()
	m.emit(events.Event{Type: events.BitLockerEscrow, Severity: events.SevInfo, CommandID: c.ID,
		Raw: map[string]interface{}{"volume": vol, "protector_id": newID, "outcome": "rotated", "deleted_protector_id": old}})
	res.Status, res.Detail = command.Succeeded, fmt.Sprintf("rotated: %s escrowed, %s deleted", newID, old)
	res.Output = map[string]interface{}{"new_protector_id": newID, "deleted_protector_id": old}
	return res
}

func (m *Module) execEnable(ctx context.Context, c command.Command, be backend, pol *Policy, res command.Result) command.Result {
	fail := func(format string, a ...interface{}) command.Result {
		res.Status, res.Detail = command.Failed, fmt.Sprintf(format, a...)
		return res
	}
	vol, err := volumeArg(c.Params["volume"])
	if err != nil {
		return fail("%v", err)
	}
	m.mu.Lock()
	busy := m.st.Pending != nil
	m.mu.Unlock()
	if busy {
		return fail("another ENABLE_BITLOCKER is still running")
	}
	st, err := be.Status(ctx)
	if err != nil {
		return fail("status: %v", err)
	}
	v, ok := findVolume(st, vol)
	switch {
	case !ok:
		return fail("no volume %s", vol)
	case v.VolumeType != 0:
		return fail("%s is not the operating-system volume; only the OS volume is turned on with a TPM", vol)
	case v.Protection == 1 || v.Conversion != 0:
		return fail("%s is not fully decrypted and unprotected (protection %s, conversion %s); nothing changed", vol, protectionName(v.Protection), conversions[v.Conversion])
	case !st.TPM.Present || !st.TPM.Ready:
		return fail("the TPM is not present and ready; nothing changed")
	}
	steps := []string{}
	if !hasType(v, 1) && !hasType(v, 4) && !hasType(v, 5) && !hasType(v, 6) {
		id, err := be.AddTPM(ctx, vol)
		if err != nil {
			return fail("add the TPM protector: %v", err)
		}
		steps = append(steps, "TPM protector "+id)
	}
	if !hasType(v, 3) {
		id, err := be.AddRecovery(ctx, vol)
		if err != nil {
			return fail("add a recovery password protector: %v (%s)", err, strings.Join(steps, ", "))
		}
		steps = append(steps, "recovery password protector "+id)
	}
	ids, err := m.escrowVolume(ctx, be, pol, c.ID, vol, false, "")
	if err != nil {
		return fail("escrow failed, encryption NOT started: %v (added: %s)", err, strings.Join(steps, ", "))
	}
	sort.Strings(ids)
	steps = append(steps, "escrowed "+strings.Join(ids, ", "))
	if err := be.Encrypt(ctx, vol); err != nil {
		return fail("encrypt: %v (%s)", err, strings.Join(steps, ", "))
	}
	m.mu.Lock()
	m.st.Pending = &pendingEnable{CommandID: c.ID, Volume: vol, Since: m.now().UTC()}
	m.saveLocked()
	m.mu.Unlock()
	select {
	case m.poke <- struct{}{}:
	default:
	}
	res.Status = command.Accepted
	res.Detail = "encryption started (XTS-AES 256, used space only) after " + strings.Join(steps, ", ")
	return res
}
