// Package agent is the v2 agent loop: it enrols with the control plane,
// runs the modules, verifies and dispatches commands, applies signed policy
// and ships telemetry. Owned by the core lane.
package agent

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/agentrt"
	"github.com/securityiq/agent/internal/collect"
	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/controlplane"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/guard"
	"github.com/securityiq/agent/internal/identity"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/policy"
	"github.com/securityiq/agent/internal/spool"
)

// Config configures the agent loop.
type Config struct {
	// OnStarted, when set, is called once after every module has started.
	// respond re-applies a recorded isolation synchronously in Start, so this
	// is when isolation is back in force (systemd READY=1 on Linux).
	OnStarted      func()
	ServerURL      string
	StateDir       string
	EnrolmentToken string
	RootCAs        *x509.CertPool
	Insecure       bool // development only
	Modules        []module.Module
	Logger         *log.Logger
	// OnSessionOK, if set, is called after every successful session poll.
	// The service wrapper uses it to write the health file that
	// apply-update waits for after swapping the binary.
	OnSessionOK func()

	UploadInterval  time.Duration // default 5 s
	MaxBatch        int           // default 1000 events
	MaxSpoolBytes   int64         // default 500 MB
	MaxBackoff      time.Duration // default 5 min
	CommandWorkers  int           // default 4
	CommandDeadline time.Duration // default 5 min
	// MaxPackageBytes caps a software package; default 2 GB
	// (DefaultMaxPackageBytes). A manifest naming a larger size is refused.
	MaxPackageBytes int64
	// MaxUploadBytes caps one artefact upload; default 200 MiB
	// (DefaultMaxUploadBytes). A larger artefact is refused before sending.
	MaxUploadBytes int64
	// KeyClock, if set, is the clock for command-key rotation: which keys
	// are accepted and which is current (tests jump it past not_before and
	// the grace period). Command expiry always uses the real clock.
	KeyClock func() time.Time

	// Agent control and guardrails (lane agentctl, internal/guard).
	// GuardFiles are configuration files the guard watches for tamper
	// (config.json, ca.pem, agent.env). Service, AgentUnit and WatchdogUnit
	// enable the watchdog check and the planned/unplanned stop report; nil
	// Service when the agent does not run under a service manager.
	GuardFiles   []string
	Service      guard.ServiceControl
	AgentUnit    string
	WatchdogUnit string
}

// ErrRestart is returned by Run when the agent ends for a planned restart
// (a module was turned on by policy; modules start once per process). The
// service wrapper exits with ExitRestart so the service manager or the
// watchdog starts it again.
var ErrRestart = errors.New("planned restart: a module was turned on by policy")

// ExitRestart is the process exit code for ErrRestart (EX_TEMPFAIL).
const ExitRestart = 75

// Agent is one running agent.
type Agent struct {
	cfg   Config
	log   *log.Logger
	id    *identity.Identity
	creds *credentials
	// credMu guards creds for readers outside the session loop (the
	// gateway dialer); the loop itself writes under it.
	credMu   sync.RWMutex
	keys     *commandKeys // command-key ring; nil until enrolled
	client   *controlplane.Client
	registry *module.Registry
	swMu     sync.Mutex // one software package download at a time
	// artMu: modules read <kind>/current and <version>.sig (RLock) while an
	// update replaces them (Lock). On Windows a file another handle has
	// open cannot be renamed over, so the two must not overlap.
	artMu    sync.RWMutex
	host     *agentrt.Host
	uploads  *uploader
	replay   *agentrt.ReplayStore
	policies *policy.Store
	spool    *spool.Spool
	verifier *command.Verifier

	mu      sync.Mutex
	results []controlplane.CommandResult
	// undelivered counts results per command id not yet acknowledged by a
	// successful session poll (an artefact upload waits for them).
	undelivered map[string]int
	policyAck   *controlplane.PolicyAck
	updates     []controlplane.UpdateStatus
	sendHello   bool
	dropped     uint64
	sem         chan struct{}
	commandsRun sync.WaitGroup
	// pendingUpdates holds the one not_before update waiting per kind.
	pendingUpdates map[string]*pendingUpdate

	// guard is the agentctl module (internal/guard): the command gate,
	// policy overlay, circuit breakers and tamper checks.
	guard *guard.Guard
	// policyMu serialises applying policy (session loop, and the guard's
	// re-apply after safe mode or a breaker changed the overlay).
	policyMu    sync.Mutex
	restart     chan struct{}
	restartOnce sync.Once
}

// New prepares an agent. It does not touch the network.
func New(cfg Config) (*Agent, error) {
	if cfg.ServerURL == "" || cfg.StateDir == "" {
		return nil, errors.New("server URL and state directory are required")
	}
	if cfg.UploadInterval <= 0 {
		cfg.UploadInterval = 5 * time.Second
	}
	if cfg.MaxBatch <= 0 {
		cfg.MaxBatch = 1000
	}
	if cfg.MaxSpoolBytes <= 0 {
		cfg.MaxSpoolBytes = 500 << 20
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = 5 * time.Minute
	}
	if cfg.CommandWorkers <= 0 {
		cfg.CommandWorkers = 4
	}
	if cfg.CommandDeadline <= 0 {
		cfg.CommandDeadline = 5 * time.Minute
	}
	if cfg.MaxPackageBytes <= 0 {
		cfg.MaxPackageBytes = DefaultMaxPackageBytes
	}
	if cfg.MaxUploadBytes <= 0 {
		cfg.MaxUploadBytes = DefaultMaxUploadBytes
	}
	logger := cfg.Logger
	if logger == nil {
		logger = log.New(os.Stdout, "[securityiq] ", log.LstdFlags|log.Lmsgprefix)
	}
	if cfg.Insecure {
		logger.Printf("WARNING: TLS verification disabled — development only")
	}

	id, err := identity.Load(cfg.StateDir)
	if err != nil {
		return nil, fmt.Errorf("identity: %w", err)
	}
	creds, err := loadCredentials(cfg.StateDir)
	if err != nil {
		return nil, fmt.Errorf("credentials: %w", err)
	}
	replay, err := agentrt.OpenReplayStore(filepath.Join(cfg.StateDir, "commands"))
	if err != nil {
		return nil, fmt.Errorf("replay store: %w", err)
	}
	// The replay log stays open for the agent's life. On any refusal below
	// (e.g. a non-https server URL) close it, or Windows cannot delete or
	// replace the state directory while this process runs.
	built := false
	defer func() {
		if !built {
			replay.Close()
		}
	}()
	sp, err := spool.New(filepath.Join(cfg.StateDir, "events"), cfg.MaxSpoolBytes)
	if err != nil {
		return nil, fmt.Errorf("event spool: %w", err)
	}
	if cfg.KeyClock == nil {
		cfg.KeyClock = time.Now
	}
	var keys *commandKeys
	if creds != nil {
		if keys, err = loadCommandKeys(cfg.StateDir, id.DeviceID, creds, cfg.KeyClock); err != nil {
			return nil, fmt.Errorf("command key: %w", err)
		}
	}
	hostname, _ := os.Hostname()
	a := &Agent{
		cfg: cfg, log: logger, id: id, creds: creds, keys: keys, replay: replay, spool: sp,
		registry:  module.NewRegistry(logger),
		sendHello: true,
		sem:       make(chan struct{}, cfg.CommandWorkers),
		host: &agentrt.Host{
			DeviceID: id.DeviceID, Hostname: hostname, StateDir: cfg.StateDir,
			Logger: logger, Pipeline: agentrt.NewPipeline(20000), Governor: agentrt.NewGovernor(),
		},
	}
	a.restart = make(chan struct{})
	a.guard = guard.New(guard.Config{
		StateRoot: cfg.StateDir, DeviceID: id.DeviceID, Registry: a.registry,
		Reapply: a.reapplyPolicy, Restart: a.requestRestart, Stats: a.guardStats, PolicyVersion: a.policyVersion,
		Files: cfg.GuardFiles, Service: cfg.Service, AgentUnit: cfg.AgentUnit, WatchdogUnit: cfg.WatchdogUnit,
		Version: collect.AgentVersion, Logger: logger,
	})
	a.registry.OnPanic = a.guard.OnPanic
	a.host.Notify = func(e events.Event) {
		a.guard.ObserveEvent(e) // circuit breakers count enforcement per module
		a.registry.Notify(e)
	}
	a.host.Complete = a.addResult
	a.host.Packages = a.fetchSoftwarePackage
	a.host.Artefacts = a.readVerifiedArtefact
	// decision 10: prevent → respond, unless safe mode, a kill switch, a
	// breaker or a protected path says no (lane agentctl).
	a.host.Quarantine = func(ctx context.Context, caller, path, sha256 string, d module.Detection) (string, error) {
		if err := a.guard.AllowAutoQuarantine(path); err != nil {
			return "", err
		}
		return a.registry.QuarantineDetected(ctx, caller, path, sha256, d)
	}
	// Decision 17: bitlocker → escrow; ransomguard → respond, behind the guard.
	a.host.Escrow = a.escrowRecoveryKey
	a.host.Terminate = func(ctx context.Context, caller string, root module.ProcessRef, d module.Detection) ([]module.TreeKill, error) {
		if err := a.guard.AllowAutoTerminate([]string{root.Name}); err != nil {
			return nil, err
		}
		return a.registry.TerminateTreeDetected(ctx, caller, root, d)
	}
	a.host.Isolate = func(ctx context.Context, caller string, d module.Detection) error {
		if err := a.guard.AllowAutoIsolate(); err != nil {
			return err
		}
		return a.registry.IsolateDetected(ctx, caller, d)
	}
	a.host.Gateways = a.dialGateway               // decision 14: access → gateway
	a.host.Isolation = a.registry.IsolationStatus // decision 14: access refuses while isolated
	a.host.UserSignIn = userSignIn{a: a}          // lane idp: access → user sign-in (IDENTITY.md 8)
	if cp, err := agentrt.NewControlPlaneResolver(cfg.ServerURL); err == nil {
		a.host.ControlPlane = cp.Endpoints // respond's isolation agent permit (SR2-03)
	} else {
		logger.Printf("control-plane endpoints unavailable to modules: %v", err)
	}
	if err := a.registry.Register(&controlModule{a: a}); err != nil {
		return nil, err
	}
	if err := a.registry.Register(a.guard); err != nil {
		return nil, err
	}
	for _, m := range cfg.Modules {
		if err := a.registry.Register(m); err != nil {
			return nil, err
		}
	}
	certPEM := []byte(nil)
	if creds != nil {
		certPEM = []byte(creds.ClientCertificate)
	}
	a.client, err = controlplane.New(controlplane.Options{
		BaseURL: cfg.ServerURL, DeviceID: id.DeviceID, Key: id,
		RootCAs: cfg.RootCAs, ClientCertPEM: certPEM, Insecure: cfg.Insecure,
	})
	if err != nil {
		return nil, err
	}
	a.uploads = newUploader(a.client, cfg.MaxUploadBytes)
	a.uploads.beforeSend = a.awaitResults
	a.host.Uploads = a.uploadArtefact
	built = true
	return a, nil
}

// DeviceID is this device's stable identifier.
func (a *Agent) DeviceID() string { return a.id.DeviceID }

// ReportPosture delivers a batch of full posture reports over the mTLS
// control-plane client (docs/agent/WIRE.md "Posture reports"). Before
// enrolment there is no client certificate, so it refuses and the caller
// keeps the batch queued.
func (a *Agent) ReportPosture(ctx context.Context, batch interface{}) (int, error) {
	if !a.Enrolled() {
		return 0, errors.New("not enrolled with the control plane yet")
	}
	ack, err := a.client.ReportPosture(ctx, batch)
	if err != nil {
		return 0, err
	}
	return ack.Accepted, nil
}

// Enrolled reports whether control-plane credentials are present.
func (a *Agent) Enrolled() bool { return a.creds != nil }

// Enrol registers the device once. The token is used and never stored.
func (a *Agent) Enrol(ctx context.Context) error {
	if a.creds != nil {
		return nil
	}
	if a.cfg.EnrolmentToken == "" {
		return errors.New("no enrolment token: set SECURITYIQ_ENROLMENT_SECRET (issued by the MDM at install)")
	}
	csr, err := controlplane.CSR(a.id.DeviceID, a.id)
	if err != nil {
		return err
	}
	resp, err := a.client.Enrol(ctx, controlplane.EnrolRequest{
		DeviceID: a.id.DeviceID, PublicKey: a.id.Public(), CSR: csr,
		Hostname: a.host.Hostname, Platform: runtime.GOOS, AgentVersion: collect.AgentVersion,
		EnrolmentToken: a.cfg.EnrolmentToken, KeyBackend: keyBackend(a.id.Backend),
	})
	if err != nil {
		return err
	}
	creds := &credentials{
		TenantID:          resp.TenantID,
		ClientCertificate: string(resp.ClientCertificate),
		CommandPublicKey:  hex.EncodeToString(resp.CommandPublicKey),
	}
	if err := a.client.SetClientCertificate(resp.ClientCertificate); err != nil {
		return fmt.Errorf("issued certificate unusable: %w", err)
	}
	// The enrolment key is the only trust anchor: drop any rotation record
	// left by an earlier enrolment of this state directory.
	if err := forgetRotation(a.cfg.StateDir); err != nil {
		return err
	}
	keys, err := loadCommandKeys(a.cfg.StateDir, a.id.DeviceID, creds, a.cfg.KeyClock)
	if err != nil {
		return err
	}
	if err := creds.save(a.cfg.StateDir); err != nil {
		return err
	}
	if err := a.id.MarkEnrolled(a.cfg.StateDir, resp.TenantID); err != nil {
		return err
	}
	a.credMu.Lock()
	a.creds, a.keys = creds, keys
	a.credMu.Unlock()
	a.log.Printf("enrolled device %s with tenant %s", a.id.DeviceID, resp.TenantID)
	return nil
}

// keyBackend reports where the device key really lives (SR-22). DPAPI
// with machine scope is not an OS keystore: any process on the host can
// unseal it, and the real protection is the state directory's ACL, so it
// has its own value.
func keyBackend(b string) string {
	switch b {
	case "tpm2":
		return "KEY_BACKEND_TPM2"
	case "secure_enclave":
		return "KEY_BACKEND_SECURE_ENCLAVE"
	case "os_keystore":
		return "KEY_BACKEND_OS_KEYSTORE"
	case "dpapi_machine":
		return "KEY_BACKEND_DPAPI_MACHINE"
	default:
		return "KEY_BACKEND_SOFTWARE"
	}
}

// Run enrols (retrying), starts modules and runs until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	// Release open files on every return path: Windows refuses to delete or
	// replace a state directory while the replay log is still open.
	defer a.Close()
	backoff := newBackoff(time.Second, a.cfg.MaxBackoff)
	for a.creds == nil {
		err := a.Enrol(ctx)
		if err == nil {
			break
		}
		if strings.Contains(err.Error(), "no enrolment token") {
			return err // retrying cannot help
		}
		a.log.Printf("enrolment failed, retrying: %v", err)
		if !sleepCtx(ctx, backoff.next()) {
			return ctx.Err()
		}
	}
	a.verifier = &command.Verifier{DeviceID: a.id.DeviceID, ServerKey: a.keys, Seen: a.replay.Seen}
	var err error
	a.policies, err = policy.OpenStore(filepath.Join(a.cfg.StateDir, "policy"), a.keys)
	if err != nil {
		a.log.Printf("stored policy ignored: %v", err)
	}
	a.reapplyPolicy() // the stored policy, or defaults
	// Modules turned off by the agentctl section are never started.
	a.registry.SetDisabled(a.guard.DisabledAtStart())

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	restarted := false
	go func() {
		select {
		case <-a.restart:
			restarted = true
			cancel()
		case <-runCtx.Done():
		}
	}()
	go a.host.Governor.Run(runCtx)
	a.registry.StartAll(runCtx, a.host.ForModule)
	if a.cfg.OnStarted != nil {
		a.cfg.OnStarted()
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); a.uploadLoop(runCtx) }()
	a.sessionLoop(runCtx)

	cancel()
	wg.Wait()
	a.commandsRun.Wait()
	stopCtx, stopCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer stopCancel()
	a.registry.StopAll(stopCtx)
	a.enqueueEvents() // keep whatever modules emitted while stopping
	if restarted && ctx.Err() == nil {
		return ErrRestart
	}
	return nil
}

// reapplyPolicy applies the policy in force (or defaults) again through the
// guard's overlay. The guard calls it when safe mode or a circuit breaker
// changed what the overlay turns off.
func (a *Agent) reapplyPolicy() {
	if a.policies != nil {
		if cur := a.policies.Current(); cur != nil {
			a.applyPolicy(*cur)
			return
		}
	}
	a.applyPolicy(policy.Document{Sections: map[string]json.RawMessage{}})
}

// requestRestart ends Run with ErrRestart (once).
func (a *Agent) requestRestart() {
	a.restartOnce.Do(func() { close(a.restart) })
}

func (a *Agent) policyVersion() string {
	if a.policies == nil {
		return ""
	}
	return a.policies.CurrentVersion()
}

func (a *Agent) guardStats() (float64, uint64, float64, uint64) {
	cpu, mem := a.host.Governor.Stats()
	return cpu, mem, a.host.Governor.CPULimit * 100, a.host.Governor.MemLimit
}

// Guard returns the agentctl module (tests, status).
func (a *Agent) Guard() *guard.Guard { return a.guard }

// Close releases the agent's open files. Safe to call more than once; Run
// calls it on exit. Call it after New when Run is never called.
func (a *Agent) Close() error {
	if a.replay == nil {
		return nil
	}
	return a.replay.Close()
}

// ── Session ──────────────────────────────────────────────────────────────

func (a *Agent) sessionLoop(ctx context.Context) {
	backoff := newBackoff(time.Second, a.cfg.MaxBackoff)
	lastRenewCheck := time.Time{}
	for ctx.Err() == nil {
		if time.Since(lastRenewCheck) > time.Hour {
			lastRenewCheck = time.Now()
			a.maybeRenew(ctx)
		}
		req, sent := a.buildSession()
		resp, err := a.client.Session(ctx, req)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			a.requeue(sent)
			d := backoff.next()
			a.log.Printf("session failed, retrying in %s: %v", d.Round(time.Second), err)
			if !sleepCtx(ctx, d) {
				return
			}
			continue
		}
		backoff.reset()
		a.markDelivered(sent.results)
		a.keys.ObserveSession() // high-water mark for key rotation (SR2-01)
		if a.cfg.OnSessionOK != nil {
			a.cfg.OnSessionOK()
		}
		if resp.KeyRotation != nil {
			a.handleKeyRotation(*resp.KeyRotation)
		}
		for _, m := range resp.Messages {
			a.handleMessage(ctx, m)
		}
		if len(resp.Messages) == 0 && resp.PollAfterSeconds > 0 {
			if !sleepCtx(ctx, time.Duration(resp.PollAfterSeconds)*time.Second) {
				return
			}
		}
	}
}

type sentState struct {
	hello   bool
	results []controlplane.CommandResult
	ack     *controlplane.PolicyAck
	updates []controlplane.UpdateStatus
}

func (a *Agent) buildSession() (controlplane.SessionRequest, sentState) {
	cpu, mem := a.host.Governor.Stats()
	a.mu.Lock()
	a.dropped += a.host.Pipeline.TakeDropped()
	s := sentState{hello: a.sendHello, results: a.results, ack: a.policyAck, updates: a.updates}
	a.results, a.policyAck, a.updates, a.sendHello = nil, nil, nil, false
	dropped := a.dropped
	a.mu.Unlock()

	req := controlplane.SessionRequest{
		Heartbeat: controlplane.Heartbeat{
			SentAt: time.Now().UTC(), Modules: a.moduleHealth(), SpoolDepth: uint32(a.spool.Depth()),
			EventsDropped: dropped, CPUPercent: cpu, RSSBytes: mem,
		},
		CommandResults: s.results, PolicyAck: s.ack, UpdateStatus: s.updates,
		CommandKeySHA256: a.keys.CurrentSHA256(),
	}
	if iso := a.registry.IsolationStatus(); iso != nil {
		rep := &controlplane.IsolationStatus{Isolated: iso.Isolated, Method: iso.Method}
		if iso.Isolated && !iso.Since.IsZero() {
			since := iso.Since.UTC()
			rep.Since = &since
		}
		req.Heartbeat.Isolated, req.Heartbeat.Isolation = iso.Isolated, rep
	}
	if req.CommandResults == nil {
		req.CommandResults = []controlplane.CommandResult{}
	}
	if req.UpdateStatus == nil {
		req.UpdateStatus = []controlplane.UpdateStatus{}
	}
	if s.hello {
		cmds := []string{}
		for _, t := range a.registry.Commands() {
			cmds = append(cmds, string(t))
		}
		req.Hello = &controlplane.Hello{
			DeviceID: a.id.DeviceID, AgentVersion: collect.AgentVersion,
			EventSchemaVersion: events.SchemaVersion, PolicyVersion: a.policies.CurrentVersion(),
			Modules: a.registry.Names(), SupportedCommands: cmds,
		}
	}
	return req, s
}

// requeue puts back what a failed poll did not deliver.
func (a *Agent) requeue(s sentState) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.results = append(s.results, a.results...)
	if a.policyAck == nil {
		a.policyAck = s.ack
	}
	a.updates = append(s.updates, a.updates...)
	a.sendHello = a.sendHello || s.hello
}

func (a *Agent) moduleHealth() []controlplane.ModuleHealth {
	out := []controlplane.ModuleHealth{}
	for name, h := range a.registry.HealthReport() {
		state := h.State
		if state == "" {
			state = module.Healthy
		}
		out = append(out, controlplane.ModuleHealth{
			Module: name, State: "HEALTH_STATE_" + strings.ToUpper(string(state)),
			Detail: h.Detail, Since: h.Since,
		})
	}
	return out
}

func (a *Agent) handleMessage(ctx context.Context, m controlplane.ServerMessage) {
	switch {
	case m.Command != nil:
		a.handleCommand(ctx, *m.Command)
	case m.Policy != nil:
		a.handlePolicy(m.Policy.Document())
	case m.Update != nil:
		a.handleUpdate(ctx, *m.Update)
	}
}

func (a *Agent) handleCommand(ctx context.Context, c command.Command) {
	if err := a.verifier.Verify(c); err != nil {
		a.log.Printf("command %s (%s) rejected: %v", c.ID, c.Type, err)
		a.addResult(command.Result{CommandID: c.ID, Type: c.Type, Status: command.Rejected,
			Detail: err.Error(), FinishedAt: time.Now().UTC()})
		return
	}
	a.keys.Observe(c.IssuedAt) // server-signed time: high-water mark (SR2-01)
	// Lane agentctl: safe mode, kill switches, circuit breakers and
	// protected assets, checked on the device whatever the server decided.
	if r := a.guard.Gate(c); r != nil {
		a.log.Printf("command %s (%s) refused by %v", c.ID, c.Type, r)
		a.addResult(command.Result{CommandID: c.ID, Type: c.Type, Module: guard.Name, Status: command.Rejected,
			Detail: r.Error(), FinishedAt: time.Now().UTC()})
		return
	}
	a.commandsRun.Add(1)
	go func() {
		defer a.commandsRun.Done()
		select {
		case a.sem <- struct{}{}:
		case <-ctx.Done():
			return
		}
		defer func() { <-a.sem }()
		cctx, cancel := context.WithTimeout(ctx, a.cfg.CommandDeadline)
		defer cancel()
		res := a.registry.Dispatch(cctx, c)
		a.log.Printf("command %s (%s) → %s %s", c.ID, c.Type, res.Status, res.Detail)
		a.addResult(res)
	}()
}

func (a *Agent) addResult(r command.Result) {
	a.mu.Lock()
	a.results = append(a.results, controlplane.FromResult(r))
	if a.undelivered == nil {
		a.undelivered = map[string]int{}
	}
	a.undelivered[r.CommandID]++
	a.mu.Unlock()
}

// markDelivered records that a session poll carrying these results succeeded.
func (a *Agent) markDelivered(rs []controlplane.CommandResult) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, r := range rs {
		if a.undelivered[r.CommandID] <= 1 {
			delete(a.undelivered, r.CommandID)
		} else {
			a.undelivered[r.CommandID]--
		}
	}
}

// resultsPending reports whether a result for id is still undelivered.
func (a *Agent) resultsPending(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.undelivered[id] > 0
}

// handleKeyRotation checks and stores a key_rotation from a poll response
// (keyring.go). A refusal is logged; the agent keeps its current key.
func (a *Agent) handleKeyRotation(r controlplane.KeyRotation) {
	changed, err := a.keys.Accept(r)
	switch {
	case err != nil:
		a.log.Printf("%v", err)
	case changed:
		a.log.Printf("command key rotation accepted: new key %s from %s; the old key is accepted until %s",
			KeySHA256(r.NewPublicKey)[:16], time.Unix(int64(r.NotBefore), 0).UTC().Format(time.RFC3339),
			time.Unix(int64(r.NotBefore), 0).Add(KeyRotationGrace).UTC().Format(time.RFC3339))
	}
}

func (a *Agent) handlePolicy(d policy.Document) {
	ack := &controlplane.PolicyAck{Version: d.Version}
	if err := a.policies.Accept(d, a.keys); err != nil {
		if errors.Is(err, policy.ErrStale) {
			return // a re-send of what is already in force
		}
		a.log.Printf("policy %s rejected: %v", d.Version, err)
		ack.ModuleErrors = map[string]string{"agent": err.Error()}
	} else {
		ack.ModuleErrors = a.applyPolicy(d)
	}
	a.mu.Lock()
	a.policyAck = ack
	a.mu.Unlock()
}

func (a *Agent) applyPolicy(d policy.Document) map[string]string {
	a.policyMu.Lock()
	defer a.policyMu.Unlock()
	out := map[string]string{}
	// The agentctl section first: the overlay below depends on it.
	if err := a.guard.ApplyPolicy(d.Sections[guard.Name]); err != nil {
		out[guard.Name] = err.Error()
		a.log.Printf("module %s rejected policy %s: %v", guard.Name, d.Version, err)
	}
	errs := a.registry.ApplyPolicy(a.guard.Overlay(d.Sections))
	defer a.guard.Reconcile(true)
	for name, err := range errs {
		out[name] = err.Error()
		a.log.Printf("module %s rejected policy %s: %v", name, d.Version, err)
	}
	return out
}

func (a *Agent) maybeRenew(ctx context.Context) {
	if a.creds == nil || !a.creds.renewDue(time.Now()) {
		return
	}
	csr, err := controlplane.CSR(a.id.DeviceID, a.id)
	if err != nil {
		return
	}
	resp, err := a.client.Renew(ctx, csr)
	if err != nil {
		a.log.Printf("certificate renewal failed (will retry): %v", err)
		return
	}
	if err := a.client.SetClientCertificate(resp.ClientCertificate); err != nil {
		a.log.Printf("renewed certificate unusable: %v", err)
		return
	}
	a.credMu.Lock()
	a.creds.ClientCertificate = string(resp.ClientCertificate)
	a.credMu.Unlock()
	if err := a.creds.save(a.cfg.StateDir); err != nil {
		a.log.Printf("could not persist renewed certificate: %v", err)
	}
}

// ── Telemetry upload ─────────────────────────────────────────────────────

func (a *Agent) uploadLoop(ctx context.Context) {
	t := time.NewTicker(a.cfg.UploadInterval)
	defer t.Stop()
	backoff := newBackoff(a.cfg.UploadInterval, a.cfg.MaxBackoff)
	next := time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		a.enqueueEvents()
		if time.Now().Before(next) {
			continue
		}
		if err := a.flushEvents(ctx); err != nil {
			next = time.Now().Add(backoff.next())
			a.log.Printf("event upload failed (%d batches queued): %v", a.spool.Depth(), err)
		} else {
			backoff.reset()
			next = time.Time{}
		}
	}
}

// enqueueEvents moves queued events into the durable spool in batches.
func (a *Agent) enqueueEvents() {
	for {
		evs := a.host.Pipeline.Drain(a.cfg.MaxBatch)
		if len(evs) == 0 {
			return
		}
		b := events.Batch{DeviceID: a.id.DeviceID, SchemaVersion: events.SchemaVersion,
			AgentVersion: collect.AgentVersion, Events: evs}
		if err := a.spool.Enqueue("events", b); err != nil {
			a.log.Printf("spool write failed, %d events lost: %v", len(evs), err)
		}
		if len(evs) < a.cfg.MaxBatch {
			return
		}
	}
}

func (a *Agent) flushEvents(ctx context.Context) error {
	for ctx.Err() == nil {
		envs, paths, err := a.spool.Peek(1)
		if err != nil || len(envs) == 0 {
			return err
		}
		var b events.Batch
		if err := json.Unmarshal(envs[0].Payload, &b); err != nil {
			a.spool.Ack(paths) // unreadable; never block the queue head
			continue
		}
		if _, err := a.client.UploadEvents(ctx, b); err != nil {
			return err
		}
		a.spool.Ack(paths)
	}
	return ctx.Err()
}

// ── Core command handler ─────────────────────────────────────────────────

// controlModule owns REFRESH_POLICY: it makes the next poll re-announce the
// agent, so the server resends the current policy.
type controlModule struct{ a *Agent }

func (m *controlModule) Name() string                                { return "agent" }
func (m *controlModule) Supported() error                            { return nil }
func (m *controlModule) Start(context.Context, module.Runtime) error { return nil }
func (m *controlModule) Stop(context.Context) error                  { return nil }
func (m *controlModule) Health() module.Health {
	return module.Health{State: module.Healthy, Since: time.Now().UTC()}
}
func (m *controlModule) Handles() []command.Type { return []command.Type{command.RefreshPolicy} }
func (m *controlModule) Execute(_ context.Context, c command.Command) command.Result {
	m.a.mu.Lock()
	m.a.sendHello = true
	m.a.mu.Unlock()
	return command.Result{Status: command.Succeeded, Detail: "policy refresh requested"}
}

// ── Helpers ──────────────────────────────────────────────────────────────

type backoff struct {
	min, max, cur time.Duration
}

func newBackoff(min, max time.Duration) *backoff { return &backoff{min: min, max: max} }

func (b *backoff) next() time.Duration {
	if b.cur == 0 {
		b.cur = b.min
	} else {
		b.cur *= 2
		if b.cur > b.max {
			b.cur = b.max
		}
	}
	// Full jitter in [cur/2, cur]: a fleet reconnecting after an outage must
	// not arrive in lockstep.
	return b.cur/2 + time.Duration(rand.Int63n(int64(b.cur/2)+1))
}

func (b *backoff) reset() { b.cur = 0 }

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
