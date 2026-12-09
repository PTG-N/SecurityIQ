// Package supervisor runs the agent's two loops and owns delivery.
package supervisor

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"os"
	"time"

	"github.com/securityiq/agent/internal/collect"
	"github.com/securityiq/agent/internal/config"
	"github.com/securityiq/agent/internal/controlplane"
	"github.com/securityiq/agent/internal/identity"
	"github.com/securityiq/agent/internal/rules"
	"github.com/securityiq/agent/internal/spool"
	"github.com/securityiq/agent/internal/transport"
)

type Supervisor struct {
	cfg    config.Config
	id     *identity.Identity
	engine *rules.Engine
	spool  *spool.Spool
	client *transport.Client
	// clientErr is why the legacy v1 client could not be built (no https
	// URL or no CA pin); every v1 call then fails with it.
	clientErr error
	log       *log.Logger

	// reporter, when set, replaces client.Report (see UseReporter).
	reporter Reporter

	bundleID  string
	bundleVer string
	bundleErr error
}

// Report is the wire format the ingest API consumes.
type Report struct {
	DeviceID    string            `json:"device_id"`
	TenantID    string            `json:"tenant_id,omitempty"`
	Hostname    string            `json:"hostname"`
	Platform    string            `json:"platform"`
	AgentVer    string            `json:"agent_version"`
	SchemaVer   string            `json:"schema_version"`
	KeyBackend  string            `json:"key_backend"`
	CollectedAt time.Time         `json:"collected_at"`
	Snapshot    *collect.Snapshot `json:"snapshot"`
	Results     []rules.Result    `json:"rule_results"`
	Summary     rules.Summary     `json:"summary"`
	BundleID    string            `json:"rule_bundle_id"`
	BundleVer   string            `json:"rule_bundle_version"`
}

// Reporter ships one batch of reports ({device_id, reports[]}) and returns
// how many the server accepted.
type Reporter func(batch interface{}) (accepted int, err error)

// UseReporter routes delivery through r instead of the v1 transport client.
// `serve` passes the control-plane client's ReportPosture, so posture
// reports use the same pinned CA, mTLS certificate and request signature as
// every other agent call (docs/agent/WIRE.md "Posture reports"). Call it
// before the first Deliver.
func (s *Supervisor) UseReporter(r Reporter) { s.reporter = r }

func New(cfg config.Config) (*Supervisor, error) {
	var bundleErr error

	id, err := identity.Load(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	// The rule bundle is NOT required to construct the supervisor. Enrolment
	// and status need a server and an identity, not rules — and the installer
	// enrols before the bundle is necessarily in place. A missing bundle fails
	// at Sweep, where it actually matters, with a message that says so.
	var engine *rules.Engine
	bundleID, bundleVer := "", ""
	if bundle, err := rules.LoadBundle(cfg.RuleBundlePath); err == nil {
		engine = rules.NewEngine(bundle)
		bundleID, bundleVer = bundle.BundleID, bundle.Version
	} else {
		bundleErr = err
	}

	sp, err := spool.New(cfg.StateDir, cfg.MaxSpoolBytes)
	if err != nil {
		return nil, err
	}
	s := &Supervisor{
		cfg:       cfg,
		id:        id,
		engine:    engine,
		spool:     sp,
		clientErr: errors.New("legacy v1 transport not configured"),
		log:       log.New(os.Stdout, "[securityiq] ", log.LstdFlags|log.Lmsgprefix),
		bundleID:  bundleID,
		bundleVer: bundleVer,
		bundleErr: bundleErr,
	}
	// The v1 client is optional: `serve` delivers through UseReporter over
	// the control-plane client. The legacy commands fail closed without it.
	var roots *x509.CertPool
	if roots, err = controlplane.LoadCA(cfg.CAFile); err == nil {
		s.client, err = transport.New(cfg.ServerURL, id, roots, cfg.InsecureTLS)
	} else if cfg.InsecureTLS {
		s.client, err = transport.New(cfg.ServerURL, id, nil, true)
	}
	if err != nil {
		s.clientErr = err
	}
	return s, nil
}

// legacy returns the v1 client or why there is none.
func (s *Supervisor) legacy() (*transport.Client, error) {
	if s.client == nil {
		return nil, s.clientErr
	}
	return s.client, nil
}

// Sweep collects facts, evaluates rules, spools the report and attempts delivery.
func (s *Supervisor) Sweep() (*Report, error) {
	if s.engine == nil {
		return nil, fmt.Errorf(
			"no rule bundle loaded from %q: %w (pass --rules, or let the server supply one)",
			s.cfg.RuleBundlePath, s.bundleErr)
	}
	snap := collect.Sweep(s.id.DeviceID)
	results := s.engine.Evaluate(snap)
	return s.Deliver(snap, results)
}

// Deliver builds a posture report from a sweep that already ran, spools it and
// attempts delivery. The posture module calls it so a sweep runs only once.
//
// The report is spooled before delivery is attempted. A delivery error is
// returned with the report: the report stays queued and is retried by the
// next Flush, but the caller can say that delivery is behind.
func (s *Supervisor) Deliver(snap *collect.Snapshot, results []rules.Result) (*Report, error) {
	report := &Report{
		DeviceID:    s.id.DeviceID,
		TenantID:    s.id.TenantID,
		Hostname:    snap.Hostname,
		Platform:    snap.Platform,
		AgentVer:    collect.AgentVersion,
		SchemaVer:   collect.SchemaVersion,
		KeyBackend:  s.id.Backend,
		CollectedAt: snap.CollectedAt,
		Snapshot:    snap,
		Results:     results,
		Summary:     rules.Summarise(results),
		BundleID:    s.bundleID,
		BundleVer:   s.bundleVer,
	}

	// Spool first, then deliver. If the process dies between the two, the
	// evidence survives — which is the whole point of an offline-resilient agent.
	if err := s.spool.Enqueue("posture_report", report); err != nil {
		return report, err
	}
	if err := s.Flush(); err != nil {
		return report, err
	}
	return report, nil
}

// Flush drains the spool. Delivery failures are left queued for the next
// attempt and returned.
func (s *Supervisor) Flush() error {
	envelopes, paths, err := s.spool.Peek(s.cfg.MaxBatchEvents)
	if err != nil {
		return err
	}
	if len(envelopes) == 0 {
		return nil
	}
	payloads := make([]json.RawMessage, 0, len(envelopes))
	for _, e := range envelopes {
		payloads = append(payloads, e.Payload)
	}
	batch := map[string]interface{}{
		"device_id": s.id.DeviceID,
		"reports":   payloads,
	}
	var accepted int
	if s.reporter != nil {
		accepted, err = s.reporter(batch)
	} else {
		var ack *transport.ReportAck
		var c *transport.Client
		if c, err = s.legacy(); err == nil {
			if ack, err = c.Report(batch); err == nil {
				accepted = ack.Accepted
			}
		}
	}
	if err != nil {
		s.log.Printf("delivery failed (%d queued, will retry): %v", s.spool.Depth(), err)
		return err
	}
	s.spool.Ack(paths)
	s.log.Printf("delivered %d report(s); %d still queued", accepted, s.spool.Depth())
	return nil
}

// Status fetches this device's server-side assessment.
func (s *Supervisor) Status() (*transport.DeviceStatus, error) {
	c, err := s.legacy()
	if err != nil {
		return nil, err
	}
	return c.Status(s.id.DeviceID)
}

// DeviceID exposes the stable identifier for display.
func (s *Supervisor) DeviceID() string { return s.id.DeviceID }

// Enrolled reports whether this device has completed enrolment.
func (s *Supervisor) Enrolled() bool { return s.id.Enrolled }

// SpoolDepth reports how many reports are waiting to be delivered.
func (s *Supervisor) SpoolDepth() int { return s.spool.Depth() }

// Enrol performs first-contact registration. The one-time token is used and
// discarded; it is never written to the identity file.
func (s *Supervisor) Enrol() error {
	if s.id.Enrolled {
		s.log.Printf("device %s already enrolled with tenant %s", s.id.DeviceID, s.id.TenantID)
		return nil
	}
	if s.cfg.EnrolmentSecret == "" {
		return fmt.Errorf("no enrolment token: set SECURITYIQ_ENROLMENT_SECRET (issued by the MDM at install)")
	}
	c, err := s.legacy()
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	resp, err := c.Enrol(transport.EnrolRequest{
		DeviceID:   s.id.DeviceID,
		PublicKey:  s.id.PublicKey,
		Hostname:   host,
		Platform:   collect.Platform(),
		AgentVer:   collect.AgentVersion,
		Token:      s.cfg.EnrolmentSecret,
		KeyBackend: s.id.Backend,
	})
	if err != nil {
		return err
	}
	if err := s.id.MarkEnrolled(s.cfg.StateDir, resp.TenantID); err != nil {
		return err
	}
	s.log.Printf("enrolled device %s with tenant %s", s.id.DeviceID, resp.TenantID)
	return nil
}

// Run starts both loops until the context is cancelled.
//
// Jitter is not optional: 50,000 agents waking on the same cron is a
// self-inflicted denial of service against your own ingest tier.
func (s *Supervisor) Run(stop <-chan struct{}) {
	s.log.Printf("agent %s starting — device=%s platform=%s server=%s",
		collect.AgentVersion, s.id.DeviceID, collect.Platform(), s.cfg.ServerURL)
	if s.cfg.InsecureTLS {
		s.log.Printf("WARNING: TLS verification disabled — development only")
	}
	if err := s.Enrol(); err != nil {
		s.log.Printf("enrolment deferred: %v", err)
	}

	if _, err := s.Sweep(); err != nil {
		s.log.Printf("initial sweep: %v", err)
	}

	fast := time.NewTicker(jitter(s.cfg.FastInterval))
	slow := time.NewTicker(jitter(s.cfg.SlowInterval))
	defer fast.Stop()
	defer slow.Stop()

	for {
		select {
		case <-stop:
			s.log.Printf("shutting down; %d report(s) remain queued", s.spool.Depth())
			return
		case <-fast.C:
			// Fast loop: drain the spool and retry anything the network ate.
			_ = s.Flush()
			fast.Reset(jitter(s.cfg.FastInterval))
		case <-slow.C:
			if _, err := s.Sweep(); err != nil {
				s.log.Printf("sweep: %v", err)
			}
			slow.Reset(jitter(s.cfg.SlowInterval))
		}
	}
}

// jitter spreads wake-ups across ±20% of the interval.
func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return time.Minute
	}
	span := float64(d) * 0.2
	return time.Duration(float64(d) - span + rand.Float64()*2*span)
}
