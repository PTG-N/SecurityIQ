package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/securityiq/agent/internal/agent"
	"github.com/securityiq/agent/internal/collect"
	"github.com/securityiq/agent/internal/config"
	"github.com/securityiq/agent/internal/controlplane"
	"github.com/securityiq/agent/internal/guard"
	"github.com/securityiq/agent/internal/module"
	cfgmod "github.com/securityiq/agent/internal/modules/config"
	"github.com/securityiq/agent/internal/modules/posture"
	"github.com/securityiq/agent/internal/rules"
	"github.com/securityiq/agent/internal/supervisor"
)

// serve runs the v2 agent: modules, signed commands and policy, streamed
// telemetry over mTLS (docs/agent/WIRE.md).
//
// Started by the Windows service control manager it runs as a service
// (service_windows.go); everywhere else SIGINT/SIGTERM stop it.
func serve(cfg config.Config, caFile string) {
	run := func(ctx context.Context) error { return serveContext(ctx, cfg, caFile, true) }
	if handled, err := runIfService(cfg.StateDir, run); handled {
		if errors.Is(err, agent.ErrRestart) {
			os.Exit(agent.ExitRestart) // non-crash failure: the recovery actions and the watchdog start it again
		}
		if err != nil {
			fatal("%v", err)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := serveContext(ctx, cfg, caFile, false); err != nil {
		if errors.Is(err, agent.ErrRestart) {
			fmt.Fprintln(os.Stderr, "securityiq-agent: exiting for a planned restart (a module was turned on by policy)")
			os.Exit(agent.ExitRestart)
		}
		fatal("%v", err)
	}
}

// serveContext runs the agent until ctx is cancelled. asService: started by
// the Windows SCM (systemd is detected from the environment).
func serveContext(ctx context.Context, cfg config.Config, caFile string, asService bool) error {
	roots, err := loadRoots(caFile, cfg.InsecureTLS)
	if err != nil {
		return err
	}

	// Full posture reports go to POST /api/v1/agent-control/posture through the
	// supervisor spool, so server-side compliance scoring is unchanged, but
	// over the agent's mTLS client (set below), never the v1 transport.
	sup, err := supervisor.New(cfg)
	if err != nil {
		return fmt.Errorf("posture supervisor: %w", err)
	}
	var a *agent.Agent // set below, before any module starts
	// A signed bundle pushed by the control plane wins over the bundle
	// shipped with the installer. It is re-verified with the command key on
	// every sweep (SR-06); one that does not verify is an error, never
	// silently replaced.
	bundle := func() (*rules.Bundle, error) {
		data, _, err := a.ReadVerifiedArtefact(module.ArtefactRuleBundle)
		switch {
		case err == nil:
			return rules.ParseBundle(data)
		case errors.Is(err, module.ErrNoArtefact):
			return rules.LoadBundle(cfg.RuleBundlePath)
		default:
			return nil, fmt.Errorf("pushed rule bundle refused: %w", err)
		}
	}
	post := &posture.Module{
		Bundle: bundle,
		Deliver: func(snap *collect.Snapshot, results []rules.Result) error {
			_, err := sup.Deliver(snap, results)
			return err
		},
	}
	mods := []module.Module{post}
	mods = append(mods, laneModules()...)
	for _, m := range mods {
		// Batch F3: the config module verifies each change with the same
		// posture rules, and a verified change triggers a full posture sweep
		// so compliance moves only from a real measurement.
		if c, ok := m.(*cfgmod.Module); ok {
			c.Bundle, c.AfterChange = bundle, post.Trigger
		}
	}

	// Lane agentctl: under a service manager the guard reports unplanned
	// stops and restarts the watchdog service.
	var svc guard.ServiceControl
	agentUnit, watchdogUnit := "", ""
	if supervised(asService) {
		svc, agentUnit, watchdogUnit = guardService(), defaultAgentUnit(), defaultWatchdogUnit()
	}
	a, err = agent.New(agent.Config{
		GuardFiles: append([]string{caFile}, guardFiles...),
		Service:    svc, AgentUnit: agentUnit, WatchdogUnit: watchdogUnit,
		OnStarted:       notifyReady,
		ServerURL:       cfg.ServerURL,
		StateDir:        cfg.StateDir,
		EnrolmentToken:  cfg.EnrolmentSecret,
		RootCAs:         roots,
		Insecure:        cfg.InsecureTLS,
		Modules:         mods,
		OnSessionOK:     healthWriter(cfg.StateDir),
		MaxPackageBytes: cfg.MaxSoftwarePackageBytes,
		MaxUploadBytes:  cfg.MaxArtefactUploadBytes,
	})
	if err != nil {
		return err
	}
	sup.UseReporter(func(batch interface{}) (int, error) {
		return a.ReportPosture(ctx, batch)
	})
	fmt.Printf("securityiq-agent %s serving as %s\n", collect.AgentVersion, a.DeviceID())
	return a.Run(ctx)
}

// loadRoots reads the PEM file pinning the control-plane CA. It is required
// (SR-05); only a devtls build running with --insecure may omit it.
func loadRoots(caFile string, insecure bool) (*x509.CertPool, error) {
	if caFile == "" && insecure && controlplane.DevTLS {
		return nil, nil
	}
	return controlplane.LoadCA(caFile)
}

// healthRecord is <state>/health.json. The agent rewrites it after a
// successful session poll (at most every 30 s); apply-update treats a record
// from the new version, written after the swap, as "healthy".
type healthRecord struct {
	Version string    `json:"version"`
	PID     int       `json:"pid"`
	At      time.Time `json:"at"`
}

func healthPath(stateDir string) string { return filepath.Join(stateDir, "health.json") }

func healthWriter(stateDir string) func() {
	var mu sync.Mutex
	var last time.Time
	return func() {
		mu.Lock()
		defer mu.Unlock()
		if time.Since(last) < 30*time.Second {
			return
		}
		last = time.Now()
		raw, _ := json.Marshal(healthRecord{Version: collect.AgentVersion, PID: os.Getpid(), At: last.UTC()})
		tmp := healthPath(stateDir) + ".tmp"
		if err := os.WriteFile(tmp, raw, 0o600); err == nil {
			_ = os.Rename(tmp, healthPath(stateDir))
		}
	}
}

func readHealth(stateDir string) (healthRecord, error) {
	var h healthRecord
	raw, err := os.ReadFile(healthPath(stateDir))
	if err != nil {
		return h, err
	}
	if err := json.Unmarshal(raw, &h); err != nil {
		return h, errors.New("health file is not valid JSON")
	}
	return h, nil
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}
