package main

import (
	"context"
	"crypto/x509"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/securityiq/agent/internal/agent"
	"github.com/securityiq/agent/internal/collect"
	"github.com/securityiq/agent/internal/config"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/modules/posture"
	"github.com/securityiq/agent/internal/rules"
	"github.com/securityiq/agent/internal/supervisor"
)

// serve runs the v2 agent: modules, signed commands and policy, streamed
// telemetry over mTLS (docs/agent/WIRE.md).
func serve(cfg config.Config, caFile string) {
	var roots *x509.CertPool
	if caFile != "" {
		pemBytes, err := os.ReadFile(caFile)
		if err != nil {
			fatal("control-plane CA: %v", err)
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pemBytes) {
			fatal("control-plane CA: no certificates in %s", caFile)
		}
	}

	// The posture sweep keeps feeding the v1 report endpoint through the
	// existing supervisor spool, so server-side compliance scoring is unchanged.
	sup, err := supervisor.New(cfg)
	if err != nil {
		fatal("posture supervisor: %v", err)
	}
	mods := []module.Module{
		&posture.Module{
			// A signed bundle pushed by the control plane wins over the
			// bundle shipped with the installer.
			Bundle: func() (*rules.Bundle, error) {
				if p := agent.ArtifactPath(cfg.StateDir, "ARTIFACT_KIND_RULE_BUNDLE"); fileExists(p) {
					return rules.LoadBundle(p)
				}
				return rules.LoadBundle(cfg.RuleBundlePath)
			},
			Deliver: func(snap *collect.Snapshot, results []rules.Result) error {
				_, err := sup.Deliver(snap, results)
				return err
			},
		},
	}
	mods = append(mods, laneModules()...)

	a, err := agent.New(agent.Config{
		ServerURL:      cfg.ServerURL,
		StateDir:       cfg.StateDir,
		EnrolmentToken: cfg.EnrolmentSecret,
		RootCAs:        roots,
		Insecure:       cfg.InsecureSkipVerify,
		Modules:        mods,
	})
	if err != nil {
		fatal("%v", err)
	}
	fmt.Printf("securityiq-agent %s serving as %s\n", collect.AgentVersion, a.DeviceID())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := a.Run(ctx); err != nil {
		fatal("%v", err)
	}
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}
