package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/securityiq/agent/internal/agent"
	"github.com/securityiq/agent/internal/config"
)

// join enrols this device with the control plane (v2) and exits. Installers
// call it once with the one-time token in SECURITYIQ_ENROLMENT_SECRET, so the
// token lives only in the installer's and this process's environment and is
// never written to disk. Exit codes: 0 enrolled (or already enrolled),
// 1 enrolment failed, 2 usage (no token).
func join(cfg config.Config, caFile string) int {
	roots, err := loadRoots(caFile, cfg.InsecureTLS)
	if err != nil {
		fmt.Fprintf(os.Stderr, "securityiq-agent: %v\n", err)
		return 1
	}
	a, err := agent.New(agent.Config{
		ServerURL:      cfg.ServerURL,
		StateDir:       cfg.StateDir,
		EnrolmentToken: cfg.EnrolmentSecret,
		RootCAs:        roots,
		Insecure:       cfg.InsecureTLS,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "securityiq-agent: %v\n", err)
		return 1
	}
	defer a.Close() // release the replay log on every exit path
	if a.Enrolled() {
		fmt.Printf("device %s is already enrolled\n", a.DeviceID())
		return 0
	}
	if cfg.EnrolmentSecret == "" {
		fmt.Fprintln(os.Stderr, "securityiq-agent: no enrolment token: set SECURITYIQ_ENROLMENT_SECRET for this call")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := a.Enrol(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "securityiq-agent: enrolment: %v\n", err)
		return 1
	}
	fmt.Printf("device %s enrolled\n", a.DeviceID())
	return 0
}
