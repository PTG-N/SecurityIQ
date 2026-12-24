// Command accessconnector is the SecurityIQ app connector (decision 17
// item 6, docs/agent/ZTA-BROKER.md section 5). It runs beside internal
// applications and listens on nothing.
//
//	accessconnector serve   enrol once (single-use token, one-time
//	                        registration code), poll the control plane for
//	                        the signed connector configuration and report
//	                        health (outbound mTLS), keep outbound links to
//	                        every broker it lists (reconnect with backoff),
//	                        and dial only the app targets it lists
//
// Standard library only.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/securityiq/agent/internal/accessconnector"
	"github.com/securityiq/agent/internal/accesspolicy"
	"github.com/securityiq/agent/internal/agent"
	"github.com/securityiq/agent/internal/collect"
	"github.com/securityiq/agent/internal/edgesvc"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/ztawire"
)

const usage = `accessconnector - SecurityIQ app connector (zero-trust access without VPN)

Usage:
  SECURITYIQ_ENROLMENT_SECRET=<token> SECURITYIQ_CONNECTOR_CODE=<code> \
  accessconnector serve -server https://cp:8443 -ca ca.pem -state /var/lib/accessconnector \
      -connector-id conn-1 [-links 1]
`

const (
	registerPath = "access-connector/register"
	sessionPath  = "access-connector/session"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "serve" {
		fmt.Fprint(stderr, usage)
		if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
			return 0
		}
		return 2
	}
	logger, _ := edgesvc.Logger(stderr, "accessconnector")
	if err := serve(ctx, args[1:], logger); err != nil {
		logger.Error("stopped", "error", err.Error())
		return 1
	}
	return 0
}

type connectorState struct {
	ConnectorID  string    `json:"connector_id"`
	RegisteredAt time.Time `json:"registered_at"`
}

func statePath(dir string) string { return filepath.Join(dir, "connector.json") }

func readState(dir string) (*connectorState, error) {
	raw, err := os.ReadFile(statePath(dir))
	if err != nil {
		return nil, err
	}
	var s connectorState
	if err := json.Unmarshal(raw, &s); err != nil || !accesspolicy.IDRe.MatchString(s.ConnectorID) {
		return nil, fmt.Errorf("%s is invalid", statePath(dir))
	}
	return &s, nil
}

func serve(ctx context.Context, args []string, logger *slog.Logger) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	server := fs.String("server", "", "control plane URL (https://)")
	ca := fs.String("ca", "", "pinned control-plane CA (PEM)")
	state := fs.String("state", "", "state directory")
	connectorID := fs.String("connector-id", "", "connector id from the console (first start)")
	links := fs.Int("links", 1, "links to keep to each broker (1-4)")
	poll := fs.Duration("poll", 10*time.Second, "configuration poll interval")
	if err := fs.Parse(args); err != nil {
		return err
	}
	stdlog := slog.NewLogLogger(logger.Handler(), slog.LevelInfo)
	if _, err := readState(*state); err != nil {
		if err := register(ctx, *server, *ca, *state, *connectorID, logger); err != nil {
			return fmt.Errorf("register: %w", err)
		}
	}
	st, err := readState(*state)
	if err != nil {
		return err
	}
	a, err := edgesvc.Open(*server, *ca, *state, "", stdlog)
	if err != nil {
		return err
	}
	defer a.Close()
	if !a.Enrolled() {
		return errors.New("not enrolled")
	}
	hostname, _ := os.Hostname()
	up := edgesvc.NewUploader(a, logger)
	c := &accessconnector.Connector{ID: st.ConnectorID, DeviceID: a.DeviceID(), Hostname: hostname, Log: logger, Emit: up.Add,
		LinksPerBroker: *links,
		Dial: func(ctx context.Context, ep ztawire.BrokerEndpoint) (*tls.Conn, error) {
			return a.DialGateway(ctx, module.GatewayTarget{Address: ep.Address, ServerName: ep.ServerName, CertificatePEM: []byte(ep.CertificatePEM)})
		}}
	logger.Info("connector starting", "connector", st.ConnectorID, "device", a.DeviceID(), "control_plane", *server, "listening", "nothing")
	go up.Run(ctx)
	go configLoop(ctx, a, c, st.ConnectorID, *poll, logger)
	c.Run(ctx)
	return nil
}

func register(ctx context.Context, server, ca, state, id string, logger *slog.Logger) error {
	if !accesspolicy.IDRe.MatchString(id) {
		return errors.New("-connector-id is required (the id the console showed)")
	}
	code := os.Getenv("SECURITYIQ_CONNECTOR_CODE")
	if code == "" {
		return errors.New("SECURITYIQ_CONNECTOR_CODE is not set (the one-time registration code from the console)")
	}
	a, err := edgesvc.Open(server, ca, state, os.Getenv("SECURITYIQ_ENROLMENT_SECRET"), slog.NewLogLogger(logger.Handler(), slog.LevelInfo))
	if err != nil {
		return err
	}
	defer a.Close()
	if !a.Enrolled() {
		if err := a.Enrol(ctx); err != nil {
			return fmt.Errorf("enrol: %w", err)
		}
	}
	var resp struct {
		Status string `json:"status"`
	}
	if err := a.Call(ctx, registerPath, map[string]interface{}{"connector_id": id, "registration_code": code, "version": collect.AgentVersion},
		&resp, 30*time.Second); err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(connectorState{ConnectorID: id, RegisteredAt: time.Now().UTC()}, "", "  ")
	if err := os.WriteFile(statePath(state), raw, 0o600); err != nil {
		return err
	}
	logger.Info("connector registered", "connector", id, "device", a.DeviceID())
	return nil
}

// configLoop polls for the signed configuration, reporting health, and
// re-checks open streams every 5 s (an expired configuration closes them
// and drops the links).
func configLoop(ctx context.Context, a *agent.Agent, c *accessconnector.Connector, id string, every time.Duration, logger *slog.Logger) {
	check := time.NewTicker(5 * time.Second)
	defer check.Stop()
	renew := time.NewTicker(time.Hour)
	defer renew.Stop()
	next := time.After(0)
	failures := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-check.C:
			c.Recheck()
			if c.Config().Stale(time.Now()) {
				c.SetConfig(c.Config()) // drops the links
			}
		case <-renew.C:
			a.RenewIfDue(ctx)
		case <-next:
			wait := every
			cur := c.Config()
			held := ""
			if cur != nil {
				held = cur.Doc.Version
			}
			var env ztawire.Envelope
			req := map[string]interface{}{"connector_id": id, "config_version": held, "health": c.Health(), "version": collect.AgentVersion}
			err := a.Call(ctx, sessionPath, req, &env, 30*time.Second)
			if err == nil {
				var cfg *ztawire.Connector
				if cfg, err = ztawire.VerifyConnector(env, a.CommandKeys(), id, held, time.Now()); err == nil {
					if cur == nil || len(cfg.Doc.Apps) != len(cur.Doc.Apps) || len(cfg.Doc.Brokers) != len(cur.Doc.Brokers) {
						logger.Info("connector configuration", "version", cfg.Doc.Version, "apps", len(cfg.Doc.Apps), "brokers", len(cfg.Doc.Brokers))
					}
					c.SetConfig(cfg)
				}
			}
			if err != nil {
				failures++
				if failures == 1 || failures%30 == 0 {
					logger.Warn("connector configuration", "error", err.Error(), "held", held)
				}
				wait = edgesvc.Backoff(every, failures)
			} else {
				failures = 0
			}
			next = time.After(wait)
		}
	}
}
