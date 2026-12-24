// Command accessbroker is the SecurityIQ access broker: the only
// internet-facing part of zero-trust access without VPN (decision 17 item
// 6, docs/agent/ZTA-BROKER.md).
//
//	accessbroker serve   enrol once (single-use token, one-time registration
//	                     code), poll the control plane for the signed broker
//	                     document (outbound mTLS), accept device tunnels and
//	                     connector links, decide every stream, upload one
//	                     access_connection event per attempt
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
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/securityiq/agent/internal/accessbroker"
	"github.com/securityiq/agent/internal/accesspolicy"
	"github.com/securityiq/agent/internal/agent"
	"github.com/securityiq/agent/internal/collect"
	"github.com/securityiq/agent/internal/edgesvc"
	"github.com/securityiq/agent/internal/ztawire"
)

const usage = `accessbroker - SecurityIQ access broker (zero-trust access without VPN)

Usage:
  SECURITYIQ_ENROLMENT_SECRET=<token> SECURITYIQ_BROKER_CODE=<code> \
  accessbroker serve -server https://cp:8443 -ca ca.pem -state /var/lib/accessbroker \
      -broker-id brk-1 -names broker.example.com,connectors.example.com \
      [-listen :8447] [-connector-listen :8448] [-health-listen 127.0.0.1:8449]
`

// Control-plane routes (under /api/v1/agent-control/).
const (
	registerPath = "access-broker/register"
	sessionPath  = "access-broker/session"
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
	logger, _ := edgesvc.Logger(stderr, "accessbroker")
	if err := serve(ctx, args[1:], logger); err != nil {
		logger.Error("stopped", "error", err.Error())
		return 1
	}
	return 0
}

type brokerState struct {
	BrokerID     string    `json:"broker_id"`
	Names        []string  `json:"names"`
	RegisteredAt time.Time `json:"registered_at"`
}

func statePath(dir string) string { return filepath.Join(dir, "broker.json") }

func readState(dir string) (*brokerState, error) {
	raw, err := os.ReadFile(statePath(dir))
	if err != nil {
		return nil, err
	}
	var s brokerState
	if err := json.Unmarshal(raw, &s); err != nil || !accesspolicy.IDRe.MatchString(s.BrokerID) {
		return nil, fmt.Errorf("%s is invalid", statePath(dir))
	}
	return &s, nil
}

// checkLoopback refuses a health listener that is not loopback: nothing
// about the broker is served on a public address.
func checkLoopback(addr string) error {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	a, err := netip.ParseAddr(h)
	if err != nil || !a.IsLoopback() {
		return fmt.Errorf("-health-listen %q must be a loopback address", addr)
	}
	return nil
}

func serve(ctx context.Context, args []string, logger *slog.Logger) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	server := fs.String("server", "", "control plane URL (https://)")
	ca := fs.String("ca", "", "pinned control-plane CA (PEM)")
	state := fs.String("state", "", "state directory")
	brokerID := fs.String("broker-id", "", "broker id from the console (first start)")
	names := fs.String("names", "", "comma-separated DNS names and IPs devices and connectors use (first start)")
	listen := fs.String("listen", ":8447", "device listener (internet-facing)")
	connListen := fs.String("connector-listen", ":8448", "connector listener")
	healthListen := fs.String("health-listen", "127.0.0.1:8449", "health listener (loopback only; empty: none)")
	poll := fs.Duration("poll", 10*time.Second, "longest broker-document poll interval")
	perIP := fs.Int("max-conns-per-ip", 0, "concurrent connections per source address (default 128)")
	maxConns := fs.Int("max-device-conns", 0, "concurrent device connections (default 10000)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *healthListen != "" {
		if err := checkLoopback(*healthListen); err != nil {
			return err
		}
	}
	stdlog := slog.NewLogLogger(logger.Handler(), slog.LevelInfo)
	if _, err := readState(*state); err != nil {
		if err := register(ctx, *server, *ca, *state, *brokerID, *names, logger); err != nil {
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
	pool, err := edgesvc.DeviceCAPool(a.ClientCertificatePEM())
	if err != nil {
		return err
	}
	cp, kp := edgesvc.CertPaths(*state)
	cert, err := tls.LoadX509KeyPair(cp, kp)
	if err != nil {
		return fmt.Errorf("broker TLS certificate: %w", err)
	}
	hostname, _ := os.Hostname()
	up := edgesvc.NewUploader(a, logger)
	srv := &accessbroker.Server{BrokerID: st.BrokerID, DeviceID: a.DeviceID(), Hostname: hostname, Certificate: cert, ClientCAs: pool,
		Emit: up.Add, Log: logger, Limits: accessbroker.Limits{PerIPConns: *perIP, MaxDeviceConns: *maxConns}}
	dl, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	cl, err := net.Listen("tcp", *connListen)
	if err != nil {
		return err
	}
	logger.Info("broker listening", "broker", st.BrokerID, "device", a.DeviceID(), "devices", dl.Addr().String(),
		"connectors", cl.Addr().String(), "health", *healthListen, "control_plane", *server)
	go up.Run(ctx)
	go policyLoop(ctx, a, srv, st.BrokerID, *poll, logger)
	if *healthListen != "" {
		hl, err := net.Listen("tcp", *healthListen)
		if err != nil {
			return err
		}
		go func() { _ = srv.ServeHealth(ctx, hl) }()
	}
	errc := make(chan error, 2)
	go func() { errc <- srv.ServeConnectors(ctx, cl) }()
	go func() { errc <- srv.ServeDevices(ctx, dl) }()
	err = <-errc
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func register(ctx context.Context, server, ca, state, brokerID, namesFlag string, logger *slog.Logger) error {
	if !accesspolicy.IDRe.MatchString(brokerID) {
		return errors.New("-broker-id is required (the id the console showed)")
	}
	names, err := edgesvc.SplitNames(namesFlag)
	if err != nil {
		return fmt.Errorf("-names: %w", err)
	}
	code := os.Getenv("SECURITYIQ_BROKER_CODE")
	if code == "" {
		return errors.New("SECURITYIQ_BROKER_CODE is not set (the one-time registration code from the console)")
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
	certPEM, err := edgesvc.EnsureServerCert(state, "SecurityIQ access broker", names)
	if err != nil {
		return err
	}
	var resp struct {
		Status string `json:"status"`
	}
	body := map[string]interface{}{"broker_id": brokerID, "registration_code": code, "certificate_pem": string(certPEM),
		"names": names, "version": collect.AgentVersion}
	if err := a.Call(ctx, registerPath, body, &resp, 30*time.Second); err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(brokerState{BrokerID: brokerID, Names: names, RegisteredAt: time.Now().UTC()}, "", "  ")
	if err := os.WriteFile(statePath(state), raw, 0o600); err != nil {
		return err
	}
	logger.Info("broker registered", "broker", brokerID, "device", a.DeviceID(), "names", strings.Join(names, ","))
	return nil
}

// policyLoop polls for the signed broker document and re-checks open
// streams every recheck_seconds (an expired document closes them).
func policyLoop(ctx context.Context, a *agent.Agent, srv *accessbroker.Server, brokerID string, every time.Duration, logger *slog.Logger) {
	recheck := time.NewTimer(5 * time.Second)
	defer recheck.Stop()
	renew := time.NewTicker(time.Hour)
	defer renew.Stop()
	next := time.After(0)
	failures := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-recheck.C:
			srv.Recheck()
			d := 5 * time.Second
			if doc := srv.Document(); doc != nil {
				d = time.Duration(doc.Doc.Settings.RecheckSeconds) * time.Second
			}
			recheck.Reset(d)
		case <-renew.C:
			a.RenewIfDue(ctx)
		case <-next:
			wait := every
			cur := srv.Document()
			held := ""
			if cur != nil {
				held = cur.Doc.Version
			}
			var env ztawire.Envelope
			req := map[string]interface{}{"broker_id": brokerID, "policy_version": held, "stats": srv.TakeStats(), "version": collect.AgentVersion}
			err := a.Call(ctx, sessionPath, req, &env, 30*time.Second)
			if err == nil {
				var b *ztawire.Broker
				if b, err = ztawire.VerifyBroker(env, a.CommandKeys(), brokerID, held, time.Now()); err == nil {
					if cur == nil || len(b.Doc.Connectors) != len(cur.Doc.Connectors) || len(b.Doc.Apps) != len(cur.Doc.Apps) {
						logger.Info("broker document", "version", b.Doc.Version, "apps", len(b.Doc.Apps), "rules", len(b.Doc.Rules),
							"devices", len(b.Doc.Devices), "connectors", len(b.Doc.Connectors), "withdraw_within_seconds", b.Doc.Settings.WithdrawWithinSeconds)
					}
					srv.SetDocument(b)
					if env.PollAfterSeconds > 0 && time.Duration(env.PollAfterSeconds)*time.Second < every {
						wait = time.Duration(env.PollAfterSeconds) * time.Second
					}
				}
			}
			if err != nil {
				failures++
				if failures == 1 || failures%30 == 0 {
					logger.Warn("broker document", "error", err.Error(), "held", held)
				}
				wait = edgesvc.Backoff(every, failures)
			} else {
				failures = 0
			}
			next = time.After(wait)
		}
	}
}
