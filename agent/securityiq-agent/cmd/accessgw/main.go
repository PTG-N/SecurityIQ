// Command accessgw is the SecurityIQ access gateway (app connector),
// deployed inside the internal network (decision 14,
// docs/agent/ZTNA-SWG-DESIGN.md section 3).
//
//	accessgw register  enrol like an agent (single-use token), generate the
//	                   gateway's TLS key and self-signed certificate, and bind
//	                   them to the gateway record with the one-time
//	                   registration code
//	accessgw serve     poll the control plane for the signed access policy
//	                   (outbound mTLS only), accept device tunnels, upload
//	                   access_connection events; with -assist-viewer-listen
//	                   also relay view-only remote-assistance streams
//	                   (decision 14 batch D2, internal/assistrelay)
//
// Standard library only. Phase 1 is direct mode: devices dial the
// gateway's listen address on the corporate network or VPN. The relay
// (no inbound port) is phase 2.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/securityiq/agent/internal/accessgw"
	"github.com/securityiq/agent/internal/accesspolicy"
	"github.com/securityiq/agent/internal/agent"
	"github.com/securityiq/agent/internal/assistrelay"
	"github.com/securityiq/agent/internal/assistwire"
	"github.com/securityiq/agent/internal/collect"
	"github.com/securityiq/agent/internal/controlplane"
	"github.com/securityiq/agent/internal/events"
)

const usage = `accessgw - SecurityIQ access gateway (private access, decision 14)

Usage:
  SECURITYIQ_ENROLMENT_SECRET=<token> SECURITYIQ_GATEWAY_CODE=<code> \
  accessgw register -server https://cp:8443 -ca ca.pem -state /var/lib/accessgw \
      -gateway-id gw-1 -names gw.corp.example,10.0.0.5
  accessgw serve -server https://cp:8443 -ca ca.pem -state /var/lib/accessgw [-listen :8444]
      [-register-if-needed -gateway-id ... -names ...] [-assist-viewer-listen :8445]
`

// Control-plane routes (under /api/v1/agent-control/).
const (
	registerPath = "access-gateway/register"
	sessionPath  = "access-gateway/session"
	// Remote assistance relay (decision 14 batch D2).
	assistSessionPath = "assist-relay/session"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	logger := log.New(stderr, "[accessgw] ", log.LstdFlags|log.Lmsgprefix)
	var err error
	switch args[0] {
	case "register":
		err = cmdRegister(ctx, args[1:], logger)
	case "serve":
		err = cmdServe(ctx, args[1:], logger)
	case "-h", "--help", "help":
		fmt.Fprint(stderr, usage)
		return 0
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
	if err != nil {
		logger.Printf("error: %v", err)
		return 1
	}
	return 0
}

type common struct {
	server, ca, state, gatewayID, names string
}

func (c *common) flags(fs *flag.FlagSet) {
	fs.StringVar(&c.server, "server", "", "control plane URL (https://)")
	fs.StringVar(&c.ca, "ca", "", "pinned control-plane CA (PEM)")
	fs.StringVar(&c.state, "state", "", "state directory")
	fs.StringVar(&c.gatewayID, "gateway-id", "", "gateway id from the console (register)")
	fs.StringVar(&c.names, "names", "", "comma-separated DNS names and IPs devices use to reach this gateway (register)")
}

func (c *common) open(logger *log.Logger, token string) (*agent.Agent, error) {
	if c.server == "" || c.state == "" {
		return nil, errors.New("-server and -state are required")
	}
	roots, err := controlplane.LoadCA(c.ca)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(c.state, 0o700); err != nil {
		return nil, err
	}
	return agent.New(agent.Config{ServerURL: c.server, StateDir: c.state, RootCAs: roots, EnrolmentToken: token, Logger: logger})
}

// gatewayState is what register leaves in the state directory.
type gatewayState struct {
	GatewayID    string    `json:"gateway_id"`
	Names        []string  `json:"names"`
	RegisteredAt time.Time `json:"registered_at"`
}

func statePath(dir string) string { return filepath.Join(dir, "gateway.json") }
func certPath(dir string) string  { return filepath.Join(dir, "gateway-tls.pem") }
func keyPath(dir string) string   { return filepath.Join(dir, "gateway-tls-key.pem") }
func readState(dir string) (*gatewayState, error) {
	raw, err := os.ReadFile(statePath(dir))
	if err != nil {
		return nil, err
	}
	var s gatewayState
	if err := json.Unmarshal(raw, &s); err != nil || !accesspolicy.IDRe.MatchString(s.GatewayID) {
		return nil, fmt.Errorf("%s is invalid", statePath(dir))
	}
	return &s, nil
}

func cmdRegister(ctx context.Context, args []string, logger *log.Logger) error {
	fs := flag.NewFlagSet("register", flag.ContinueOnError)
	var c common
	c.flags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	return register(ctx, &c, logger)
}

func register(ctx context.Context, c *common, logger *log.Logger) error {
	if !accesspolicy.IDRe.MatchString(c.gatewayID) {
		return errors.New("-gateway-id is required (the id the console showed)")
	}
	var names []string
	for _, n := range strings.Split(c.names, ",") {
		if n = strings.TrimSpace(n); n != "" {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return errors.New("-names is required: the names or addresses devices dial")
	}
	code := os.Getenv("SECURITYIQ_GATEWAY_CODE")
	if code == "" {
		return errors.New("SECURITYIQ_GATEWAY_CODE is not set (the one-time registration code from the console)")
	}
	a, err := c.open(logger, os.Getenv("SECURITYIQ_ENROLMENT_SECRET"))
	if err != nil {
		return err
	}
	defer a.Close()
	if err := a.Enrol(ctx); err != nil {
		return fmt.Errorf("enrol: %w", err)
	}
	certPEM, err := ensureServerCert(c.state, names)
	if err != nil {
		return err
	}
	var resp struct {
		GatewayID string `json:"gateway_id"`
		Status    string `json:"status"`
	}
	body := map[string]interface{}{
		"gateway_id": c.gatewayID, "registration_code": code, "certificate_pem": string(certPEM),
		"names": names, "version": collect.AgentVersion,
	}
	if err := a.Call(ctx, registerPath, body, &resp, 30*time.Second); err != nil {
		return fmt.Errorf("register: %w", err)
	}
	st := gatewayState{GatewayID: c.gatewayID, Names: names, RegisteredAt: time.Now().UTC()}
	raw, _ := json.MarshalIndent(st, "", "  ")
	if err := os.WriteFile(statePath(c.state), raw, 0o600); err != nil {
		return err
	}
	logger.Printf("gateway %s registered as device %s (names %s)", c.gatewayID, a.DeviceID(), strings.Join(names, ", "))
	return nil
}

// ensureServerCert creates the gateway's TLS key (ECDSA P-256) and a
// self-signed certificate for names, once. Devices trust exactly this
// certificate (from signed policy), never a CA.
func ensureServerCert(dir string, names []string) ([]byte, error) {
	if raw, err := os.ReadFile(certPath(dir)); err == nil {
		if _, kerr := os.Stat(keyPath(dir)); kerr == nil {
			return raw, nil
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: names[0], Organization: []string{"SecurityIQ access gateway"}},
		NotBefore: time.Now().Add(-5 * time.Minute), NotAfter: time.Now().AddDate(2, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else if accesspolicy.ValidHostName(strings.ToLower(n)) {
			tpl.DNSNames = append(tpl.DNSNames, strings.ToLower(n))
		} else {
			return nil, fmt.Errorf("-names: %q is not a DNS name or IP address", n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath(dir), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certPath(dir), certPEM, 0o644); err != nil {
		return nil, err
	}
	return certPEM, nil
}

// deviceCAPool is the tenant device CA, taken from the gateway's own
// enrolment chain (leaf, then the CA that issued it).
func deviceCAPool(chain []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	n := 0
	first := true
	for rest := chain; ; {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		if first {
			first = false
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, err
		}
		pool.AddCert(c)
		n++
	}
	if n == 0 {
		return nil, errors.New("the enrolment certificate chain holds no device CA")
	}
	return pool, nil
}

func cmdServe(ctx context.Context, args []string, logger *log.Logger) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	var c common
	c.flags(fs)
	listen := fs.String("listen", ":8444", "address devices connect to")
	registerIfNeeded := fs.Bool("register-if-needed", false, "run register first when the state directory has no gateway")
	poll := fs.Duration("poll", 10*time.Second, "policy poll interval")
	assistListen := fs.String("assist-viewer-listen", "", "also run the remote-assistance relay; the control plane fetches frames here (TLS, viewer token)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if _, err := readState(c.state); err != nil && *registerIfNeeded {
		if err := register(ctx, &c, logger); err != nil {
			return err
		}
	}
	st, err := readState(c.state)
	if err != nil {
		return fmt.Errorf("not registered (run accessgw register): %w", err)
	}
	a, err := c.open(logger, "")
	if err != nil {
		return err
	}
	defer a.Close()
	if !a.Enrolled() {
		return errors.New("not enrolled (run accessgw register)")
	}
	pool, err := deviceCAPool(a.ClientCertificatePEM())
	if err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(certPath(c.state), keyPath(c.state))
	if err != nil {
		return fmt.Errorf("gateway TLS certificate: %w", err)
	}
	hostname, _ := os.Hostname()
	up := newUploader(a, logger)
	srv := &accessgw.Server{
		GatewayID: st.GatewayID, DeviceID: a.DeviceID(), Hostname: hostname, Certificate: cert, ClientCAs: pool,
		Emit: up.add, Log: logger,
	}
	if *assistListen != "" {
		relay := &assistrelay.Relay{GatewayID: st.GatewayID, Log: logger}
		vl, err := net.Listen("tcp", *assistListen)
		if err != nil {
			return err
		}
		srv.Assist = relay
		go func() {
			if err := relay.ServeViewer(ctx, vl, cert); err != nil {
				logger.Printf("assist viewer listener: %v", err)
			}
		}()
		go assistLoop(ctx, a, relay, st.GatewayID, logger)
		logger.Printf("remote-assistance relay on: device streams on the gateway listener, viewer on %s", vl.Addr())
	}
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	logger.Printf("gateway %s (device %s) listening on %s; policy from %s", st.GatewayID, a.DeviceID(), l.Addr(), c.server)
	go up.run(ctx)
	go policyLoop(ctx, a, srv, st.GatewayID, *poll, logger)
	return srv.Serve(ctx, l)
}

// assistLoop polls for the signed relay document (which sessions this
// relay may carry), reporting what the relay saw per session, every 5 s;
// it re-checks open streams every 2 s, so a document that expires (the
// control plane is unreachable) drops every session.
func assistLoop(ctx context.Context, a *agent.Agent, relay *assistrelay.Relay, gatewayID string, logger *log.Logger) {
	check := time.NewTicker(2 * time.Second)
	defer check.Stop()
	next := time.After(0)
	failures := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-check.C:
			relay.Recheck()
		case <-next:
			wait := 5 * time.Second
			var env assistwire.RelayEnvelope
			req := map[string]interface{}{"gateway_id": gatewayID, "sessions": relay.Stats(), "version": collect.AgentVersion}
			err := a.Call(ctx, assistSessionPath, req, &env, 30*time.Second)
			if err == nil {
				var d *assistwire.RelayDocument
				if d, err = assistwire.VerifyRelay(env, a.CommandKeys(), gatewayID, time.Now()); err == nil {
					relay.SetDocument(d)
					if env.PollAfterSeconds > 0 && env.PollAfterSeconds <= 60 {
						wait = time.Duration(env.PollAfterSeconds) * time.Second
					}
				}
			}
			if err != nil {
				failures++
				if failures == 1 || failures%30 == 0 {
					logger.Printf("assist relay document: %v (sessions drop when the last one expires)", err)
				}
			} else {
				failures = 0
			}
			next = time.After(wait)
		}
	}
}

// policyLoop polls for the signed access policy, re-checks open
// connections every 5 s (an expired document closes them) and renews the
// gateway's client certificate when due.
func policyLoop(ctx context.Context, a *agent.Agent, srv *accessgw.Server, gatewayID string, every time.Duration, logger *log.Logger) {
	check := time.NewTicker(5 * time.Second)
	defer check.Stop()
	next := time.After(0)
	renew := time.NewTicker(time.Hour)
	defer renew.Stop()
	failures := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-check.C:
			srv.Recheck()
		case <-renew.C:
			a.RenewIfDue(ctx)
		case <-next:
			wait := every
			cur := srv.Policy()
			held := ""
			if cur != nil {
				held = cur.Doc.Version
			}
			var env accesspolicy.Envelope
			req := map[string]interface{}{"gateway_id": gatewayID, "policy_version": held, "stats": srv.TakeStats(),
				"version": collect.AgentVersion}
			err := a.Call(ctx, sessionPath, req, &env, 30*time.Second)
			if err == nil {
				var p *accesspolicy.Policy
				if p, err = accesspolicy.Verify(env, a.CommandKeys(), gatewayID, held, time.Now()); err == nil {
					if cur == nil || p.Doc.Version != cur.Doc.Version {
						logger.Printf("access policy version %s: %d apps, %d rules, %d devices", p.Doc.Version,
							len(p.Doc.Apps), len(p.Doc.Rules), len(p.Doc.Devices))
					}
					srv.SetPolicy(p)
					if env.PollAfterSeconds > 0 && env.PollAfterSeconds <= 300 {
						wait = time.Duration(env.PollAfterSeconds) * time.Second
					}
				}
			}
			if err != nil {
				failures++
				if failures == 1 || failures%30 == 0 {
					logger.Printf("access policy: %v (keeping version %q until it expires)", err, held)
				}
				wait = min(every*time.Duration(1+failures/3), time.Minute)
			} else {
				failures = 0
			}
			next = time.After(wait)
		}
	}
}

// uploader ships the gateway's own events in batches.
type uploader struct {
	a   *agent.Agent
	log *log.Logger
	ch  chan events.Event
}

func newUploader(a *agent.Agent, l *log.Logger) *uploader {
	return &uploader{a: a, log: l, ch: make(chan events.Event, 10000)}
}

func (u *uploader) add(e events.Event) {
	select {
	case u.ch <- e:
	default: // full: dropped (counted by the absence; the device side also logs)
	}
}

func (u *uploader) run(ctx context.Context) {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	var pending []events.Event
	for {
		select {
		case <-ctx.Done():
			return
		case e := <-u.ch:
			pending = append(pending, e)
			if len(pending) < 500 {
				continue
			}
		case <-t.C:
		}
		if len(pending) == 0 {
			continue
		}
		if _, err := u.a.UploadEvents(ctx, pending); err != nil {
			u.log.Printf("event upload: %v (%d kept)", err, len(pending))
			if len(pending) > 5000 {
				pending = pending[len(pending)-5000:]
			}
			continue
		}
		pending = nil
	}
}
