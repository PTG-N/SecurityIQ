// Command securityiq-scanner is the SecurityIQ network scanner node
// (decision 14, docs/agent/SCANNER.md).
//
// It enrols with the control plane like an agent (mTLS, a device identity
// whose enrolment token was issued for a scanner), pulls signed scan jobs,
// verifies each one (signature, scanner, tenant, window, expiry, profile,
// limits, and that every target is inside the server's approved ranges AND
// this node's own --allow list), runs the non-destructive checks of
// internal/netscan and uploads the result. It never executes anything a job
// contains: a job is data naming targets, a profile from a closed set,
// rates and a window.
package main

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/securityiq/agent/internal/controlplane"
	"github.com/securityiq/agent/internal/identity"
	"github.com/securityiq/agent/internal/netscan"
	"github.com/securityiq/agent/internal/sigkey"
)

// Version is stamped at build time with -ldflags.
var Version = "0.1.0-dev"

const usage = `securityiq-scanner — SecurityIQ network vulnerability scanner node

Usage:
  securityiq-scanner serve --server https://... --ca ca.pem --state DIR --allow CIDR[,CIDR...]
  securityiq-scanner version

The first start enrols with the one-time scanner token in the environment
variable SECURITYIQ_ENROLMENT_SECRET (issued in the console: Vulnerability ->
Network scans -> Scanners -> New scanner token).

Flags (serve):
  --server <url>   control plane (or its mTLS proxy); https:// only
  --ca <path>      PEM pinning the control-plane CA (required)
  --state <dir>    state directory: identity, credentials, replay store, probe logs
  --allow <cidrs>  the ranges this node may EVER probe; jobs outside are refused (required)
  --poll <secs>    seconds between job polls when idle (default 30)
`

type options struct {
	server, caFile, stateDir, allow string
	poll                            time.Duration
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version":
		fmt.Printf("securityiq-scanner %s (%s/%s)\n", Version, runtime.GOOS, runtime.GOARCH)
		return
	case "serve":
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	var o options
	var pollSecs int
	fs.StringVar(&o.server, "server", "", "")
	fs.StringVar(&o.caFile, "ca", "", "")
	fs.StringVar(&o.stateDir, "state", "", "")
	fs.StringVar(&o.allow, "allow", "", "")
	fs.IntVar(&pollSecs, "poll", 30, "")
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	_ = fs.Parse(os.Args[2:])
	if pollSecs < 5 {
		pollSecs = 5
	}
	o.poll = time.Duration(pollSecs) * time.Second

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := serve(ctx, o, os.Getenv("SECURITYIQ_ENROLMENT_SECRET")); err != nil && !errors.Is(err, context.Canceled) {
		log.Printf("securityiq-scanner: %v", err)
		os.Exit(1)
	}
}

// node is one running scanner.
type node struct {
	o       options
	id      *identity.Identity
	creds   *credentials
	key     sigkey.PublicKey
	allow   []netip.Prefix
	api     *apiClient
	seen    *seenJobs
	mu      sync.Mutex
	current string
}

func serve(ctx context.Context, o options, token string) error {
	if err := controlplane.CheckServerURL(o.server); err != nil {
		return err
	}
	allow, err := netscan.ParseAllowList(o.allow)
	if err != nil {
		return err
	}
	roots, err := controlplane.LoadCA(o.caFile)
	if err != nil {
		return err
	}
	id, err := identity.Load(o.stateDir) // checks the state directory (SR-06)
	if err != nil {
		return err
	}
	n := &node{o: o, id: id, allow: allow}
	creds, key, err := loadCredentials(o.stateDir)
	if errors.Is(err, os.ErrNotExist) {
		if token == "" {
			return errors.New("not enrolled: set SECURITYIQ_ENROLMENT_SECRET to a scanner enrolment token for the first start")
		}
		if creds, key, err = n.enrol(ctx, roots, token); err != nil {
			return fmt.Errorf("enrolment: %w", err)
		}
	} else if err != nil {
		return err
	}
	n.creds, n.key = creds, key
	if n.seen, err = loadSeen(o.stateDir); err != nil {
		return err
	}
	for _, d := range []string{"probes", "results"} {
		if err := os.MkdirAll(filepath.Join(o.stateDir, d), 0o700); err != nil {
			return err
		}
	}
	if n.api, err = newAPIClient(o.server, roots, id.DeviceID, id, []byte(creds.ClientCertificate)); err != nil {
		return err
	}
	log.Printf("scanner %s (tenant %s), allow list %s", id.DeviceID, creds.TenantID, o.allow)
	return n.run(ctx)
}

func (n *node) enrol(ctx context.Context, roots *x509.CertPool, token string) (*credentials, sigkey.PublicKey, error) {
	cp, err := controlplane.New(controlplane.Options{BaseURL: n.o.server, DeviceID: n.id.DeviceID, Key: n.id, RootCAs: roots})
	if err != nil {
		return nil, sigkey.PublicKey{}, err
	}
	csr, err := controlplane.CSR(n.id.DeviceID, n.id)
	if err != nil {
		return nil, sigkey.PublicKey{}, err
	}
	host, _ := os.Hostname()
	host = sanitizeHostname(host)
	ectx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	resp, err := cp.Enrol(ectx, controlplane.EnrolRequest{
		DeviceID: n.id.DeviceID, PublicKey: n.id.Public(), CSR: csr, Hostname: host, Platform: runtime.GOOS,
		AgentVersion: "scanner-" + Version, EnrolmentToken: token, KeyBackend: "KEY_BACKEND_SOFTWARE",
	})
	if err != nil {
		return nil, sigkey.PublicKey{}, err
	}
	key, err := sigkey.Parse(resp.CommandPublicKey)
	if err != nil {
		return nil, sigkey.PublicKey{}, err
	}
	creds := &credentials{TenantID: resp.TenantID, ClientCertificate: string(resp.ClientCertificate),
		CommandPublicKey: base64.StdEncoding.EncodeToString(resp.CommandPublicKey)}
	if err := creds.save(n.o.stateDir); err != nil {
		return nil, sigkey.PublicKey{}, err
	}
	if err := n.id.MarkEnrolled(n.o.stateDir, resp.TenantID); err != nil {
		return nil, sigkey.PublicKey{}, err
	}
	log.Printf("enrolled scanner %s with tenant %s", n.id.DeviceID, resp.TenantID)
	return creds, key, nil
}

func sanitizeHostname(h string) string {
	var b strings.Builder
	for _, c := range h {
		if c == '-' || c == '_' || c == '.' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			b.WriteRune(c)
		}
	}
	if b.Len() == 0 {
		return "securityiq-scanner"
	}
	return b.String()
}

// Wire bodies (WIRE.md "Network scanner").
type registerRequest struct {
	Version     string   `json:"version"`
	Hostname    string   `json:"hostname"`
	AllowRanges []string `json:"allow_ranges"`
	Profiles    []string `json:"profiles"`
	ICMP        bool     `json:"icmp"`
}

type heartbeatRequest struct {
	Version     string   `json:"version"`
	State       string   `json:"state"` // idle | running
	CurrentJob  string   `json:"current_job,omitempty"`
	AllowRanges []string `json:"allow_ranges"`
}

type nextResponse struct {
	Job              *netscan.Job `json:"job"`
	PollAfterSeconds int          `json:"poll_after_seconds"`
}

type ackRequest struct {
	Accepted bool   `json:"accepted"`
	Reason   string `json:"reason,omitempty"`
}

func (n *node) allowStrings() []string {
	out := make([]string, len(n.allow))
	for i, p := range n.allow {
		out[i] = p.String()
	}
	return out
}

func (n *node) run(ctx context.Context) error {
	host, _ := os.Hostname()
	reg := registerRequest{Version: Version, Hostname: sanitizeHostname(host), AllowRanges: n.allowStrings(),
		Profiles: []string{string(netscan.ProfileDiscovery), string(netscan.ProfileStandard), string(netscan.ProfileTLSOnly), string(netscan.ProfileWeb)}}
	backoff := time.Second
	for {
		err := n.api.post(ctx, "register", reg, nil)
		if err == nil {
			break
		}
		if errors.Is(err, errRevoked) {
			return err
		}
		log.Printf("register: %v (retrying)", err)
		if !sleep(ctx, backoff) {
			return ctx.Err()
		}
		backoff = minDur(backoff*2, 5*time.Minute)
	}
	log.Printf("registered with the control plane")
	go n.heartbeats(ctx)

	backoff = time.Second
	for ctx.Err() == nil {
		n.flushPendingResults(ctx)
		var next nextResponse
		err := n.api.post(ctx, "jobs/next", struct{}{}, &next)
		if errors.Is(err, errRevoked) {
			return err
		}
		if err != nil {
			log.Printf("jobs/next: %v", err)
			if !sleep(ctx, backoff) {
				break
			}
			backoff = minDur(backoff*2, 5*time.Minute)
			continue
		}
		backoff = time.Second
		if next.Job != nil {
			n.handle(ctx, *next.Job)
			continue
		}
		wait := n.o.poll
		if next.PollAfterSeconds > 0 && time.Duration(next.PollAfterSeconds)*time.Second < wait {
			wait = time.Duration(next.PollAfterSeconds) * time.Second
		}
		if !sleep(ctx, wait) {
			break
		}
	}
	return ctx.Err()
}

func (n *node) heartbeats(ctx context.Context) {
	t := time.NewTicker(n.o.poll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		n.mu.Lock()
		hb := heartbeatRequest{Version: Version, State: "idle", AllowRanges: n.allowStrings()}
		if n.current != "" {
			hb.State, hb.CurrentJob = "running", n.current
		}
		n.mu.Unlock()
		if err := n.api.post(ctx, "heartbeat", hb, nil); err != nil && ctx.Err() == nil {
			log.Printf("heartbeat: %v", err)
		}
	}
}

// handle verifies one job, acknowledges it either way, runs it if valid and
// uploads the result.
func (n *node) handle(ctx context.Context, j netscan.Job) {
	v := &netscan.Verifier{ScannerID: n.id.DeviceID, TenantID: n.creds.TenantID, Key: n.key, LocalAllow: n.allow, Seen: n.seen.Seen}
	plan, verr := v.Verify(j)
	route := "jobs/" + safeID(j.ID) + "/ack"
	if verr != nil {
		log.Printf("job %q refused: %v", j.ID, verr)
		if safeID(j.ID) != "" {
			_ = n.api.post(ctx, route, ackRequest{Accepted: false, Reason: verr.Error()}, nil)
		}
		// Do not ask for the same refused job again at once.
		sleep(ctx, n.o.poll)
		return
	}
	if err := n.seen.Record(j.ID); err != nil {
		log.Printf("job %s not run: replay store: %v", j.ID, err)
		_ = n.api.post(ctx, route, ackRequest{Accepted: false, Reason: "replay store unavailable"}, nil)
		return
	}
	if err := n.api.post(ctx, route, ackRequest{Accepted: true}, nil); err != nil {
		log.Printf("job %s ack: %v (running anyway: the job is verified)", j.ID, err)
	}
	n.mu.Lock()
	n.current = j.ID
	n.mu.Unlock()
	log.Printf("job %s: %s scan of %s", j.ID, j.Profile, strings.Join(j.Targets, ", "))
	res, err := netscan.Run(ctx, plan, netscan.RunOptions{ProbeLogPath: filepath.Join(n.o.stateDir, "probes", j.ID+".jsonl")})
	n.mu.Lock()
	n.current = ""
	n.mu.Unlock()
	if err != nil {
		now := time.Now().Unix()
		res = &netscan.Result{JobID: j.ID, Profile: j.Profile, Status: "failed", Detail: err.Error(), StartedAt: now, FinishedAt: now,
			Hosts: []netscan.HostResult{}, Findings: []netscan.Finding{}}
	}
	log.Printf("job %s %s: %d hosts up, %d findings, %d probes (log sha256 %s)", j.ID, res.Status, len(res.Hosts), len(res.Findings), res.Probes.Count, res.Probes.SHA256)
	fitResult(res)
	raw, _ := json.Marshal(res)
	pending := filepath.Join(n.o.stateDir, "results", j.ID+".json")
	if err := writePrivate(pending, raw); err != nil {
		log.Printf("job %s: keeping result: %v", j.ID, err)
	}
	n.flushPendingResults(ctx)
}

// flushPendingResults uploads every stored result; each is deleted only
// once the server has it.
func (n *node) flushPendingResults(ctx context.Context) {
	dir := filepath.Join(n.o.stateDir, "results")
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		id := strings.TrimSuffix(e.Name(), ".json")
		if !strings.HasSuffix(e.Name(), ".json") || safeID(id) == "" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		var res json.RawMessage = raw
		err = n.api.post(ctx, "jobs/"+id+"/results", res, nil)
		var he *controlplane.HTTPError
		switch {
		case err == nil:
			os.Remove(filepath.Join(dir, e.Name()))
			log.Printf("job %s: result uploaded", id)
		case errors.As(err, &he) && (he.Status == 404 || he.Status == 409 || he.Status == 400):
			// The server will never take it (unknown, already final, or
			// invalid): keep a copy under results/rejected for review.
			os.MkdirAll(filepath.Join(dir, "rejected"), 0o700)
			os.Rename(filepath.Join(dir, e.Name()), filepath.Join(dir, "rejected", e.Name()))
			log.Printf("job %s: result refused by the server: %v", id, err)
		default:
			log.Printf("job %s: result upload failed, will retry: %v", id, err)
		}
	}
}

// maxResultBytes keeps an upload under the server's 5 MiB limit (and the mTLS proxy's 6 MiB).
const maxResultBytes = 5 << 20

// fitResult drops banners, then hosts without findings, until the result
// fits; anything dropped makes the status partial.
func fitResult(r *netscan.Result) {
	size := func() int { b, _ := json.Marshal(r); return len(b) }
	if size() <= maxResultBytes {
		return
	}
	for i := range r.Hosts {
		for k := range r.Hosts[i].Ports {
			r.Hosts[i].Ports[k].Banner = ""
		}
	}
	for size() > maxResultBytes && len(r.Hosts) > 0 {
		r.Hosts = r.Hosts[:len(r.Hosts)*9/10]
		r.Status = "partial"
		r.Detail = "result truncated to fit the upload limit; the probe log on the scanner has every probe"
	}
	for size() > maxResultBytes && len(r.Findings) > 0 {
		r.Findings = r.Findings[:len(r.Findings)*9/10]
	}
}

func safeID(id string) string {
	if len(id) == 0 || len(id) > 64 {
		return ""
	}
	for _, c := range id {
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return ""
		}
	}
	return id
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func minDur(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
