package netscan

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/sigkey"
)

type fakeResolver map[string][]netip.Addr

func (f fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := f[host]; ok {
		return a, nil
	}
	return nil, fmt.Errorf("no such host")
}

// loopbackPlan verifies a real signed job for 127.0.0.1.
func loopbackPlan(t *testing.T, profile Profile, targets ...string) *Plan {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	j := Job{ID: "nsj-run", ScannerID: testScanner, TenantID: testTenant, Profile: profile, ApprovalRef: "approval:1",
		Targets: targets, ApprovedRanges: []string{"127.0.0.0/29"},
		Rate:     Rate{MaxProbesPerSecond: 2000, MaxProbesPerHostPerSecond: 100, MaxConcurrency: 32},
		TopPorts: 20, IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix(), NotBefore: now.Unix() - 1, NotAfter: now.Add(2 * time.Hour).Unix()}
	j.Signature = ed25519.Sign(priv, j.SigningBytes())
	v := &Verifier{ScannerID: testScanner, TenantID: testTenant, Key: sigkey.FromEd25519(pub),
		LocalAllow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}
	plan, err := v.Verify(j)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

// portMap dials the test servers for the well-known ports and answers
// every other port with a reset, recording every address dialled.
type portMap struct {
	mu     sync.Mutex
	ports  map[int]int
	dialed []string
}

func (m *portMap) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, ps, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(ps)
	m.mu.Lock()
	m.dialed = append(m.dialed, addr)
	real, ok := m.ports[port]
	m.mu.Unlock()
	if !ok || host != "127.0.0.1" {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	}
	var d net.Dialer
	return d.DialContext(ctx, network, net.JoinHostPort(host, strconv.Itoa(real)))
}

func TestRunStandardProfileEndToEnd(t *testing.T) {
	m := &portMap{ports: map[int]int{
		443: weakTLSServer(t, false),
		22:  serve(t, func(c net.Conn) { io.WriteString(c, "SSH-2.0-OpenSSH_8.9p1\r\n") }),
		80:  httpServer(t),
		445: fakeSMB(t, true, false),
		6379: serve(t, func(c net.Conn) {
			bufio.NewReader(c).ReadString('\n')
			c.Write([]byte("$30\r\nredis_version:6.0.9\r\nx:y\r\n\r\n"))
		}),
	}}
	dir := t.TempDir()
	logPath := filepath.Join(dir, "nsj-run.jsonl")
	plan := loopbackPlan(t, ProfileStandard, "127.0.0.1", "outside.example", "inside.example")
	res, err := Run(context.Background(), plan, RunOptions{
		ProbeLogPath: logPath, dial: m.dial, noICMP: true,
		Resolver: fakeResolver{"outside.example": {netip.MustParseAddr("192.0.2.7")}, "inside.example": {netip.MustParseAddr("127.0.0.1")}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "completed" || len(res.Hosts) != 1 {
		t.Fatalf("status %s hosts %+v detail %s", res.Status, res.Hosts, res.Detail)
	}
	requireFindings(t, res.Findings, "tls.self_signed", "tls.legacy_protocol", "tls.weak_cipher", "http.security_headers",
		"http.default_page", "http.exposed_git", "smb.v1_enabled", "redis.no_auth")
	ports := map[int]PortResult{}
	for _, p := range res.Hosts[0].Ports {
		ports[p.Port] = p
	}
	if ports[22].CPE != "cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*" || !ports[443].TLS || ports[6379].Service != "redis" {
		t.Errorf("ports %+v", ports)
	}
	if len(res.Refused) != 1 || !strings.Contains(res.Refused[0], "192.0.2.7") {
		t.Errorf("refused %v", res.Refused)
	}
	for _, a := range m.dialed {
		if !strings.HasPrefix(a, "127.0.0.1:") {
			t.Fatalf("dialled outside the scope: %s", a)
		}
	}
	// The probe log: 0600, one JSON line per probe, digest as reported.
	st, err := os.Stat(logPath)
	if err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o600) { // no Unix mode bits on Windows
		t.Fatalf("probe log %v %v", st, err)
	}
	raw, _ := os.ReadFile(logPath)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != res.Probes.Count || res.Probes.Count < len(m.dialed) {
		t.Fatalf("log lines %d, count %d, dials %d", len(lines), res.Probes.Count, len(m.dialed))
	}
	var rec ProbeRecord
	if err := json.Unmarshal([]byte(lines[0]), &rec); err != nil || rec.Job != "nsj-run" {
		t.Fatalf("first record %q", lines[0])
	}
}

func TestRunDiscoveryProfileSendsNoPayload(t *testing.T) {
	var mu sync.Mutex
	got := 0
	m := &portMap{ports: map[int]int{
		80: serve(t, func(c net.Conn) {
			b := make([]byte, 1)
			c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			if n, _ := c.Read(b); n > 0 {
				mu.Lock()
				got++
				mu.Unlock()
			}
		}),
	}}
	plan := loopbackPlan(t, ProfileDiscovery, "127.0.0.1")
	res, err := Run(context.Background(), plan, RunOptions{dial: m.dial, noICMP: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hosts) != 1 || len(res.Findings) != 0 || res.Hosts[0].Method != "tcp-open" {
		t.Fatalf("%+v", res)
	}
	time.Sleep(300 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if got != 0 {
		t.Fatal("discovery sent application bytes")
	}
}

func TestRunStopsAtWindowEnd(t *testing.T) {
	m := &portMap{ports: map[int]int{}}
	plan := loopbackPlan(t, ProfileDiscovery, "127.0.0.0/29")
	plan.NotAfter = time.Now().Add(-time.Second)
	res, err := Run(context.Background(), plan, RunOptions{dial: m.dial, noICMP: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "partial" || len(m.dialed) != 0 {
		t.Fatalf("status %s, dials %v", res.Status, m.dialed)
	}
}

func TestExpandSkipsNetworkAndBroadcast(t *testing.T) {
	plan := loopbackPlan(t, ProfileDiscovery, "127.0.0.0/29")
	hosts, refused := plan.Expand(context.Background(), fakeResolver{})
	if len(hosts) != 6 || len(refused) != 0 || hosts[0].Addr.String() != "127.0.0.1" || hosts[5].Addr.String() != "127.0.0.6" {
		t.Fatalf("%v %v", hosts, refused)
	}
}

func TestParsePrefixRefusals(t *testing.T) {
	for _, bad := range []string{"0.0.0.0/0", "10.0.0.0/7", "224.0.0.1", "::/0", "2001:db8::/64", "fe80::1%eth0", "255.255.255.255", "x"} {
		if _, err := ParsePrefix(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if p, err := ParsePrefix("10.1.2.3/24"); err != nil || p.String() != "10.1.2.0/24" {
		t.Fatalf("%v %v", p, err)
	}
	if p, err := ParsePrefix("::ffff:10.1.2.3"); err != nil || p.String() != "10.1.2.3/32" {
		t.Fatalf("mapped: %v %v", p, err)
	}
	if _, err := ParseAllowList(""); err == nil {
		t.Fatal("empty allow list accepted")
	}
}

// The control plane caps top_ports at the same number (wire/scan-job.ts
// LIMITS.maxTopPorts); the list has no duplicates.
func TestTopPortsList(t *testing.T) {
	if len(TopPorts) != 128 {
		t.Fatalf("len(TopPorts) = %d; update LIMITS.maxTopPorts in the control plane too", len(TopPorts))
	}
	seen := map[int]bool{}
	for _, p := range TopPorts {
		if seen[p] {
			t.Fatalf("duplicate port %d", p)
		}
		seen[p] = true
	}
}
