package netscan

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"math/big"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/sigkey"
)

const (
	testScanner = "DEV-0123456789ABCDEF"
	testTenant  = "11111111-2222-4333-8444-555555555555"
)

// goldenJob is the vector in docs/agent/WIRE.md "Scan job signature" and in
// the control plane's wire/scan-job.ts.
func goldenJob() Job {
	return Job{
		ID: "nsj-0001", ScannerID: testScanner, TenantID: testTenant, Profile: ProfileStandard,
		ApprovalRef: "approval:9f1c", Targets: []string{"10.20.0.0/28", "10.20.0.17"},
		ApprovedRanges: []string{"10.20.0.0/24"},
		Rate:           Rate{MaxProbesPerSecond: 200, MaxProbesPerHostPerSecond: 20, MaxConcurrency: 64},
		TopPorts:       100, AllowAnonymousFTP: false,
		IssuedAt: 1765195200, ExpiresAt: 1765198800, NotBefore: 1765195200, NotAfter: 1765209600,
	}
}

const goldenJobBytes = "22:securityiq-scan-job-v1\n8:nsj-0001\n20:DEV-0123456789ABCDEF\n36:11111111-2222-4333-8444-555555555555\n" +
	"8:standard\n13:approval:9f1c\n10:1765195200\n10:1765198800\n10:1765195200\n10:1765209600\n" +
	"3:200\n2:20\n2:64\n3:100\n5:false\n1:1\n12:10.20.0.0/24\n1:2\n12:10.20.0.0/28\n10:10.20.0.17\n"

// goldenSeed is the Ed25519 seed of the golden signature (32 x 0x07, as the
// key-rotation vector in WIRE.md).
func goldenKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed([]byte(strings.Repeat("\x07", 32)))
}

func TestScanJobSigningBytesGolden(t *testing.T) {
	j := goldenJob()
	if got := string(j.SigningBytes()); got != goldenJobBytes {
		t.Fatalf("signing bytes changed:\n got %q\nwant %q", got, goldenJobBytes)
	}
	// List order does not change the bytes.
	j.Targets = []string{"10.20.0.17", "10.20.0.0/28"}
	if string(j.SigningBytes()) != goldenJobBytes {
		t.Fatal("target order changed the signing bytes")
	}
	// The Ed25519 signature is deterministic; pin it so the server's vector
	// can be checked against it (WIRE.md).
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(goldenKey(), []byte(goldenJobBytes)))
	if sig != goldenSignatureB64 {
		t.Fatalf("golden signature changed: %s", sig)
	}
}

// goldenSignatureB64 is ed25519.Sign(seed 32 x 0x07, goldenJobBytes).
const goldenSignatureB64 = "KbBz8ghSs55BKeSt3t+8gwwmMlV7qNAPe9bYEiqvuthEVAYdWAxYOfVaIub+UkJYYZsVj2ysj+A5YArBo0j1Bw=="

type harness struct {
	priv ed25519.PrivateKey
	v    *Verifier
	now  time.Time
	seen map[string]bool
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	h := &harness{priv: priv, now: time.Unix(1765196000, 0), seen: map[string]bool{}}
	h.v = &Verifier{
		ScannerID: testScanner, TenantID: testTenant, Key: sigkey.FromEd25519(pub),
		LocalAllow: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")},
		Now:        func() time.Time { return h.now },
		Seen:       func(id string) bool { return h.seen[id] },
	}
	return h
}

func (h *harness) sign(j Job) Job {
	j.Signature = ed25519.Sign(h.priv, j.SigningBytes())
	return j
}

func TestVerifyAcceptsAGoodJob(t *testing.T) {
	h := newHarness(t)
	plan, err := h.v.Verify(h.sign(goldenJob()))
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Targets) != 2 || !plan.Scope.Contains(netip.MustParseAddr("10.20.0.5")) || plan.Scope.Contains(netip.MustParseAddr("10.21.0.5")) {
		t.Fatalf("plan: %+v", plan)
	}
}

func TestVerifyRefuses(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(j *Job)
		resign bool
		want   string
	}{
		{"tampered target after signing", func(j *Job) { j.Targets = []string{"10.20.0.0/24"} }, false, "bad signature"},
		{"tampered profile after signing", func(j *Job) { j.Profile = ProfileDiscovery }, false, "bad signature"},
		{"other scanner", func(j *Job) { j.ScannerID = "DEV-FFFFFFFFFFFFFFFF" }, true, "for scanner"},
		{"other tenant", func(j *Job) { j.TenantID = "x" }, true, "another tenant"},
		{"unknown profile", func(j *Job) { j.Profile = "full-and-deep" }, true, "unknown profile"},
		{"no approval", func(j *Job) { j.ApprovalRef = "" }, true, "approval"},
		{"expired", func(j *Job) { j.ExpiresAt = 1765195900 }, true, "expired"},
		{"window not open", func(j *Job) { j.NotBefore = 1765200000; j.ExpiresAt = 1765203600 }, true, "window opens"},
		{"window too long", func(j *Job) { j.NotAfter = j.NotBefore + 25*3600 }, true, "window is longer"},
		{"expiry after window", func(j *Job) { j.ExpiresAt = j.NotAfter + 1 }, true, "after the end of the window"},
		{"issued in the future", func(j *Job) { j.IssuedAt = 1765199000; j.ExpiresAt = 1765200000 }, true, "future"},
		{"global rate too high", func(j *Job) { j.Rate.MaxProbesPerSecond = MaxProbesPerSecond + 1 }, true, "max_probes_per_second"},
		{"host rate above global", func(j *Job) { j.Rate.MaxProbesPerSecond = 10; j.Rate.MaxProbesPerHostPerSecond = 20 }, true, "per-host"},
		{"no concurrency", func(j *Job) { j.Rate.MaxConcurrency = 0 }, true, "max_concurrency"},
		{"top ports", func(j *Job) { j.TopPorts = 0 }, true, "top_ports"},
		{"anonymous ftp outside standard", func(j *Job) { j.Profile = ProfileTLSOnly; j.AllowAnonymousFTP = true }, true, "anonymous FTP"},
		{"target outside approved ranges", func(j *Job) { j.Targets = []string{"10.21.0.1"} }, true, "outside the approved scope"},
		{"range wider than target scope", func(j *Job) { j.Targets = []string{"10.20.0.0/23"} }, true, "outside the approved scope"},
		{"approved range outside local allow", func(j *Job) { j.ApprovedRanges = []string{"192.168.0.0/24"}; j.Targets = []string{"192.168.0.1"} }, true, "--allow"},
		{"everything", func(j *Job) { j.ApprovedRanges = []string{"0.0.0.0/0"} }, true, "every address"},
		{"malformed target", func(j *Job) { j.Targets = []string{"10.20.0.1; rm -rf /"} }, true, "not a CIDR"},
		{"malformed name", func(j *Job) { j.Targets = []string{"host;id"} }, true, "neither"},
		{"too many hosts", func(j *Job) {
			j.ApprovedRanges = []string{"10.20.0.0/16"}
			j.Targets = []string{"10.20.0.0/16", "10.20.0.1"}
		}, true, "more than"},
		{"bad id", func(j *Job) { j.ID = "../x" }, true, "job id"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			j := h.sign(goldenJob())
			c.mutate(&j)
			if c.resign {
				j = h.sign(j)
			}
			_, err := h.v.Verify(j)
			if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want refusal containing %q", err, c.want)
			}
		})
	}
}

func TestVerifyFailsClosed(t *testing.T) {
	h := newHarness(t)
	j := h.sign(goldenJob())
	for name, mutate := range map[string]func(v *Verifier){
		"no key":         func(v *Verifier) { v.Key = nil },
		"empty key":      func(v *Verifier) { v.Key = sigkey.PublicKey{} },
		"no local allow": func(v *Verifier) { v.LocalAllow = nil },
		"no scanner id":  func(v *Verifier) { v.ScannerID = "" },
	} {
		v := *h.v
		mutate(&v)
		if _, err := v.Verify(j); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	unsigned := goldenJob()
	if _, err := h.v.Verify(unsigned); !errors.Is(err, ErrRefused) {
		t.Fatal("unsigned job accepted")
	}
}

func TestVerifyRefusesReplay(t *testing.T) {
	h := newHarness(t)
	j := h.sign(goldenJob())
	h.seen[j.ID] = true
	if _, err := h.v.Verify(j); err == nil || !strings.Contains(err.Error(), "already ran") {
		t.Fatalf("replay: %v", err)
	}
}

// ES256 (Key Vault) signatures in r||s form verify; a high-S twin too.
func TestVerifyES256(t *testing.T) {
	h := newHarness(t)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	pk, err := sigkey.Parse(der)
	if err != nil {
		t.Fatal(err)
	}
	h.v.Key = pk
	j := goldenJob()
	digest := sha256.Sum256(j.SigningBytes())
	r, s, _ := ecdsa.Sign(rand.Reader, k, digest[:])
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	j.Signature = sig
	if _, err := h.v.Verify(j); err != nil {
		t.Fatal(err)
	}
	high := new(big.Int).Sub(elliptic.P256().Params().N, s)
	high.FillBytes(sig[32:])
	j.Signature = sig
	if _, err := h.v.Verify(j); err != nil {
		t.Fatalf("high S: %v", err)
	}
}
