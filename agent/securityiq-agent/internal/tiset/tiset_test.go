package tiset

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

func hdr(v string) Header {
	return Header{Version: v, IssuedAt: "2026-12-18T10:00:00Z", Layers: Layers{
		Hash: Layer{ModeBlock, 90}, Domain: Layer{ModeAudit, 70}, IP: Layer{ModeAudit, 70}}}
}

var evil = sha256.Sum256([]byte("evil"))
var good = sha256.Sum256([]byte("good"))

func sample(v string) []byte {
	m := md5.Sum([]byte("old"))
	return Encode(hdr(v), []Entry{
		{"sha256", hex.EncodeToString(evil[:]), 95},
		{"sha256", hex.EncodeToString(good[:]), 99},
		{"md5", hex.EncodeToString(m[:]), 80},
		{"domain", "bad.example", 75},
		{"domain", "evil.test", 60},
		{"ip", "203.0.113.7", 90},
		{"ip", "198.51.100.0/24", 95},
		{"ip", "2001:db8::/32", 80},
		{"allow-sha256", hex.EncodeToString(good[:]), 0},
		{"allow-domain", "ok.bad.example", 0},
		{"allow-ip", "198.51.100.9", 0},
	})
}

func TestParseAndLookup(t *testing.T) {
	s, err := Parse(sample("1.5"), "1.5")
	if err != nil {
		t.Fatal(err)
	}
	if s.Version() != "1.5" || s.Layers.Hash.Mode != ModeBlock || s.Count("sha256") != 2 || s.Count("ip") != 3 {
		t.Fatalf("parsed %+v", s.Header)
	}
	if a, h := s.LookupHash(HashDigests{SHA256: evil}); a || h == nil || h.Score != 95 || h.Type != "sha256" {
		t.Fatalf("evil: %v %+v", a, h)
	}
	if a, h := s.LookupHash(HashDigests{SHA256: good}); !a || h != nil {
		t.Fatalf("allow must win: %v %+v", a, h)
	}
	m := md5.Sum([]byte("old"))
	if _, h := s.LookupHash(HashDigests{SHA256: sha256.Sum256([]byte("old")), MD5: m}); h != nil {
		t.Fatal("md5 matched without HasMD5")
	}
	if _, h := s.LookupHash(HashDigests{SHA256: sha256.Sum256([]byte("old")), MD5: m, HasMD5: true}); h == nil || h.Type != "md5" {
		t.Fatal("md5 not matched")
	}
	if !s.HasMD5() || s.HasSHA1() {
		t.Fatal("digest needs")
	}
	if _, h := s.LookupDomain("WWW.Bad.Example."); h == nil || h.Value != "bad.example" || h.Score != 75 {
		t.Fatalf("subdomain: %+v", h)
	}
	if a, h := s.LookupDomain("x.ok.bad.example"); !a || h != nil {
		t.Fatal("allow-domain must cover subdomains and win")
	}
	if _, h := s.LookupDomain("notbad.example"); h != nil {
		t.Fatal("label boundary")
	}
	if _, h := s.LookupIP(netip.MustParseAddr("203.0.113.7")); h == nil || h.Value != "203.0.113.7" {
		t.Fatalf("ip: %+v", h)
	}
	if _, h := s.LookupIP(netip.MustParseAddr("::ffff:198.51.100.20")); h == nil || h.Value != "198.51.100.0/24" || h.Score != 95 {
		t.Fatalf("mapped ip in block: %+v", h)
	}
	if a, _ := s.LookupIP(netip.MustParseAddr("198.51.100.9")); !a {
		t.Fatal("allow-ip")
	}
	if _, h := s.LookupIP(netip.MustParseAddr("2001:db8:1::5")); h == nil {
		t.Fatal("v6 block")
	}
	if _, h := s.LookupIP(netip.MustParseAddr("203.0.113.8")); h != nil {
		t.Fatal("neighbour matched")
	}
	pf, dropped := s.IPPrefixes(85, 100)
	if len(pf) != 1 || pf[0].String() != "203.0.113.7/32" || dropped != 1 {
		t.Fatalf("IPPrefixes(85) = %v dropped %d (the /24 overlaps an allow entry)", pf, dropped)
	}
	if !strings.Contains(s.Summary(), "indicators:1.5") {
		t.Fatal(s.Summary())
	}
}

func TestParseRefuses(t *testing.T) {
	good := string(sample("1"))
	cases := map[string]string{
		"format":       strings.Replace(good, Format, "securityiq.indicator-set/v2", 1),
		"version":      good,
		"unknown key":  strings.Replace(good, `"version"`, `"extra":1,"version"`, 1),
		"mode":         strings.Replace(good, `"block"`, `"kill"`, 1),
		"count":        good + "domain more.example 50\n",
		"bad hash":     strings.Replace(good, "sha256 ", "sha256 Z", 1),
		"wide v4":      strings.Replace(good, "198.51.100.0/24", "10.0.0.0/7", 1),
		"host bits":    strings.Replace(good, "198.51.100.0/24", "198.51.100.1/24", 1),
		"score":        strings.Replace(good, "bad.example 75", "bad.example 101", 1),
		"unknown type": strings.Replace(good, "domain evil.test 60", "url evil.test 60", 1),
		"upper domain": strings.Replace(good, "evil.test", "EVIL.test", 1),
		"extra field":  strings.Replace(good, "evil.test 60", "evil.test 60 x", 1),
	}
	for name, body := range cases {
		v := "1"
		if name == "version" {
			v = "2"
		}
		if _, err := Parse([]byte(body), v); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCaps(t *testing.T) {
	var es []Entry
	for i := 0; i < MaxAllow+1; i++ {
		es = append(es, Entry{Type: "allow-domain", Value: fmt.Sprintf("d%d.example", i)})
	}
	if _, err := Parse(Encode(hdr("1"), es), "1"); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("allow cap: %v", err)
	}
}

func TestCacheSharesAndKeepsLastGood(t *testing.T) {
	rt := &moduletest.Runtime{Artefacts: map[string]moduletest.Artefact{}}
	c := &Cache{}
	if s, err := c.Load(rt); s != nil || err != nil {
		t.Fatalf("no artefact: %v %v", s, err)
	}
	rt.Artefacts[module.ArtefactIndicatorSet] = moduletest.Artefact{Data: sample("1.1"), Version: "1.1"}
	a, err := c.Load(rt)
	if err != nil || a == nil {
		t.Fatal(err)
	}
	b, _ := c.Load(rt)
	if a != b {
		t.Fatal("same version must return the same parsed set")
	}
	rt.Artefacts[module.ArtefactIndicatorSet] = moduletest.Artefact{Data: []byte("junk"), Version: "1.2"}
	s, err := c.Load(rt)
	if err == nil || s != a {
		t.Fatalf("bad set must fail and keep the last good: %v", err)
	}
	rt.Artefacts[module.ArtefactIndicatorSet] = moduletest.Artefact{Err: errors.New("signature does not verify"), Version: "1.3"}
	if s, err := c.Load(rt); err == nil || s != a {
		t.Fatal("unverified set must fail closed")
	}
}

// TestMemoryAtServerDefaults measures the parsed size at the server's default
// caps (200,000 SHA-256, 100,000 domains, 50,000 IPs): it must stay well
// inside the agent's 150 MB budget.
func TestMemoryAtServerDefaults(t *testing.T) {
	if testing.Short() {
		t.Skip("large")
	}
	var es []Entry
	for i := 0; i < 200_000; i++ {
		h := sha256.Sum256([]byte(fmt.Sprint(i)))
		es = append(es, Entry{"sha256", hex.EncodeToString(h[:]), 90})
	}
	for i := 0; i < 100_000; i++ {
		es = append(es, Entry{"domain", fmt.Sprintf("host%d.malicious-example.test", i), 70})
	}
	for i := 0; i < 50_000; i++ {
		es = append(es, Entry{"ip", fmt.Sprintf("10.%d.%d.%d", i/65536, (i/256)%256, i%256), 70})
	}
	data := Encode(hdr("9"), es)
	size := len(data)
	es = nil
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	s, err := Parse(data, "9")
	if err != nil {
		t.Fatal(err)
	}
	data = nil
	runtime.GC()
	runtime.ReadMemStats(&after)
	// before still held data; after does not.
	mb := float64(int64(after.HeapAlloc)-int64(before.HeapAlloc)+int64(size)) / (1 << 20)
	t.Logf("parsed set at server default caps: %.1f MB retained", mb)
	if mb > 30 {
		t.Fatalf("set uses %.1f MB", mb)
	}
	if _, h := s.LookupDomain("host99.malicious-example.test"); h == nil {
		t.Fatal("lookup")
	}
	runtime.KeepAlive(s)
}

// The server's encoder (services/security-api/src/modules/threat-intel/
// device-set.ts) writes exactly testdata/golden.set (ti.spec.ts checks it);
// the agent must parse it with the same meaning.
func TestGoldenFromServer(t *testing.T) {
	data, err := os.ReadFile("testdata/golden.set")
	if err != nil {
		t.Fatal(err)
	}
	s, err := Parse(data, "1.1766052800000")
	if err != nil {
		t.Fatal(err)
	}
	a := strings.Repeat("a", 64)
	var sum [32]byte
	b, _ := hex.DecodeString(a)
	copy(sum[:], b)
	if _, h := s.LookupHash(HashDigests{SHA256: sum}); h == nil || h.Score != 95 {
		t.Fatalf("sha256: %+v", h)
	}
	if allowed, _ := s.LookupDomain("x.ok.evil.example"); !allowed {
		t.Fatal("allow-domain")
	}
	if _, h := s.LookupIP(netip.MustParseAddr("198.51.100.20")); h == nil || h.Score != 95 {
		t.Fatal("cidr")
	}
	if s.Layers.Hash.Mode != ModeBlock || s.Layers.IP.MinConfidence != 70 || s.Count("md5") != 1 {
		t.Fatalf("header %+v", s.Header)
	}
}
