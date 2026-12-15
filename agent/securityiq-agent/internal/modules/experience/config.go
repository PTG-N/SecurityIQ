package experience

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// Config is the `experience` policy section (docs/agent/CONTRACTS.md,
// docs/agent/EXPERIENCE.md section 3). Unknown keys refuse the section.
type Config struct {
	Enabled           *bool    `json:"enabled"`
	SampleInterval    string   `json:"sample_interval"`
	ReportInterval    string   `json:"report_interval"`
	ProbeInterval     string   `json:"probe_interval"`
	ProbeTimeout      string   `json:"probe_timeout"`
	CollectNetwork    *bool    `json:"collect_network"`
	CollectCrashes    *bool    `json:"collect_crashes"`
	CollectBoot       *bool    `json:"collect_boot"`
	AccessProxy       string   `json:"access_proxy"`
	CACertificatesPEM string   `json:"ca_certificates_pem"`
	Targets           []Target `json:"targets"`
}

// Target is one synthetic probe target. There is deliberately no header,
// body, cookie or credential field: a probe is a fixed GET or HEAD.
type Target struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	URL          string `json:"url"`
	Method       string `json:"method"`
	ViaAccess    bool   `json:"via_access"`
	ExpectStatus []int  `json:"expect_status"`
	SlowMs       int    `json:"slow_ms"`
	MaxBodyBytes *int   `json:"max_body_bytes"`
}

const (
	maxTargets      = 32
	maxCACerts      = 16
	maxCABytes      = 64 * 1024
	maxURLLen       = 2048
	maxExpect       = 16
	defaultSlowMs   = 1000
	defaultMaxBody  = 64 * 1024
	maxBodyLimit    = 1 << 20
	defaultProxy    = "127.0.0.1:3128"
	maxSectionBytes = 256 * 1024
)

var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// target is a validated Target.
type target struct {
	ID        string
	Name      string
	URL       *url.URL
	Method    string
	ViaAccess bool
	Expect    map[int]bool
	SlowMs    int
	MaxBody   int64
}

// Host is the target's host name (no port), the only part of the URL
// that is reported.
func (t target) Host() string { return t.URL.Hostname() }

// settings is a validated section.
type settings struct {
	enabled        bool
	sample         time.Duration
	report         time.Duration
	probe          time.Duration
	probeTimeout   time.Duration
	collectNetwork bool
	collectCrashes bool
	collectBoot    bool
	accessProxy    string
	caPEM          string
	extraRoots     []*x509.Certificate
	targets        []target
	// targetsKey identifies the target list, to run a round at once when
	// it changes.
	targetsKey string
}

func defaults() settings {
	return settings{
		sample: time.Minute, report: 5 * time.Minute, probe: 5 * time.Minute, probeTimeout: 10 * time.Second,
		collectNetwork: true, collectCrashes: true, collectBoot: true, accessProxy: defaultProxy,
	}
}

func boolOr(p *bool, d bool) bool {
	if p == nil {
		return d
	}
	return *p
}

func duration(name, v string, def, min, max time.Duration) (time.Duration, error) {
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s: %v", name, err)
	}
	if d < min || d > max {
		return 0, fmt.Errorf("%s %s out of range %s–%s", name, v, min, max)
	}
	return d, nil
}

func printable(s string) bool {
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// parseConfig validates a section. A missing or null section means
// disabled; any error refuses the whole section (the module keeps its
// previous settings).
func parseConfig(section json.RawMessage) (settings, error) {
	s := defaults()
	if len(bytes.TrimSpace(section)) == 0 || string(bytes.TrimSpace(section)) == "null" {
		return s, nil
	}
	if len(section) > maxSectionBytes {
		return settings{}, fmt.Errorf("experience policy: section larger than %d bytes", maxSectionBytes)
	}
	var c Config
	dec := json.NewDecoder(bytes.NewReader(section))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return settings{}, fmt.Errorf("experience policy: %w", err)
	}
	if dec.More() {
		return settings{}, errors.New("experience policy: trailing data after the section")
	}
	var err error
	s.enabled = boolOr(c.Enabled, false)
	if s.sample, err = duration("sample_interval", c.SampleInterval, time.Minute, 15*time.Second, 5*time.Minute); err != nil {
		return settings{}, fmt.Errorf("experience policy: %w", err)
	}
	if s.report, err = duration("report_interval", c.ReportInterval, 5*time.Minute, time.Minute, time.Hour); err != nil {
		return settings{}, fmt.Errorf("experience policy: %w", err)
	}
	if s.report < s.sample {
		return settings{}, fmt.Errorf("experience policy: report_interval %s is shorter than sample_interval %s", s.report, s.sample)
	}
	if s.probe, err = duration("probe_interval", c.ProbeInterval, 5*time.Minute, time.Minute, time.Hour); err != nil {
		return settings{}, fmt.Errorf("experience policy: %w", err)
	}
	if s.probeTimeout, err = duration("probe_timeout", c.ProbeTimeout, 10*time.Second, time.Second, 30*time.Second); err != nil {
		return settings{}, fmt.Errorf("experience policy: %w", err)
	}
	s.collectNetwork = boolOr(c.CollectNetwork, true)
	s.collectCrashes = boolOr(c.CollectCrashes, true)
	s.collectBoot = boolOr(c.CollectBoot, true)
	if c.AccessProxy != "" {
		if err := checkLoopback(c.AccessProxy); err != nil {
			return settings{}, fmt.Errorf("experience policy: access_proxy: %w", err)
		}
		s.accessProxy = c.AccessProxy
	}
	if c.CACertificatesPEM != "" {
		roots, err := parseCAs(c.CACertificatesPEM)
		if err != nil {
			return settings{}, fmt.Errorf("experience policy: ca_certificates_pem: %w", err)
		}
		s.extraRoots, s.caPEM = roots, c.CACertificatesPEM
	}
	if len(c.Targets) > maxTargets {
		return settings{}, fmt.Errorf("experience policy: %d targets, at most %d", len(c.Targets), maxTargets)
	}
	seen := map[string]bool{}
	var key strings.Builder
	for i, t := range c.Targets {
		v, err := parseTarget(t)
		if err != nil {
			return settings{}, fmt.Errorf("experience policy: targets[%d]: %w", i, err)
		}
		if seen[v.ID] {
			return settings{}, fmt.Errorf("experience policy: targets[%d]: duplicate id %q", i, v.ID)
		}
		seen[v.ID] = true
		s.targets = append(s.targets, v)
		fmt.Fprintf(&key, "%s|%s|%s|%t;", v.ID, v.Method, v.URL.String(), v.ViaAccess)
	}
	s.targetsKey = key.String() + "|" + s.caPEM + "|" + s.accessProxy
	return s, nil
}

func checkLoopback(hostport string) error {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("%q is not a loopback address", host)
	}
	if port == "" || port == "0" {
		return errors.New("a port is required")
	}
	return nil
}

func parseCAs(text string) ([]*x509.Certificate, error) {
	if len(text) > maxCABytes {
		return nil, fmt.Errorf("larger than %d bytes", maxCABytes)
	}
	rest := []byte(text)
	var out []*x509.Certificate
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("unexpected PEM block %q", b.Type)
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, err
		}
		if !c.IsCA {
			return nil, fmt.Errorf("certificate %q is not a CA certificate", c.Subject.CommonName)
		}
		out = append(out, c)
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("data that is not a PEM certificate")
	}
	if len(out) == 0 {
		return nil, errors.New("no certificate")
	}
	if len(out) > maxCACerts {
		return nil, fmt.Errorf("%d certificates, at most %d", len(out), maxCACerts)
	}
	return out, nil
}

// parseTargetURL enforces the probe URL rules (EXPERIENCE.md section 2).
func parseTargetURL(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, errors.New("url is required")
	}
	if len(raw) > maxURLLen {
		return nil, fmt.Errorf("url longer than %d characters", maxURLLen)
	}
	if strings.ContainsAny(raw, " \t\r\n\\") || !printable(raw) {
		return nil, errors.New("url has spaces, backslashes or control characters")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	switch {
	case u.Scheme != "https":
		return nil, errors.New("url must be https://")
	case u.Opaque != "":
		return nil, errors.New("url must be hierarchical")
	case u.User != nil:
		return nil, errors.New("url must not carry user information")
	case u.Fragment != "" || strings.Contains(raw, "#"):
		return nil, errors.New("url must not have a fragment")
	case u.Hostname() == "":
		return nil, errors.New("url has no host")
	}
	if p := u.Port(); p != "" {
		var n int
		if _, err := fmt.Sscanf(p, "%d", &n); err != nil || n < 1 || n > 65535 || fmt.Sprint(n) != p {
			return nil, fmt.Errorf("bad port %q", p)
		}
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return u, nil
}

func parseTarget(t Target) (target, error) {
	if !idRe.MatchString(t.ID) {
		return target{}, fmt.Errorf("id %q must match %s", t.ID, idRe)
	}
	if len(t.Name) > 128 || !printable(t.Name) {
		return target{}, errors.New("name must be at most 128 printable characters")
	}
	u, err := parseTargetURL(t.URL)
	if err != nil {
		return target{}, err
	}
	v := target{ID: t.ID, Name: t.Name, URL: u, Method: "GET", ViaAccess: t.ViaAccess, SlowMs: defaultSlowMs, MaxBody: defaultMaxBody}
	switch t.Method {
	case "", "GET":
	case "HEAD":
		v.Method = "HEAD"
	default:
		return target{}, fmt.Errorf("method %q: only GET and HEAD", t.Method)
	}
	if len(t.ExpectStatus) > maxExpect {
		return target{}, fmt.Errorf("expect_status: at most %d codes", maxExpect)
	}
	if len(t.ExpectStatus) > 0 {
		v.Expect = map[int]bool{}
		for _, c := range t.ExpectStatus {
			if c < 100 || c > 599 {
				return target{}, fmt.Errorf("expect_status %d out of range 100–599", c)
			}
			v.Expect[c] = true
		}
	}
	if t.SlowMs != 0 {
		if t.SlowMs < 50 || t.SlowMs > 60000 {
			return target{}, fmt.Errorf("slow_ms %d out of range 50–60000", t.SlowMs)
		}
		v.SlowMs = t.SlowMs
	}
	if t.MaxBodyBytes != nil {
		if *t.MaxBodyBytes < 0 || *t.MaxBodyBytes > maxBodyLimit {
			return target{}, fmt.Errorf("max_body_bytes %d out of range 0–%d", *t.MaxBodyBytes, maxBodyLimit)
		}
		v.MaxBody = int64(*t.MaxBodyBytes)
	}
	return v, nil
}

// expected reports whether status counts as success for t.
func (t target) expected(status int) bool {
	if len(t.Expect) > 0 {
		return t.Expect[status]
	}
	return status >= 200 && status <= 399
}
