package assist

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

// Config is the `assist` policy section (docs/agent/CONTRACTS.md). Unknown
// keys are refused: there is deliberately no key for remote control.
type Config struct {
	Enabled               bool    `json:"enabled"`
	Relays                []Relay `json:"relays"`
	MaxFPS                int     `json:"max_fps"`
	ConsentTimeoutSeconds int     `json:"consent_timeout_seconds"`
	MaxSessionMinutes     int     `json:"max_session_minutes"`
}

// Relay is one access gateway running the assist relay.
type Relay struct {
	ID             string `json:"id"`
	Address        string `json:"address"`
	ServerName     string `json:"server_name"`
	CertificatePEM string `json:"certificate_pem"`
}

const (
	defaultFPS            = 2
	maxFPS                = 5
	defaultConsentSeconds = 60
	minConsentSeconds     = 15
	maxConsentSeconds     = 300
	defaultMaxMinutes     = 60
	maxMaxMinutes         = 240
	maxRelays             = 8
)

var relayIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

func clamp(v, lo, hi, def int) int {
	if v == 0 {
		return def
	}
	return max(lo, min(hi, v))
}

// parseConfig parses and checks a section; nil or "null" is the default
// (disabled).
func parseConfig(raw []byte) (*Config, error) {
	c := &Config{}
	if t := bytes.TrimSpace(raw); len(t) > 0 && !bytes.Equal(t, []byte("null")) {
		dec := json.NewDecoder(bytes.NewReader(t))
		dec.DisallowUnknownFields()
		if err := dec.Decode(c); err != nil {
			return nil, fmt.Errorf("assist: %w", err)
		}
		if dec.More() {
			return nil, errors.New("assist: trailing data")
		}
	}
	if len(c.Relays) > maxRelays {
		return nil, fmt.Errorf("assist: at most %d relays", maxRelays)
	}
	seen := map[string]bool{}
	for i, r := range c.Relays {
		if err := r.check(); err != nil {
			return nil, fmt.Errorf("assist: relays[%d]: %w", i, err)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("assist: relay %q twice", r.ID)
		}
		seen[r.ID] = true
	}
	if c.MaxFPS < 0 || c.ConsentTimeoutSeconds < 0 || c.MaxSessionMinutes < 0 {
		return nil, errors.New("assist: negative limits")
	}
	c.MaxFPS = clamp(c.MaxFPS, 1, maxFPS, defaultFPS)
	c.ConsentTimeoutSeconds = clamp(c.ConsentTimeoutSeconds, minConsentSeconds, maxConsentSeconds, defaultConsentSeconds)
	c.MaxSessionMinutes = clamp(c.MaxSessionMinutes, 1, maxMaxMinutes, defaultMaxMinutes)
	return c, nil
}

func (r Relay) check() error {
	if !relayIDRe.MatchString(r.ID) {
		return errors.New("id must be a catalogue id")
	}
	host, port, err := net.SplitHostPort(r.Address)
	if err != nil || host == "" {
		return errors.New("address must be host:port")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return errors.New("address has a bad port")
	}
	if r.ServerName == "" || len(r.ServerName) > 253 || strings.ContainsAny(r.ServerName, " /\\\x00") {
		return errors.New("server_name must be a DNS name or IP address")
	}
	if _, err := relayCert(r.CertificatePEM); err != nil {
		return err
	}
	return nil
}

func relayCert(p string) (*x509.Certificate, error) {
	blk, _ := pem.Decode([]byte(p))
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, errors.New("certificate_pem must be one PEM certificate")
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("certificate_pem: %w", err)
	}
	return c, nil
}

func (c *Config) relay(id string) (Relay, bool) {
	for _, r := range c.Relays {
		if r.ID == id {
			return r, true
		}
	}
	return Relay{}, false
}
