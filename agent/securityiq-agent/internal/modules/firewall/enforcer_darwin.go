//go:build darwin

package firewall

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/securityiq/agent/internal/sensors/esf"
)

func init() { platformEnforcer = newPfEnforcer }

const (
	pfAnchorFile = "pf-firewall.conf"
	pfTokenFile  = "pf-firewall.token"
)

type pfEnforcer struct {
	dir string
	run func(ctx context.Context, args ...string) (string, error)
	mu  sync.Mutex
	fp  string
}

func newPfEnforcer(stateDir string) (enforcer, error) {
	return &pfEnforcer{dir: stateDir, run: esf.RunPfctl}, nil
}

func (e *pfEnforcer) Method() string { return "pf" }

func (e *pfEnforcer) path(n string) string { return filepath.Join(e.dir, n) }

func (e *pfEnforcer) token() string {
	b, err := os.ReadFile(e.path(pfTokenFile))
	if err != nil {
		return ""
	}
	t := strings.TrimSpace(string(b))
	for _, c := range t {
		if c < '0' || c > '9' {
			return ""
		}
	}
	return t
}

func pfFingerprint(rules string) string {
	norm := strings.Join(strings.Fields(rules), " ")
	s := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(s[:])
}

func (e *pfEnforcer) Apply(ctx context.Context, in applyInput) ([]skipped, error) {
	rules, err := pfRules(in.P, in.Rules, in.CP)
	if err != nil {
		return nil, err
	}
	main, err := e.run(ctx, "-s", "rules")
	if err != nil {
		return nil, fmt.Errorf("read pf main ruleset: %w", err)
	}
	if !esf.AnchorEvaluated(main) {
		return nil, errors.New(`refused: the pf main ruleset has no anchor "com.apple/*"; the firewall anchor would have no effect`)
	}
	file := e.path(pfAnchorFile)
	if err := writeFile0600(file, []byte(rules)); err != nil {
		return nil, fmt.Errorf("write pf anchor: %w", err)
	}
	if _, err := e.run(ctx, "-n", "-a", PfAnchor, "-f", file); err != nil {
		return nil, fmt.Errorf("validate pf anchor: %w", err)
	}
	if _, err := e.run(ctx, "-a", PfAnchor, "-f", file); err != nil {
		return nil, fmt.Errorf("load pf anchor: %w", err)
	}
	old := e.token()
	out, err := e.run(ctx, "-E")
	tok := ""
	if err == nil {
		tok, err = esf.ParseEnableToken(out)
	}
	if err != nil {
		return nil, fmt.Errorf("enable pf: %w", err)
	}
	if err := writeFile0600(e.path(pfTokenFile), []byte(tok+"\n")); err != nil {
		return nil, fmt.Errorf("applied, but the pf token could not be saved: %w", err)
	}
	if old != "" && old != tok {
		_, _ = e.run(ctx, "-X", old)
	}
	shown, _ := e.run(ctx, "-a", PfAnchor, "-s", "rules")
	e.mu.Lock()
	e.fp = pfFingerprint(shown)
	e.mu.Unlock()
	return nil, nil
}

func (e *pfEnforcer) Remove(ctx context.Context) error {
	e.mu.Lock()
	e.fp = ""
	e.mu.Unlock()
	if _, err := e.run(ctx, "-a", PfAnchor, "-F", "rules"); err != nil {
		if e.token() == "" {
			return nil
		}
		return fmt.Errorf("flush pf anchor: %w", err)
	}
	if tok := e.token(); tok != "" {
		_, _ = e.run(ctx, "-X", tok)
	}
	for _, n := range []string{pfTokenFile, pfAnchorFile} {
		if err := os.Remove(e.path(n)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (e *pfEnforcer) Drift(ctx context.Context) (string, error) {
	info, err := e.run(ctx, "-s", "info")
	if err != nil {
		return "", err
	}
	if !strings.Contains(info, "Status: Enabled") {
		return "pf disabled", nil
	}
	shown, err := e.run(ctx, "-a", PfAnchor, "-s", "rules")
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(shown) == "" {
		return "pf anchor " + PfAnchor + " flushed", nil
	}
	e.mu.Lock()
	want := e.fp
	e.mu.Unlock()
	if want != "" && pfFingerprint(shown) != want {
		return "pf anchor " + PfAnchor + " edited outside SecurityIQ", nil
	}
	return "", nil
}
