//go:build windows

package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/securityiq/agent/internal/sensors/etw/wfp"
)

func init() { platformEnforcer = newWFPEnforcer }

const wfpKeysFile = "wfp-filters.json"

type wfpEnforcer struct {
	dir  string
	open func() (wfpEngine, error)
	mu   sync.Mutex
}

func newWFPEnforcer(stateDir string) (enforcer, error) {
	if openWFP == nil {
		return nil, errors.New("WFP enforcement needs a 64-bit agent")
	}
	return &wfpEnforcer{dir: stateDir, open: openWFP}, nil
}

func (e *wfpEnforcer) Method() string { return "wfp" }

func (e *wfpEnforcer) keys() []wfp.GUID {
	b, err := os.ReadFile(filepath.Join(e.dir, wfpKeysFile))
	if err != nil {
		return nil
	}
	var ss []string
	if json.Unmarshal(b, &ss) != nil {
		return nil
	}
	var out []wfp.GUID
	for _, s := range ss {
		if g, err := wfp.ParseGUID(s); err == nil {
			out = append(out, g)
		}
	}
	return out
}

func (e *wfpEnforcer) saveKeys(keys []wfp.GUID) error {
	ss := make([]string, len(keys))
	for i, k := range keys {
		ss[i] = k.String()
	}
	b, _ := json.Marshal(ss)
	return writeFile0600(filepath.Join(e.dir, wfpKeysFile), b)
}

func (e *wfpEnforcer) Apply(_ context.Context, in applyInput) ([]skipped, error) {
	plan, err := wfpPlan(in.P, in.Rules, in.CP)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	eng, err := e.open()
	if err != nil {
		return nil, err
	}
	defer eng.Close()
	keys, skip, err := wfpApply(eng, plan, e.keys())
	if err != nil {
		return nil, err
	}
	return skip, e.saveKeys(keys)
}

func (e *wfpEnforcer) Remove(context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	eng, err := e.open()
	if err != nil {
		return err
	}
	defer eng.Close()
	if err := wfpRemove(eng, e.keys()); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(e.dir, wfpKeysFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (e *wfpEnforcer) Drift(context.Context) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	keys := e.keys()
	if len(keys) == 0 {
		return "", nil
	}
	eng, err := e.open()
	if err != nil {
		return "", err
	}
	defer eng.Close()
	return wfpDrift(eng, keys)
}
