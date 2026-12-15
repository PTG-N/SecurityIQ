//go:build linux

package firewall

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	lx "github.com/securityiq/agent/internal/sensors/linux"
)

func init() { platformEnforcer = newNftEnforcer }

// nftOverride replaces the nft binary in tests (absolute path).
var nftOverride string

type nftEnforcer struct {
	dir string
	mu  sync.Mutex
	fp  string // fingerprint of the table right after the last apply
}

func newNftEnforcer(stateDir string) (enforcer, error) {
	return &nftEnforcer{dir: stateDir}, nil
}

func (e *nftEnforcer) Method() string { return "nft" }

func nftBin() (string, error) {
	if nftOverride != "" {
		if !strings.HasPrefix(nftOverride, "/") {
			return "", errors.New("nft path must be absolute")
		}
		return nftOverride, nil
	}
	return lx.FindNFT()
}

// runNFT runs nft with a fixed argument vector built in this file (a
// generated script file of this module, or a fixed list command). No shell.
func runNFT(ctx context.Context, args ...string) ([]byte, error) {
	bin, err := nftBin()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 2048 {
			msg = msg[:2048]
		}
		return stdout.Bytes(), fmt.Errorf("nft: %v: %s", err, msg)
	}
	return stdout.Bytes(), nil
}

func (e *nftEnforcer) load(ctx context.Context, script string, check bool) error {
	path := filepath.Join(e.dir, "firewall.nft")
	if err := writeFile0600(path, []byte(script)); err != nil {
		return fmt.Errorf("write ruleset: %w", err)
	}
	defer os.Remove(path)
	if check {
		if _, err := runNFT(ctx, "-c", "-f", path); err != nil {
			return fmt.Errorf("validate: %w", err)
		}
	}
	_, err := runNFT(ctx, "-f", path)
	return err
}

func (e *nftEnforcer) list(ctx context.Context) ([]byte, bool, error) {
	out, err := runNFT(ctx, "-j", "list", "table", "inet", NftTable)
	if err != nil {
		if strings.Contains(err.Error(), "No such file or directory") {
			return nil, false, nil
		}
		return nil, false, err
	}
	return out, true, nil
}

func (e *nftEnforcer) Apply(ctx context.Context, in applyInput) ([]skipped, error) {
	script, err := nftRuleset(in.P, in.Rules, in.CP)
	if err != nil {
		return nil, err
	}
	if err := e.load(ctx, script, true); err != nil {
		return nil, err
	}
	out, ok, err := e.list(ctx)
	fp := ""
	if err == nil && ok {
		fp, _ = nftFingerprint(out)
	}
	e.mu.Lock()
	e.fp = fp
	e.mu.Unlock()
	return nil, nil
}

func (e *nftEnforcer) Remove(ctx context.Context) error {
	e.mu.Lock()
	e.fp = ""
	e.mu.Unlock()
	return e.load(ctx, nftRemoveScript(), false)
}

func (e *nftEnforcer) Drift(ctx context.Context) (string, error) {
	out, ok, err := e.list(ctx)
	if err != nil {
		return "", err
	}
	if !ok {
		return "table inet " + NftTable + " removed", nil
	}
	fp, err := nftFingerprint(out)
	if err != nil {
		return "", err
	}
	e.mu.Lock()
	want := e.fp
	e.mu.Unlock()
	if want != "" && fp != want {
		return "table inet " + NftTable + " edited outside SecurityIQ", nil
	}
	return "", nil
}

// RunBlockLog reads NFLOG group nflogGroup until ctx ends.
func (e *nftEnforcer) RunBlockLog(ctx context.Context, fn func(blockEvent)) error {
	return runNflog(ctx, nflogGroup, fn)
}
