//go:build linux

package linux

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"
)

// nftCandidates are the only places nft is taken from. PATH is never
// consulted, so a writable directory early in PATH cannot plant an nft.
var nftCandidates = []string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft"}

// Firewall applies and removes the isolation table with nft(8).
type Firewall struct {
	// Dir holds the generated ruleset file for the duration of one nft run.
	// Use the module's StateDir; "" means os.TempDir().
	Dir string
	// NFT overrides the binary (tests). Must be an absolute path.
	NFT string
}

// FindNFT returns the nft binary or an error if none of the fixed paths has
// one.
func FindNFT() (string, error) {
	for _, p := range nftCandidates {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", errors.New("nft not found in " + strings.Join(nftCandidates, ", ") + "; install nftables to support isolation")
}

func (fw Firewall) nft() (string, error) {
	if fw.NFT != "" {
		if !strings.HasPrefix(fw.NFT, "/") {
			return "", errors.New("nft path must be absolute")
		}
		return fw.NFT, nil
	}
	return FindNFT()
}

// Isolate loads IsolationRuleset(allow) in one nft transaction. Idempotent:
// a second call replaces the table. On failure nothing is changed.
func (fw Firewall) Isolate(ctx context.Context, allow []netip.Prefix) error {
	rs, err := IsolationRuleset(allow)
	if err != nil {
		return err
	}
	return fw.load(ctx, rs, false)
}

// Release deletes the isolation table only. Releasing a host that is not
// isolated succeeds.
func (fw Firewall) Release(ctx context.Context) error {
	return fw.load(ctx, ReleaseRuleset(), false)
}

// Check validates a ruleset with `nft -c` without applying it.
func (fw Firewall) Check(ctx context.Context, ruleset string) error {
	return fw.load(ctx, ruleset, true)
}

// Isolated reports whether the isolation table is present.
func (fw Firewall) Isolated(ctx context.Context) (bool, error) {
	bin, err := fw.nft()
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "list", "table", "inet", IsolationTable)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if strings.Contains(stderr.String(), "No such file or directory") {
			return false, nil
		}
		return false, fmt.Errorf("nft list: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return true, nil
}

func (fw Firewall) load(ctx context.Context, ruleset string, checkOnly bool) error {
	bin, err := fw.nft()
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(fw.Dir, "isolation-*.nft") // mode 0600
	if err != nil {
		return fmt.Errorf("write ruleset: %w", err)
	}
	defer os.Remove(f.Name())
	if _, err := f.WriteString(ruleset); err != nil {
		f.Close()
		return fmt.Errorf("write ruleset: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("write ruleset: %w", err)
	}
	args := []string{"-f", f.Name()}
	if checkOnly {
		args = []string{"-c", "-f", f.Name()}
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// Fixed binary, fixed argument vector, generated file: no shell.
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 2048 {
			msg = msg[:2048]
		}
		return fmt.Errorf("nft: %v: %s", err, msg)
	}
	return nil
}
