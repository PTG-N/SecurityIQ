package firewall

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
)

// applyInput is what an enforcer needs for one apply.
type applyInput struct {
	P     *policy
	Rules []cRule          // effective rules for this OS
	CP    []netip.AddrPort // control-plane endpoints (core permit)
}

// enforcer applies the rule set with the OS mechanism, only in objects
// SecurityIQ owns. Every method is called from a command handler, the
// start-up re-apply of a commanded state, or the rollback that is part of
// an APPLY command's contract (HOST-FIREWALL.md section 3), never else.
type enforcer interface {
	// Method is "wfp", "nft" or "pf".
	Method() string
	// Apply validates and atomically replaces the managed rule set. On
	// error the previous rule set stays in force. skip lists rules left out
	// on this device (e.g. a missing executable).
	Apply(ctx context.Context, in applyInput) (skip []skipped, err error)
	// Remove deletes everything this module applied; it succeeds when
	// nothing is applied.
	Remove(ctx context.Context) error
	// Drift reports what changed since the last Apply ("" when nothing),
	// read-only.
	Drift(ctx context.Context) (string, error)
}

// blockEvent is one logged packet (Linux NFLOG).
type blockEvent struct {
	Prefix           string
	Inbound          bool
	Proto            string
	Src, Dst         netip.Addr
	SrcPort, DstPort uint16
}

// blockLogger is implemented by enforcers that can report blocked packets
// cheaply from the kernel (Linux). Run blocks until ctx ends.
type blockLogger interface {
	RunBlockLog(ctx context.Context, fn func(blockEvent)) error
}

// errUnsupported is returned where no enforcer is built.
var errUnsupported = errors.New("host firewall enforcement is not built for this platform")

// platformEnforcer is set by the OS files; nil means unsupported.
var platformEnforcer func(stateDir string) (enforcer, error)

func writeFile0600(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
