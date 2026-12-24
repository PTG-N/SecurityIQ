//go:build windows

package bitlocker

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/securityiq/agent/internal/modules/patch/lockedfile"
	"github.com/securityiq/agent/internal/modules/patch/runner"
)

//go:embed bitlocker.ps1
var helperScript []byte

const scriptName = "bitlocker.ps1"

func init() {
	platformBackend = func(stateDir string) backend { return &winBackend{dir: stateDir, run: runner.Exec{}} }
}

type winBackend struct {
	dir string
	run runner.Runner
}

func (b *winBackend) Method() string { return "wmi" }

func (b *winBackend) lockedScript() (*lockedfile.File, error) {
	if err := os.MkdirAll(b.dir, 0o700); err != nil {
		return nil, err
	}
	p := filepath.Join(b.dir, scriptName)
	data := append([]byte{0xEF, 0xBB, 0xBF}, helperScript...)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		return nil, err
	}
	lf, err := lockedfile.Open(p)
	if err != nil {
		return nil, fmt.Errorf("bitlocker script: %w", err)
	}
	got, err := lf.ReadAll(int64(len(data)) + 1)
	if err != nil || !bytes.Equal(got, data) {
		lf.Close()
		return nil, errors.New("bitlocker script on disk does not match the embedded copy")
	}
	return lf, nil
}

// script runs one mode. secret: the output holds recovery passwords, so
// no part of it may reach an error message.
func (b *winBackend) script(ctx context.Context, mode string, secret bool, args ...string) ([]byte, error) {
	switch mode {
	case "status", "read-recovery", "add-recovery", "add-tpm", "delete-protector", "encrypt":
	default:
		return nil, fmt.Errorf("unknown helper mode %q", mode)
	}
	if len(args) > 0 {
		if err := checkVolume(args[0]); err != nil {
			return nil, err
		}
	}
	if len(args) > 1 {
		if err := checkProtector(args[1]); err != nil {
			return nil, err
		}
	}
	lf, err := b.lockedScript()
	if err != nil {
		return nil, err
	}
	defer lf.Close()
	argv := append([]string{"-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", lf.Path(), mode}, args...)
	res, err := b.run.Run(ctx, runner.Request{Bin: runner.PowerShell, Args: argv, MaxOutput: 1 << 20})
	if err != nil {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(bytes.TrimSpace(res.Stdout), &e) == nil && e.Error != "" && !secret {
			return nil, fmt.Errorf("%s: %s", mode, e.Error)
		}
		if secret {
			clear(res.Stdout)
			return nil, fmt.Errorf("%s: %v", mode, err)
		}
		return nil, fmt.Errorf("%s: %v: %s", mode, err, runner.Tail(res.Stderr, 400))
	}
	return res.Stdout, nil
}

func (b *winBackend) Status(ctx context.Context) (Status, error) {
	out, err := b.script(ctx, "status", false)
	if err != nil {
		return Status{}, err
	}
	var s struct {
		Status
		OK bool `json:"ok"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(out), &s); err != nil || !s.OK {
		return Status{}, fmt.Errorf("status: unexpected output")
	}
	return s.Status, nil
}

func (b *winBackend) ReadRecovery(ctx context.Context, volume string) ([]Recovery, error) {
	out, err := b.script(ctx, "read-recovery", true, volume)
	if err != nil {
		return nil, err
	}
	defer clear(out)
	return parseRecovery(out)
}

func (b *winBackend) addProtector(ctx context.Context, mode, volume string) (string, error) {
	out, err := b.script(ctx, mode, false, volume)
	if err != nil {
		return "", err
	}
	var r struct {
		OK bool   `json:"ok"`
		ID string `json:"id"`
	}
	if json.Unmarshal(bytes.TrimSpace(out), &r) != nil || !r.OK || checkProtector(r.ID) != nil {
		return "", fmt.Errorf("%s: unexpected output", mode)
	}
	return r.ID, nil
}

func (b *winBackend) AddRecovery(ctx context.Context, volume string) (string, error) {
	return b.addProtector(ctx, "add-recovery", volume)
}

func (b *winBackend) AddTPM(ctx context.Context, volume string) (string, error) {
	return b.addProtector(ctx, "add-tpm", volume)
}

func (b *winBackend) DeleteProtector(ctx context.Context, volume, id string) error {
	_, err := b.script(ctx, "delete-protector", false, volume, id)
	return err
}

func (b *winBackend) Encrypt(ctx context.Context, volume string) error {
	_, err := b.script(ctx, "encrypt", false, volume)
	return err
}
