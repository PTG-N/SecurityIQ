package software

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/modules/patch/runner"
)

// INSTALL_SOFTWARE and UNINSTALL_SOFTWARE (decision 4).
//
// Both commands carry only a verified catalogue id (softwareId). The package
// is a signed artefact obtained through a PackageFetcher; every format maps
// to one fixed argument list started through the runner (allow-listed
// absolute binary, no shell, no parameter passthrough). Uninstall resolves
// the product only through the install record this module wrote in its
// StateDir when it installed the package; it never reads an uninstall
// string from the registry. Both commands are long-running: Execute
// returns Accepted and the final result arrives through rt.CompleteCommand.

// PackageManifest is the signed catalogue entry of a software package (see
// docs/agent/proposals/patch-software-commands.md). There is no command
// line, argument or script field: the format alone decides how it installs.
type PackageManifest struct {
	ID       string `json:"id"`
	Platform string `json:"platform"`
	Arch     string `json:"arch,omitempty"`
	Format   string `json:"format"` // msi | msix | pkg | deb | rpm (closed set)
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
	Product  struct {
		Name      string `json:"name"`
		Version   string `json:"version,omitempty"`
		Publisher string `json:"publisher,omitempty"`
	} `json:"product"`
	Uninstall struct {
		MsiProductCode string `json:"msi_product_code,omitempty"`
	} `json:"uninstall"`
}

// SignedPackage is a package whose manifest signature and file hash the
// agent has verified with the command key.
type SignedPackage struct {
	Manifest PackageManifest
	// Path is the verified package file in agent-private storage.
	Path string
}

// PackageFetcher obtains a verified package for a catalogue id. The agent
// runtime does not offer this yet; docs/agent/proposals/
// modules-r3-software-artifact-fetch.md proposes it. Until then the module
// uses a runtime that implements this interface, or refuses.
type PackageFetcher interface {
	FetchSoftwarePackage(ctx context.Context, softwareID string) (SignedPackage, error)
}

const (
	installsFile   = "installed_software.json"
	installTimeout = time.Hour
	maxPackageSize = 100 << 20 // matches the agent's artefact cap
)

var (
	productCodeRe = regexp.MustCompile(`^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$`)
	catalogIDRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	sha256Re      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	knownFormats  = map[string]bool{"msi": true, "msix": true, "pkg": true, "deb": true, "rpm": true}
)

// errStopping is the detail of a job cancelled by Stop or shutdown.
const errStopping = "agent stopping"

// installRecord maps a softwareId to what this module installed.
type installRecord struct {
	SoftwareID  string    `json:"software_id"`
	Format      string    `json:"format"`
	ProductCode string    `json:"msi_product_code,omitempty"`
	Name        string    `json:"name"`
	Version     string    `json:"version,omitempty"`
	SHA256      string    `json:"sha256"`
	CommandID   string    `json:"command_id"`
	InstalledAt time.Time `json:"installed_at"`
}

type installRecords struct {
	Version  int                      `json:"version"`
	Installs map[string]installRecord `json:"installs"`
}

func loadRecords(dir string) (*installRecords, error) {
	if dir == "" {
		return nil, errors.New("no state directory")
	}
	r := &installRecords{Version: 1, Installs: map[string]installRecord{}}
	b, err := os.ReadFile(filepath.Join(dir, installsFile))
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, r); err != nil {
		return nil, fmt.Errorf("install records are corrupt: %w", err)
	}
	if r.Installs == nil {
		r.Installs = map[string]installRecord{}
	}
	return r, nil
}

func saveRecords(dir string, r *installRecords) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, installsFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, installsFile))
}

// swJob is one accepted software command.
type swJob struct {
	c      command.Command
	cancel context.CancelFunc
	once   sync.Once
}

// plan is a fixed process invocation.
type plan struct {
	bin  runner.Binary
	args []string
}

// installPlan returns the fixed invocation for a verified package on goos.
// Only MSI on Windows is implemented; every other combination is refused
// with a clear reason rather than guessed.
func installPlan(goos, format, path string) (plan, error) {
	switch {
	case goos == "windows" && format == "msi":
		return plan{runner.Msiexec, []string{"/i", path, "/qn", "/norestart"}}, nil
	case goos == "windows":
		return plan{}, fmt.Errorf("package format %q is not supported on windows yet (only msi)", format)
	default:
		return plan{}, fmt.Errorf("INSTALL_SOFTWARE is not supported on %s yet: no safe fixed-argument installer path is implemented", goos)
	}
}

// uninstallPlan returns the fixed invocation that removes a recorded install.
func uninstallPlan(goos string, rec installRecord) (plan, error) {
	switch {
	case goos == "windows" && rec.Format == "msi":
		if !productCodeRe.MatchString(rec.ProductCode) {
			return plan{}, fmt.Errorf("recorded MSI product code %q is not valid; refusing", rec.ProductCode)
		}
		return plan{runner.Msiexec, []string{"/x", rec.ProductCode, "/qn", "/norestart"}}, nil
	case goos == "windows":
		return plan{}, fmt.Errorf("package format %q cannot be uninstalled on windows yet", rec.Format)
	default:
		return plan{}, fmt.Errorf("UNINSTALL_SOFTWARE is not supported on %s yet", goos)
	}
}

// Handles implements module.CommandHandler.
func (m *Module) Handles() []command.Type {
	return []command.Type{command.InstallSoftware, command.UninstallSoftware}
}

func (m *Module) goos() string {
	if m.GOOS != "" {
		return m.GOOS
	}
	return runtime.GOOS
}

func (m *Module) execRunner() runner.Runner {
	if m.Runner != nil {
		return m.Runner
	}
	return runner.Exec{}
}

// Execute implements module.CommandHandler. Quick checks fail at once;
// otherwise the command is Accepted and completes in the background.
func (m *Module) Execute(ctx context.Context, c command.Command) command.Result {
	res := command.Result{CommandID: c.ID, Type: c.Type, Module: m.Name()}
	fail := func(detail string) command.Result {
		res.Status, res.Detail, res.FinishedAt = command.Failed, detail, time.Now().UTC()
		return res
	}
	if c.Type != command.InstallSoftware && c.Type != command.UninstallSoftware {
		res.Status, res.Detail, res.FinishedAt = command.Unsupported, "software module does not handle "+string(c.Type), time.Now().UTC()
		return res
	}
	id := c.Params["softwareId"]
	if !validCatalogID(id) {
		return fail("softwareId is not a catalogue id")
	}
	m.mu.Lock()
	rt, mctx := m.rt, m.ctx
	m.mu.Unlock()
	if rt == nil || mctx == nil {
		return fail("software module is not running")
	}
	if c.Type == command.InstallSoftware {
		if m.goos() != "windows" {
			_, err := installPlan(m.goos(), "", "")
			return fail(err.Error())
		}
		if m.fetcher(rt) == nil {
			return fail("this agent cannot fetch signed software packages yet (see docs/agent/proposals/modules-r3-software-artifact-fetch.md); nothing was installed")
		}
	} else {
		recs, err := loadRecords(rt.StateDir())
		if err != nil {
			return fail("cannot read install records: " + err.Error())
		}
		rec, ok := recs.Installs[id]
		if !ok {
			return fail(fmt.Sprintf("no install of %s by this agent is recorded; UNINSTALL_SOFTWARE only removes software the agent installed", id))
		}
		if _, err := uninstallPlan(m.goos(), rec); err != nil {
			return fail(err.Error())
		}
	}

	m.mu.Lock()
	if m.job != nil {
		running := m.job.c
		m.mu.Unlock()
		res.Output = map[string]interface{}{"reason": "busy"}
		return fail(fmt.Sprintf("another software command (%s %s) is still running on this device; only one runs at a time", running.Type, running.ID))
	}
	jctx, cancel := context.WithCancel(mctx)
	j := &swJob{c: c, cancel: cancel}
	m.job = j
	m.mu.Unlock()

	m.jobs.Add(1)
	go func() {
		defer m.jobs.Done()
		defer func() {
			m.mu.Lock()
			if m.job == j {
				m.job = nil
			}
			m.mu.Unlock()
		}()
		defer cancel()
		var r command.Result
		if c.Type == command.InstallSoftware {
			r = m.runInstall(jctx, rt, c, id)
		} else {
			r = m.runUninstall(jctx, rt, c, id)
		}
		m.complete(j, r)
	}()
	res.Status, res.Detail, res.FinishedAt = command.Accepted, "accepted; the final result follows with this command id", time.Now().UTC()
	res.Output = map[string]interface{}{"state": "running", "softwareId": id}
	return res
}

func validCatalogID(id string) bool {
	return catalogIDRe.MatchString(id)
}

func (m *Module) fetcher(rt module.Runtime) PackageFetcher {
	if m.Packages != nil {
		return m.Packages
	}
	if f, ok := rt.(PackageFetcher); ok {
		return f
	}
	return nil
}

func (m *Module) complete(j *swJob, r command.Result) {
	j.once.Do(func() {
		m.mu.Lock()
		rt := m.rt
		m.mu.Unlock()
		r.CommandID, r.Type, r.Module = j.c.ID, j.c.Type, m.Name()
		if r.FinishedAt.IsZero() {
			r.FinishedAt = time.Now().UTC()
		}
		if rt != nil {
			rt.CompleteCommand(r)
		}
	})
}

func stopping(id string) command.Result {
	return command.Result{Status: command.Failed, Detail: errStopping,
		Output: map[string]interface{}{"softwareId": id, "state": "cancelled"}, FinishedAt: time.Now().UTC()}
}

// waitBudget blocks until rt.Budget() allows work; false if cancelled.
func (m *Module) waitBudget(ctx context.Context, rt module.Runtime) bool {
	poll := m.BudgetPoll
	if poll <= 0 {
		poll = 30 * time.Second
	}
	for !rt.Budget().Allow() {
		t := time.NewTimer(poll)
		select {
		case <-ctx.Done():
			t.Stop()
			return false
		case <-t.C:
		}
	}
	return ctx.Err() == nil
}

func failed(id, detail string, out map[string]interface{}) command.Result {
	if out == nil {
		out = map[string]interface{}{}
	}
	out["softwareId"] = id
	return command.Result{Status: command.Failed, Detail: detail, Output: out, FinishedAt: time.Now().UTC()}
}

// verifyPackage re-checks what the fetcher returned before anything runs.
func (m *Module) verifyPackage(id string, p SignedPackage) error {
	man := p.Manifest
	switch {
	case man.ID != id:
		return fmt.Errorf("package manifest is for %q, not %q", man.ID, id)
	case man.Platform != m.goos():
		return fmt.Errorf("package is for %s, this device runs %s", man.Platform, m.goos())
	case !knownFormats[man.Format]:
		return fmt.Errorf("unknown package format %q", man.Format)
	case !sha256Re.MatchString(man.SHA256):
		return errors.New("package manifest has no valid sha256")
	case strings.TrimSpace(man.Product.Name) == "":
		return errors.New("package manifest has no product name")
	case man.Format == "msi" && !productCodeRe.MatchString(man.Uninstall.MsiProductCode):
		return errors.New("MSI manifest lacks a valid uninstall.msi_product_code; refusing an install that could not be removed safely")
	case !filepath.IsAbs(p.Path) || strings.ContainsAny(p.Path, "\x00\r\n"):
		return errors.New("package path is not an absolute local path")
	}
	fi, err := os.Lstat(p.Path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return errors.New("package is not a regular file")
	}
	if fi.Size() > maxPackageSize || (man.Size > 0 && fi.Size() != man.Size) {
		return fmt.Errorf("package size %d does not match the manifest", fi.Size())
	}
	f, err := os.Open(p.Path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxPackageSize+1)); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != man.SHA256 {
		return errors.New("package SHA-256 does not match the signed manifest")
	}
	return nil
}

// msiExit interprets msiexec exit codes.
func msiExit(err error) (ok, reboot bool, detail string) {
	if err == nil {
		return true, false, ""
	}
	var ee *runner.ExitError
	if !errors.As(err, &ee) {
		return false, false, err.Error()
	}
	switch ee.Code {
	case 3010, 1641:
		return true, true, ""
	case 1618:
		return false, false, "another installation is already in progress (msiexec 1618)"
	case 1605:
		return false, false, "product is not installed (msiexec 1605)"
	}
	return false, false, fmt.Sprintf("msiexec exit %d", ee.Code)
}

func (m *Module) runInstall(ctx context.Context, rt module.Runtime, c command.Command, id string) command.Result {
	if !m.waitBudget(ctx, rt) {
		return stopping(id)
	}
	f := m.fetcher(rt)
	if f == nil {
		return failed(id, "this agent cannot fetch signed software packages yet", nil)
	}
	pkg, err := f.FetchSoftwarePackage(ctx, id)
	if ctx.Err() != nil {
		return stopping(id)
	}
	if err != nil {
		return failed(id, "signed package unavailable: "+err.Error(), nil)
	}
	if err := m.verifyPackage(id, pkg); err != nil {
		return failed(id, "package refused: "+err.Error(), nil)
	}
	man := pkg.Manifest
	out := map[string]interface{}{"product": man.Product.Name, "version": man.Product.Version, "format": man.Format}
	cfg, _, _ := m.policy()
	for _, p := range cfg.Deny {
		if Match(p, man.Product.Name) {
			return failed(id, fmt.Sprintf("refused: %s is denied by the software policy (%s)", man.Product.Name, p), out)
		}
	}
	pl, err := installPlan(m.goos(), man.Format, pkg.Path)
	if err != nil {
		return failed(id, err.Error(), out)
	}
	m.opMu.Lock()
	res, err := m.execRunner().Run(ctx, runner.Request{Bin: pl.bin, Args: pl.args, Timeout: installTimeout, MaxOutput: 64 << 10})
	m.opMu.Unlock()
	if ctx.Err() != nil {
		return stopping(id)
	}
	ok, reboot, detail := msiExit(err)
	out["exit_code"] = res.ExitCode
	out["reboot_required"] = reboot
	if !ok {
		return failed(id, "install failed: "+detail, out)
	}
	recs, lerr := loadRecords(rt.StateDir())
	if lerr == nil {
		recs.Installs[id] = installRecord{SoftwareID: id, Format: man.Format, ProductCode: man.Uninstall.MsiProductCode,
			Name: man.Product.Name, Version: man.Product.Version, SHA256: man.SHA256, CommandID: c.ID, InstalledAt: time.Now().UTC()}
		lerr = saveRecords(rt.StateDir(), recs)
	}
	msg := fmt.Sprintf("installed %s %s", man.Product.Name, man.Product.Version)
	if reboot {
		msg += "; reboot required (the agent does not reboot)"
	}
	if lerr != nil {
		msg += "; the install record could not be written, so UNINSTALL_SOFTWARE will refuse it: " + lerr.Error()
	}
	out["softwareId"] = id
	return command.Result{Status: command.Succeeded, Detail: strings.TrimSpace(msg), Output: out, FinishedAt: time.Now().UTC()}
}

func (m *Module) runUninstall(ctx context.Context, rt module.Runtime, c command.Command, id string) command.Result {
	if !m.waitBudget(ctx, rt) {
		return stopping(id)
	}
	recs, err := loadRecords(rt.StateDir())
	if err != nil {
		return failed(id, "cannot read install records: "+err.Error(), nil)
	}
	rec, ok := recs.Installs[id]
	if !ok {
		return failed(id, "no install of "+id+" by this agent is recorded", nil)
	}
	pl, err := uninstallPlan(m.goos(), rec)
	if err != nil {
		return failed(id, err.Error(), nil)
	}
	out := map[string]interface{}{"product": rec.Name, "version": rec.Version, "format": rec.Format}
	m.opMu.Lock()
	res, err := m.execRunner().Run(ctx, runner.Request{Bin: pl.bin, Args: pl.args, Timeout: installTimeout, MaxOutput: 64 << 10})
	m.opMu.Unlock()
	if ctx.Err() != nil {
		return stopping(id)
	}
	okExit, reboot, detail := msiExit(err)
	out["exit_code"] = res.ExitCode
	out["reboot_required"] = reboot
	msg := "uninstalled " + rec.Name
	if !okExit {
		var ee *runner.ExitError
		if errors.As(err, &ee) && ee.Code == 1605 {
			msg = rec.Name + " was no longer installed"
		} else {
			return failed(id, "uninstall failed: "+detail, out)
		}
	}
	delete(recs.Installs, id)
	if err := saveRecords(rt.StateDir(), recs); err != nil {
		msg += "; the install record could not be removed: " + err.Error()
	}
	if reboot {
		msg += "; reboot required (the agent does not reboot)"
	}
	out["softwareId"] = id
	return command.Result{Status: command.Succeeded, Detail: msg, Output: out, FinishedAt: time.Now().UTC()}
}
