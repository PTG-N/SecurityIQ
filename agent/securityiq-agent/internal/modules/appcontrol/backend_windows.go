//go:build windows

package appcontrol

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"unsafe"

	"github.com/securityiq/agent/internal/modules/patch/lockedfile"
	"github.com/securityiq/agent/internal/modules/patch/runner"
)

//go:embed appcontrol.ps1
var helperScript []byte

func init() {
	platformBackend = func(stateDir string) backend { return newWinBackend(stateDir, runner.Exec{}) }
	platformEvents = func() eventSource { return newWinEvents() }
}

// Builds (APP-CONTROL.md 4).
const (
	build1903    = 18362 // first build with the multiple-policy format
	buildNoRbRm  = 26100 // Windows 11 24H2 / Server 2025: CiTool removes unsigned policies without a restart
	maxCIPBytes  = 8 << 20
	scriptName   = "appcontrol.ps1"
	policyFolder = "wdac"
)

// argPathRe: every path the agent passes to a process.
var argPathRe = regexp.MustCompile(`^[A-Za-z]:\\[A-Za-z0-9 :\\._{}()-]+$`)

type winBackend struct {
	dir   string
	run   runner.Runner
	build uint32
	// citool: CiTool.exe is present (Windows 11 22H2+, Server 2025).
	citool bool
}

func newWinBackend(stateDir string, r runner.Runner) *winBackend {
	b := &winBackend{dir: filepath.Join(stateDir, policyFolder), run: r, build: osBuild()}
	b.citool = r.Available(runner.CiTool)
	return b
}

func (b *winBackend) Method() string {
	if b.citool {
		return "citool"
	}
	return "wmi"
}

func (b *winBackend) Check(ctx context.Context) error {
	if b.build != 0 && b.build < build1903 {
		return fmt.Errorf("Windows build %d does not support multiple App Control policies (needs Windows 10 1903 / build %d or later, Windows 11 or Server 2022+)", b.build, build1903)
	}
	if !b.run.Available(runner.PowerShell) {
		return errors.New("powershell.exe not found in System32")
	}
	if _, err := b.script(ctx, "check"); err != nil {
		return err
	}
	return nil
}

func activeDir() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, `System32\CodeIntegrity\CiPolicies\Active`)
}

// lockedScript writes the embedded helper and keeps it write-locked while
// PowerShell runs it (as the patch module's WUA script, SR-06).
func (b *winBackend) lockedScript() (*lockedfile.File, error) {
	if err := os.MkdirAll(b.dir, 0o700); err != nil {
		return nil, err
	}
	p := filepath.Join(b.dir, scriptName)
	data := append([]byte{0xEF, 0xBB, 0xBF}, helperScript...)
	if err := writeFile0600(p, data); err != nil {
		return nil, err
	}
	lf, err := lockedfile.Open(p)
	if err != nil {
		return nil, fmt.Errorf("appcontrol script: %w", err)
	}
	got, err := lf.ReadAll(int64(len(data)) + 1)
	if err != nil || !bytes.Equal(got, data) {
		lf.Close()
		return nil, errors.New("appcontrol script on disk does not match the embedded copy")
	}
	return lf, nil
}

func checkArgPath(p string) error {
	if !argPathRe.MatchString(p) || strings.Contains(p, "..") {
		return fmt.Errorf("path %q has characters the agent does not pass to a process", p)
	}
	return nil
}

func (b *winBackend) script(ctx context.Context, mode string, paths ...string) ([]byte, error) {
	switch mode {
	case "check", "convert", "refresh":
	default:
		return nil, fmt.Errorf("unknown helper mode %q", mode)
	}
	for _, p := range paths {
		if err := checkArgPath(p); err != nil {
			return nil, err
		}
	}
	lf, err := b.lockedScript()
	if err != nil {
		return nil, err
	}
	defer lf.Close()
	args := append([]string{"-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", lf.Path(), mode}, paths...)
	res, err := b.run.Run(ctx, runner.Request{Bin: runner.PowerShell, Args: args, MaxOutput: 1 << 20})
	if err != nil {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(bytes.TrimSpace(res.Stdout), &e) == nil && e.Error != "" {
			return nil, fmt.Errorf("%s: %s", mode, e.Error)
		}
		return nil, fmt.Errorf("%s: %v: %s", mode, err, runner.Tail(res.Stderr, 400))
	}
	return res.Stdout, nil
}

func (b *winBackend) citoolRun(ctx context.Context, args ...string) ([]byte, error) {
	res, err := b.run.Run(ctx, runner.Request{Bin: runner.CiTool, Args: append(args, "-json"), MaxOutput: 4 << 20})
	if err != nil {
		return res.Stdout, fmt.Errorf("CiTool %s: %v: %s %s", args[0], err, runner.Tail(res.Stdout, 300), runner.Tail(res.Stderr, 300))
	}
	return res.Stdout, nil
}

func (b *winBackend) Deploy(ctx context.Context, files []PolicyFile) error {
	if err := os.MkdirAll(b.dir, 0o700); err != nil {
		return err
	}
	for _, f := range files {
		if !isOurs(f.ID) || normGUID(f.ID) != f.ID {
			return fmt.Errorf("refusing to deploy policy %s: not a SecurityIQ policy ID", f.ID)
		}
		xmlPath := filepath.Join(b.dir, f.ID+".xml")
		cipPath := filepath.Join(b.dir, f.ID+".cip")
		if err := writeFile0600(xmlPath, f.XML); err != nil {
			return err
		}
		if _, err := b.script(ctx, "convert", xmlPath, cipPath); err != nil {
			return fmt.Errorf("converting %s: %v", f.ID, err)
		}
		fi, err := os.Stat(cipPath)
		if err != nil || fi.Size() == 0 || fi.Size() > maxCIPBytes {
			return fmt.Errorf("converting %s: no usable binary policy produced", f.ID)
		}
		if b.citool {
			if _, err := b.citoolRun(ctx, "--update-policy", cipPath); err != nil {
				return err
			}
			continue
		}
		dst := filepath.Join(activeDir(), f.ID+".cip")
		data, err := os.ReadFile(cipPath)
		if err != nil {
			return err
		}
		tmp := dst + ".siq-tmp"
		if err := os.WriteFile(tmp, data, 0o644); err != nil {
			return fmt.Errorf("copying %s to the Active folder: %v", f.ID, err)
		}
		if err := os.Rename(tmp, dst); err != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("copying %s to the Active folder: %v", f.ID, err)
		}
		if _, err := b.script(ctx, "refresh", dst); err != nil {
			return fmt.Errorf("activating %s: %v", f.ID, err)
		}
	}
	return nil
}

func (b *winBackend) Remove(ctx context.Context, ids []string) (bool, error) {
	present := map[string]bool{}
	if act, err := b.Active(ctx); err == nil {
		for _, a := range act {
			present[normGUID(a.ID)] = true
		}
	}
	restart := false
	for _, id := range ids {
		if !isOurs(id) || normGUID(id) != id {
			return restart, fmt.Errorf("refusing to remove policy %s: not a SecurityIQ policy ID", id)
		}
		file := filepath.Join(activeDir(), id+".cip")
		if b.citool {
			if present[id] {
				if _, err := b.citoolRun(ctx, "--remove-policy", id); err != nil {
					return restart, err
				}
				if b.build != 0 && b.build < buildNoRbRm {
					restart = true
				}
			}
		} else if _, err := os.Stat(file); err == nil {
			if err := os.Remove(file); err != nil {
				return restart, fmt.Errorf("removing %s: %v", file, err)
			}
			restart = true
		}
		_ = os.Remove(filepath.Join(b.dir, id+".cip"))
		_ = os.Remove(filepath.Join(b.dir, id+".xml"))
	}
	return restart, nil
}

type citoolList struct {
	Policies []struct {
		PolicyID       string `json:"PolicyID"`
		BasePolicyID   string `json:"BasePolicyID"`
		FriendlyName   string `json:"FriendlyName"`
		IsSystemPolicy bool   `json:"IsSystemPolicy"`
		IsOnDisk       bool   `json:"IsOnDisk"`
		IsEnforced     bool   `json:"IsEnforced"`
	} `json:"Policies"`
}

// parseCitoolList reads `CiTool -lp -json` output (text before the JSON
// object, if any, is skipped).
func parseCitoolList(out []byte) ([]ActivePolicy, error) {
	i := bytes.IndexByte(out, '{')
	if i < 0 {
		return nil, errors.New("CiTool -lp: no JSON in the output")
	}
	var l citoolList
	if err := json.Unmarshal(bytes.TrimSpace(out[i:]), &l); err != nil {
		return nil, fmt.Errorf("CiTool -lp: %v", err)
	}
	res := []ActivePolicy{}
	for _, p := range l.Policies {
		res = append(res, ActivePolicy{ID: normGUID(p.PolicyID), BaseID: normGUID(p.BasePolicyID), Name: clip(p.FriendlyName, 128),
			Enforced: p.IsEnforced, OnDisk: p.IsOnDisk, System: p.IsSystemPolicy})
	}
	return res, nil
}

func (b *winBackend) Active(ctx context.Context) ([]ActivePolicy, error) {
	if b.citool {
		out, err := b.citoolRun(ctx, "-lp")
		if err != nil {
			return nil, err
		}
		return parseCitoolList(out)
	}
	ents, err := os.ReadDir(activeDir())
	if err != nil {
		if os.IsNotExist(err) {
			return []ActivePolicy{}, nil
		}
		return nil, err
	}
	res := []ActivePolicy{}
	for _, e := range ents {
		n := e.Name()
		if strings.HasSuffix(strings.ToLower(n), ".cip") {
			id := normGUID(strings.TrimSuffix(n, n[len(n)-4:]))
			if guidRe.MatchString(id) {
				res = append(res, ActivePolicy{ID: id, Enforced: true, OnDisk: true})
			}
		}
	}
	return res, nil
}

// osBuild reads the build number with RtlGetVersion (not subject to the
// manifest-based version lie of GetVersionEx). 0 when unknown.
func osBuild() uint32 {
	type osVersionInfoEx struct {
		Size, Major, Minor, Build, Platform uint32
		CSD                                 [128]uint16
		SPMajor, SPMinor, Suite             uint16
		ProductType, Reserved               byte
	}
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	proc := syscall.NewLazyDLL(root + `\System32\ntdll.dll`).NewProc("RtlGetVersion")
	if proc.Find() != nil {
		return 0
	}
	var v osVersionInfoEx
	v.Size = uint32(unsafe.Sizeof(v))
	if r, _, _ := proc.Call(uintptr(unsafe.Pointer(&v))); r != 0 {
		return 0
	}
	return v.Build
}
