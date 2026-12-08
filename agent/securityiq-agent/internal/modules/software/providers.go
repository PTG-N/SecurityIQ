package software

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/securityiq/agent/internal/modules/patch/runner"
)

// Item is one installed product.
type Item struct {
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	Publisher string `json:"publisher,omitempty"`
	Arch      string `json:"arch,omitempty"`
	Source    string `json:"source"`          // dpkg, rpm, registry, system_profiler
	Scope     string `json:"scope,omitempty"` // machine | user (Windows)
	Path      string `json:"path,omitempty"`
}

// Key identifies an item across runs, independent of version.
func (i Item) Key() string {
	return strings.ToLower(i.Source + "|" + i.Name + "|" + i.Arch + "|" + i.Scope)
}

// Provider lists installed software. Read-only.
type Provider interface {
	Name() string
	Available() error
	List(ctx context.Context) ([]Item, error)
}

// Dpkg lists Debian/Ubuntu packages with dpkg-query.
type Dpkg struct{ Run runner.Runner }

func (d *Dpkg) Name() string { return "dpkg" }
func (d *Dpkg) Available() error {
	if !d.Run.Available(runner.DpkgQuery) {
		return errors.New("dpkg-query not found")
	}
	return nil
}

func (d *Dpkg) List(ctx context.Context) ([]Item, error) {
	res, err := d.Run.Run(ctx, runner.Request{Bin: runner.DpkgQuery,
		Args: []string{"-W", `-f=${Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\n`}, Timeout: 2 * time.Minute, MaxOutput: 16 << 20})
	if err != nil {
		return nil, fmt.Errorf("dpkg-query: %v: %s", err, runner.Tail(res.Stderr, 300))
	}
	return ParseDpkg(string(res.Stdout)), nil
}

// ParseDpkg parses `dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\n'`.
// Only installed packages (status "ii" or held "hi") are kept.
func ParseDpkg(out string) []Item {
	var items []Item
	for _, l := range strings.Split(out, "\n") {
		f := strings.Split(l, "\t")
		if len(f) < 4 {
			continue
		}
		st := strings.TrimSpace(f[3])
		if st != "ii" && st != "hi" {
			continue
		}
		name, _, _ := strings.Cut(f[0], ":") // libc6:i386 → libc6 (arch is its own field)
		items = append(items, Item{Name: name, Version: f[1], Arch: f[2], Source: "dpkg"})
	}
	return items
}

// Rpm lists RPM packages.
type Rpm struct{ Run runner.Runner }

func (r *Rpm) Name() string { return "rpm" }
func (r *Rpm) Available() error {
	if !r.Run.Available(runner.Rpm) {
		return errors.New("rpm not found")
	}
	return nil
}

func (r *Rpm) List(ctx context.Context) ([]Item, error) {
	res, err := r.Run.Run(ctx, runner.Request{Bin: runner.Rpm,
		Args: []string{"-qa", "--qf", `%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{VENDOR}\n`}, Timeout: 2 * time.Minute, MaxOutput: 16 << 20})
	if err != nil {
		return nil, fmt.Errorf("rpm -qa: %v: %s", err, runner.Tail(res.Stderr, 300))
	}
	return ParseRpm(string(res.Stdout)), nil
}

// ParseRpm parses `rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{VENDOR}\n'`.
// gpg-pubkey pseudo-packages are skipped; epoch 0 is dropped from versions.
func ParseRpm(out string) []Item {
	var items []Item
	for _, l := range strings.Split(out, "\n") {
		f := strings.Split(l, "\t")
		if len(f) < 4 || f[0] == "" || f[0] == "gpg-pubkey" {
			continue
		}
		vendor := strings.TrimSpace(f[3])
		if vendor == "(none)" {
			vendor = ""
		}
		items = append(items, Item{Name: f[0], Version: strings.TrimPrefix(f[1], "0:"), Arch: f[2], Publisher: vendor, Source: "rpm"})
	}
	return items
}

// SystemProfiler lists macOS applications.
type SystemProfiler struct{ Run runner.Runner }

func (s *SystemProfiler) Name() string { return "system_profiler" }
func (s *SystemProfiler) Available() error {
	if !s.Run.Available(runner.SystemProfiler) {
		return errors.New("system_profiler not found")
	}
	return nil
}

func (s *SystemProfiler) List(ctx context.Context) ([]Item, error) {
	res, err := s.Run.Run(ctx, runner.Request{Bin: runner.SystemProfiler,
		Args: []string{"SPApplicationsDataType", "-json"}, Timeout: 5 * time.Minute, MaxOutput: 32 << 20})
	if err != nil {
		return nil, fmt.Errorf("system_profiler: %v: %s", err, runner.Tail(res.Stderr, 300))
	}
	if res.Truncated {
		return nil, errors.New("system_profiler output exceeded the size cap")
	}
	return ParseSystemProfiler(res.Stdout)
}

// ParseSystemProfiler parses `system_profiler SPApplicationsDataType -json`.
// Publisher is the leaf signing identity ("Developer ID Application: …").
func ParseSystemProfiler(out []byte) ([]Item, error) {
	var doc struct {
		Apps []struct {
			Name     string   `json:"_name"`
			Version  string   `json:"version"`
			Path     string   `json:"path"`
			Arch     string   `json:"arch_kind"`
			SignedBy []string `json:"signed_by"`
			Obtained string   `json:"obtained_from"`
		} `json:"SPApplicationsDataType"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, fmt.Errorf("system_profiler output: %w", err)
	}
	items := make([]Item, 0, len(doc.Apps))
	for _, a := range doc.Apps {
		if a.Name == "" {
			continue
		}
		it := Item{Name: a.Name, Version: a.Version, Path: a.Path, Arch: strings.TrimPrefix(a.Arch, "arch_"), Source: "system_profiler"}
		if len(a.SignedBy) > 0 {
			it.Publisher = a.SignedBy[0]
		} else if a.Obtained == "apple" {
			it.Publisher = "Apple"
		}
		items = append(items, it)
	}
	return items, nil
}

//go:embed uninstall.ps1
var uninstallScript string

// Registry lists Windows software from the Uninstall keys with the fixed
// embedded uninstall.ps1, passed as -EncodedCommand (it takes no input).
type Registry struct{ Run runner.Runner }

func (r *Registry) Name() string { return "registry" }
func (r *Registry) Available() error {
	if !r.Run.Available(runner.PowerShell) {
		return errors.New("Windows PowerShell not found")
	}
	return nil
}

// encodedCommand is the UTF-16LE base64 form powershell.exe expects.
func encodedCommand(script string) string {
	u := utf16.Encode([]rune(script))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func (r *Registry) List(ctx context.Context) ([]Item, error) {
	res, err := r.Run.Run(ctx, runner.Request{Bin: runner.PowerShell,
		Args:    []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encodedCommand(uninstallScript)},
		Timeout: 3 * time.Minute, MaxOutput: 16 << 20})
	if err != nil {
		return nil, fmt.Errorf("registry inventory: %v: %s", err, runner.Tail(res.Stderr, 300))
	}
	return ParseRegistry(res.Stdout)
}

// ParseRegistry parses the JSON from uninstall.ps1. A single item may
// arrive as an object rather than an array.
func ParseRegistry(out []byte) ([]Item, error) {
	var doc struct {
		Items json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(out), &doc); err != nil {
		return nil, fmt.Errorf("registry inventory output: %w", err)
	}
	type row struct {
		Name, Version, Publisher, Location, Scope, Arch string
	}
	var rows []row
	raw := bytes.TrimSpace(doc.Items)
	switch {
	case len(raw) == 0 || string(raw) == "null":
	case raw[0] == '{':
		var one row
		if err := json.Unmarshal(raw, &one); err != nil {
			return nil, err
		}
		rows = []row{one}
	default:
		if err := json.Unmarshal(raw, &rows); err != nil {
			return nil, err
		}
	}
	items := make([]Item, 0, len(rows))
	for _, r := range rows {
		if strings.TrimSpace(r.Name) == "" {
			continue
		}
		items = append(items, Item{Name: strings.TrimSpace(r.Name), Version: r.Version, Publisher: r.Publisher,
			Arch: r.Arch, Scope: r.Scope, Path: r.Location, Source: "registry"})
	}
	return items, nil
}
