//go:build windows

package inventory

import (
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"time"
	"unicode/utf16"

	"github.com/securityiq/agent/internal/modules/patch/runner"
)

//go:embed software_windows.ps1
var windowsScript string

// encodedCommand is the UTF-16LE base64 form powershell.exe expects.
func encodedCommand(script string) string {
	u := utf16.Encode([]rune(script))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// platformSoftware runs the fixed, embedded software_windows.ps1 (no input)
// through the patch lane's runner: OS build and UBR, the Uninstall keys
// (machine, WOW6432Node and loaded user hives) with MSI product codes, and
// the installed KBs.
func platformSoftware(ctx context.Context, r runner.Runner) SoftwareInventory {
	if r == nil || !r.Available(runner.PowerShell) {
		return SoftwareInventory{OS: map[string]string{"platform": "windows"}, Errors: []string{"Windows PowerShell not found"}}
	}
	res, err := r.Run(ctx, runner.Request{Bin: runner.PowerShell,
		Args:    []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encodedCommand(windowsScript)},
		Timeout: 3 * time.Minute, MaxOutput: 32 << 20})
	if err != nil {
		return SoftwareInventory{OS: map[string]string{"platform": "windows"}, Errors: []string{"software_windows.ps1: " + err.Error() + ": " + runner.Tail(res.Stderr, 200)}}
	}
	if res.Truncated {
		return SoftwareInventory{OS: map[string]string{"platform": "windows"}, Errors: []string{"software_windows.ps1: output exceeded the size cap"}}
	}
	inv, err := ParseWindowsInventory(res.Stdout)
	if err != nil {
		return SoftwareInventory{OS: map[string]string{"platform": "windows"}, Errors: []string{err.Error()}}
	}
	return inv
}
