//go:build windows && (amd64 || arm64)

package respond

import (
	"testing"
	"unsafe"
)

func TestWFPStructLayout(t *testing.T) {
	if !wfpSupported {
		t.Fatal("WFP not built on a 64-bit target")
	}
	for name, c := range map[string]struct{ got, want uintptr }{
		"FWPM_PROVIDER0":         {unsafe.Sizeof(fwpmProvider0{}), 64},
		"FWPM_SUBLAYER0":         {unsafe.Sizeof(fwpmSubLayer0{}), 72},
		"FWPM_FILTER_CONDITION0": {unsafe.Sizeof(fwpmFilterCondition0{}), 40},
		"FWPM_FILTER0":           {unsafe.Sizeof(fwpmFilter0{}), 200},
		"FWP_VALUE0":             {unsafe.Sizeof(fwpValue0{}), 16},
	} {
		if c.got != c.want {
			t.Errorf("%s: size %d, want %d", name, c.got, c.want)
		}
	}
}
