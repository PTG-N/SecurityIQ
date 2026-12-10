package software

import (
	"strings"
	"testing"
	"unsafe"
)

// The expected offsets are those of the C structs in wintrust.h. amd64 and
// arm64 are both LLP64 on Windows and share the 64-bit column; 386 uses the
// 32-bit one. This file builds on every OS so the check runs in CI on Linux
// (GOARCH=386 exercises the 32-bit column).
func TestWinTrustLayouts(t *testing.T) {
	var wd wintrustData
	var fi wintrustFileInfo
	var sg cryptProviderSgnr
	var ch cryptProviderCertHead
	var g winGUID
	cases := []struct {
		name           string
		got            uintptr
		want64, want32 uintptr
	}{
		{"GUID size", unsafe.Sizeof(g), 16, 16},

		{"WINTRUST_FILE_INFO size", unsafe.Sizeof(fi), 32, 16},
		{"WINTRUST_FILE_INFO.pcwszFilePath", unsafe.Offsetof(fi.PcwszFilePath), 8, 4},
		{"WINTRUST_FILE_INFO.hFile", unsafe.Offsetof(fi.HFile), 16, 8},
		{"WINTRUST_FILE_INFO.pgKnownSubject", unsafe.Offsetof(fi.PgKnownSubject), 24, 12},

		{"WINTRUST_DATA size", unsafe.Sizeof(wd), 88, 52},
		{"WINTRUST_DATA.pPolicyCallbackData", unsafe.Offsetof(wd.PPolicyCallbackData), 8, 4},
		{"WINTRUST_DATA.pSIPClientData", unsafe.Offsetof(wd.PSIPClientData), 16, 8},
		{"WINTRUST_DATA.dwUIChoice", unsafe.Offsetof(wd.DwUIChoice), 24, 12},
		{"WINTRUST_DATA.fdwRevocationChecks", unsafe.Offsetof(wd.FdwRevocationChecks), 28, 16},
		{"WINTRUST_DATA.dwUnionChoice", unsafe.Offsetof(wd.DwUnionChoice), 32, 20},
		{"WINTRUST_DATA.pFile", unsafe.Offsetof(wd.PFile), 40, 24},
		{"WINTRUST_DATA.dwStateAction", unsafe.Offsetof(wd.DwStateAction), 48, 28},
		{"WINTRUST_DATA.hWVTStateData", unsafe.Offsetof(wd.HWVTStateData), 56, 32},
		{"WINTRUST_DATA.pwszURLReference", unsafe.Offsetof(wd.PwszURLReference), 64, 36},
		{"WINTRUST_DATA.dwProvFlags", unsafe.Offsetof(wd.DwProvFlags), 72, 40},
		{"WINTRUST_DATA.dwUIContext", unsafe.Offsetof(wd.DwUIContext), 76, 44},
		{"WINTRUST_DATA.pSignatureSettings", unsafe.Offsetof(wd.PSignatureSettings), 80, 48},

		{"CRYPT_PROVIDER_SGNR size", unsafe.Sizeof(sg), 64, 44},
		{"CRYPT_PROVIDER_SGNR.sftVerifyAsOf", unsafe.Offsetof(sg.SftVerifyAsOf), 4, 4},
		{"CRYPT_PROVIDER_SGNR.csCertChain", unsafe.Offsetof(sg.CsCertChain), 12, 12},
		{"CRYPT_PROVIDER_SGNR.pasCertChain", unsafe.Offsetof(sg.PasCertChain), 16, 16},
		{"CRYPT_PROVIDER_SGNR.dwSignerType", unsafe.Offsetof(sg.DwSignerType), 24, 20},
		{"CRYPT_PROVIDER_SGNR.psSigner", unsafe.Offsetof(sg.PsSigner), 32, 24},
		{"CRYPT_PROVIDER_SGNR.dwError", unsafe.Offsetof(sg.DwError), 40, 28},
		{"CRYPT_PROVIDER_SGNR.csCounterSigners", unsafe.Offsetof(sg.CsCounterSigners), 44, 32},
		{"CRYPT_PROVIDER_SGNR.pasCounterSigners", unsafe.Offsetof(sg.PasCounterSigners), 48, 36},
		{"CRYPT_PROVIDER_SGNR.pChainContext", unsafe.Offsetof(sg.PChainContext), 56, 40},

		{"CRYPT_PROVIDER_CERT.pCert", unsafe.Offsetof(ch.PCert), 8, 4},
	}
	is64 := unsafe.Sizeof(uintptr(0)) == 8
	for _, c := range cases {
		want := c.want32
		if is64 {
			want = c.want64
		}
		if c.got != want {
			t.Errorf("%s = %d, want %d (64-bit: %v)", c.name, c.got, want, is64)
		}
	}
}

func TestActionGUID(t *testing.T) {
	g := actionGenericVerifyV2
	b := (*[16]byte)(unsafe.Pointer(&g))
	// {00AAC56B-CD44-11d0-8CC2-00C04FC295EE} in its little-endian memory form.
	want := [16]byte{0x6B, 0xC5, 0xAA, 0x00, 0x44, 0xCD, 0xD0, 0x11, 0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE}
	if *b != want {
		t.Fatalf("GUID bytes % X", *b)
	}
}

func TestClassifyTrust(t *testing.T) {
	for code, want := range map[uint32]SigStatus{
		0:                        SigValid,
		trustENoSignature:        SigUnsigned,
		trustEBadDigest:          SigInvalid,
		certERevoked:             SigInvalid,
		certEUntrustedRoot:       SigInvalid,
		cryptERevocationOffline:  SigInvalid, // fail closed
		trustESubjectFormUnknown: SigInvalid,
		trustEExplicitDistrust:   SigInvalid,
		0x80004005:               SigInvalid, // unknown
	} {
		got, reason := classifyTrust(code)
		if got != want {
			t.Errorf("0x%08X: %v, want %v", code, got, want)
		}
		if code != 0 && !strings.Contains(reason, "0x") {
			t.Errorf("0x%08X: reason %q", code, reason)
		}
	}
	if SigStatus(0) != SigInvalid {
		t.Fatal("zero SigStatus must be invalid")
	}
}

func TestDecidePublisher(t *testing.T) {
	valid := func(cn string) PackageSignature { return PackageSignature{Status: SigValid, Signer: cn} }
	unsigned := PackageSignature{Status: SigUnsigned, Code: trustENoSignature, Reason: "TRUST_E_NOSIGNATURE"}
	tampered := PackageSignature{Status: SigInvalid, Code: trustEBadDigest, Reason: "TRUST_E_BAD_DIGEST"}
	def := publisherPolicy{RequireSigned: true}
	open := publisherPolicy{RequireSigned: false}
	allow := publisherPolicy{RequireSigned: true, Allowed: []string{"Igor Pavlov", "Mozilla Corporation"}}
	cases := []struct {
		name      string
		sig       PackageSignature
		publisher string
		pol       publisherPolicy
		wantErr   string // "" = allowed
	}{
		{"signed, no manifest publisher, default", valid("Igor Pavlov"), "", def, ""},
		{"signed, matching publisher", valid("Igor Pavlov"), "Igor Pavlov", def, ""},
		{"signed, publisher differs", valid("Evil Ltd"), "Igor Pavlov", def, "not by \"Igor Pavlov\""},
		{"signed, publisher differs in case only", valid("igor pavlov"), "Igor Pavlov", def, "not by"},
		{"signed, publisher with trailing space", valid("Igor Pavlov"), "Igor Pavlov ", def, "not by"},
		{"signed, in allow-list", valid("Mozilla Corporation"), "", allow, ""},
		{"signed, not in allow-list", valid("Evil Ltd"), "", allow, "not in software.allowed_publishers"},
		{"signed, matches manifest but not allow-list", valid("Evil Ltd"), "Evil Ltd", allow, "not in software.allowed_publishers"},
		{"signed, empty CN", valid(" "), "", def, "no subject CN"},
		{"unsigned, default policy", unsigned, "", def, "not signed"},
		{"unsigned, signatures optional", unsigned, "", open, ""},
		{"unsigned, optional, manifest claims publisher", unsigned, "Igor Pavlov", open, "nothing confirms"},
		{"unsigned, optional, allow-list set", unsigned, "", publisherPolicy{Allowed: []string{"x"}}, "allowed_publishers is set"},
		{"tampered, default", tampered, "", def, "not valid: TRUST_E_BAD_DIGEST"},
		{"tampered, signatures optional", tampered, "", open, "not valid"},
		{"zero value", PackageSignature{}, "", open, "not valid"},
	}
	for _, c := range cases {
		err := decidePublisher(c.sig, c.publisher, c.pol)
		switch {
		case c.wantErr == "" && err != nil:
			t.Errorf("%s: refused: %v", c.name, err)
		case c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)):
			t.Errorf("%s: got %v, want error containing %q", c.name, err, c.wantErr)
		}
	}
}

func TestCheckMSIProperties(t *testing.T) {
	code := "{23170F69-40C1-2702-2301-000001000000}"
	if err := checkMSIProperties(code, MSIProperties{ProductCode: strings.ToLower(code)}); err != nil {
		t.Fatal(err)
	}
	if err := checkMSIProperties(code, MSIProperties{ProductCode: "{11111111-1111-1111-1111-111111111111}"}); err == nil {
		t.Fatal("mismatch accepted")
	}
	if err := checkMSIProperties(code, MSIProperties{}); err == nil {
		t.Fatal("missing code accepted")
	}
}

func TestPublisherPolicyDefaults(t *testing.T) {
	m := &Module{}
	if err := m.ApplyPolicy(nil); err != nil {
		t.Fatal(err)
	}
	cfg, _, _ := m.policy()
	if p := cfg.publisherPolicy(); !p.RequireSigned || len(p.Allowed) != 0 {
		t.Fatalf("%+v", p)
	}
	if err := m.ApplyPolicy([]byte(`{"require_signed_packages":false,"allowed_publishers":["Igor Pavlov"]}`)); err != nil {
		t.Fatal(err)
	}
	cfg, _, _ = m.policy()
	if p := cfg.publisherPolicy(); p.RequireSigned || len(p.Allowed) != 1 {
		t.Fatalf("%+v", p)
	}
	if err := m.ApplyPolicy([]byte(`{"allowed_publishers":[""]}`)); err == nil {
		t.Fatal("empty publisher accepted")
	}
	if err := m.ApplyPolicy([]byte(`{"require_signed_packages":"no"}`)); err == nil {
		t.Fatal("non-boolean accepted")
	}
}

// Compile-time layout checks: these fail to build for any GOARCH whose
// layout differs from wintrust.h, so `GOARCH=arm64 go test -c` (or vet)
// checks arm64 without running on it. Each expected value is the 32-bit
// offset plus the 64-bit difference scaled by pointer size.
const ptr = unsafe.Sizeof(uintptr(0))

var (
	_ [unsafe.Sizeof(wintrustData{}) - (52 + (88-52)*(ptr-4)/4)]struct{}                 = [0]struct{}{}
	_ [unsafe.Offsetof(wintrustData{}.PFile) - (24 + (40-24)*(ptr-4)/4)]struct{}         = [0]struct{}{}
	_ [unsafe.Offsetof(wintrustData{}.HWVTStateData) - (32 + (56-32)*(ptr-4)/4)]struct{} = [0]struct{}{}
	_ [unsafe.Offsetof(wintrustData{}.DwProvFlags) - (40 + (72-40)*(ptr-4)/4)]struct{}   = [0]struct{}{}
	_ [unsafe.Sizeof(wintrustFileInfo{}) - (16 + (32-16)*(ptr-4)/4)]struct{}             = [0]struct{}{}
	_ [unsafe.Offsetof(wintrustFileInfo{}.HFile) - (8 + (16-8)*(ptr-4)/4)]struct{}       = [0]struct{}{}
	_ [unsafe.Sizeof(cryptProviderSgnr{}) - (44 + (64-44)*(ptr-4)/4)]struct{}            = [0]struct{}{}
	_ [unsafe.Offsetof(cryptProviderSgnr{}.DwError) - (28 + (40-28)*(ptr-4)/4)]struct{}  = [0]struct{}{}
	_ [unsafe.Offsetof(cryptProviderCertHead{}.PCert) - (4 + (8-4)*(ptr-4)/4)]struct{}   = [0]struct{}{}
)
