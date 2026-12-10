package software

import (
	"encoding/hex"
	"fmt"
	"unsafe"
)

// Hand-written Win32 layouts for WinVerifyTrust (wintrust.h). They live in
// a file that builds on every OS so layout tests run everywhere; only
// verify_windows.go passes them to Windows. Pointer fields are
// unsafe.Pointer (or uintptr for handles and pointers Windows owns), which
// gives the C layout on both LLP64 targets we ship (amd64, arm64) and on 386.

// winGUID is GUID.
type winGUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

// actionGenericVerifyV2 is WINTRUST_ACTION_GENERIC_VERIFY_V2,
// {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}.
var actionGenericVerifyV2 = winGUID{0x00AAC56B, 0xCD44, 0x11D0, [8]byte{0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE}}

// wintrustFileInfo is WINTRUST_FILE_INFO.
type wintrustFileInfo struct {
	CbStruct       uint32
	PcwszFilePath  *uint16
	HFile          uintptr // HANDLE
	PgKnownSubject *winGUID
}

// wintrustData is WINTRUST_DATA. The anonymous union holds pFile for
// WTD_CHOICE_FILE, the only choice used.
type wintrustData struct {
	CbStruct            uint32
	PPolicyCallbackData unsafe.Pointer
	PSIPClientData      unsafe.Pointer
	DwUIChoice          uint32
	FdwRevocationChecks uint32
	DwUnionChoice       uint32
	PFile               *wintrustFileInfo
	DwStateAction       uint32
	HWVTStateData       uintptr // HANDLE
	PwszURLReference    *uint16
	DwProvFlags         uint32
	DwUIContext         uint32
	PSignatureSettings  unsafe.Pointer
}

// cryptProviderSgnr is CRYPT_PROVIDER_SGNR (read only; Windows owns it).
type cryptProviderSgnr struct {
	CbStruct          uint32
	SftVerifyAsOf     [2]uint32 // FILETIME
	CsCertChain       uint32
	PasCertChain      uintptr
	DwSignerType      uint32
	PsSigner          uintptr
	DwError           uint32
	CsCounterSigners  uint32
	PasCounterSigners uintptr
	PChainContext     uintptr
}

// cryptProviderCertHead is the start of CRYPT_PROVIDER_CERT: only pCert is
// read.
type cryptProviderCertHead struct {
	CbStruct uint32
	PCert    uintptr // PCCERT_CONTEXT
}

// certContext is CERT_CONTEXT (read only; Windows owns it).
type certContext struct {
	DwCertEncodingType uint32
	PbCertEncoded      *byte
	CbCertEncoded      uint32
	PCertInfo          uintptr
	HCertStore         uintptr
}

// wintrust.h and wincrypt.h constants.
const (
	wtdUINone                 = 2
	wtdRevokeWholeChain       = 1
	wtdChoiceFile             = 1
	wtdStateActionVerify      = 1
	wtdStateActionClose       = 2
	wtdRevocationCheckChain   = 0x00000040
	wtdDisableMD2MD4          = 0x00002000
	trustENoSignature         = 0x800B0100
	trustEProviderUnknown     = 0x800B0001
	trustESubjectFormUnknown  = 0x800B0003
	trustESubjectNotTrusted   = 0x800B0004
	trustEBadDigest           = 0x80096010
	trustEExplicitDistrust    = 0x800B0111
	certEExpired              = 0x800B0101
	certEUntrustedRoot        = 0x800B0109
	certEChaining             = 0x800B010A
	certERevoked              = 0x800B010C
	certEWrongUsage           = 0x800B0110
	cryptERevocationOffline   = 0x80092013
	cryptENoRevocationCheck   = 0x80092012
	cryptEFileError           = 0x80092003
	cryptESecuritySettings    = 0x80092026
	trustESystemError         = 0x80096001
	trustECertSignature       = 0x80096004
	trustEActionUnknown       = 0x800B0002
	trustEFail                = 0x800B010B
	certEUntrustedTestRoot    = 0x800B010D
	certERevocationFailure    = 0x800B010E
	certEInvalidPolicy        = 0x800B0113
	certENoTrustedCertificate = 0x800B0112 // CERT_E_UNTRUSTEDCA
)

// SigStatus is the outcome of an Authenticode check. The zero value is
// SigInvalid so a forgotten assignment fails closed.
type SigStatus int

const (
	SigInvalid SigStatus = iota
	SigValid
	SigUnsigned
)

func (s SigStatus) String() string {
	switch s {
	case SigValid:
		return "valid"
	case SigUnsigned:
		return "unsigned"
	}
	return "invalid"
}

// PackageSignature is what the agent learned from WinVerifyTrust.
type PackageSignature struct {
	Status SigStatus
	// Signer is the subject CN of the leaf certificate of the verified chain
	// (set only when Status is SigValid).
	Signer string
	// SignerCNCount is how many CN attributes the leaf subject has; more
	// than one is refused. Zero means unknown and is treated as one.
	SignerCNCount int
	// Chain holds the thumbprints of the verified chain, leaf first.
	Chain []ChainCert
	// Code is the WinVerifyTrust return value.
	Code uint32
	// Reason explains a non-valid status.
	Reason string
}

var trustNames = map[uint32]string{
	trustENoSignature:         "TRUST_E_NOSIGNATURE: the package is not signed",
	trustEProviderUnknown:     "TRUST_E_PROVIDER_UNKNOWN",
	trustESubjectFormUnknown:  "TRUST_E_SUBJECT_FORM_UNKNOWN: not a signable package",
	trustESubjectNotTrusted:   "TRUST_E_SUBJECT_NOT_TRUSTED",
	trustEBadDigest:           "TRUST_E_BAD_DIGEST: the package was changed after it was signed",
	trustEExplicitDistrust:    "TRUST_E_EXPLICIT_DISTRUST: the signer is explicitly distrusted",
	certEExpired:              "CERT_E_EXPIRED",
	certEUntrustedRoot:        "CERT_E_UNTRUSTEDROOT: the chain ends in an untrusted root",
	certEChaining:             "CERT_E_CHAINING: no chain to a trusted root",
	certERevoked:              "CERT_E_REVOKED: a certificate in the chain is revoked",
	certEWrongUsage:           "CERT_E_WRONG_USAGE: the certificate is not for code signing",
	cryptERevocationOffline:   "CRYPT_E_REVOCATION_OFFLINE: revocation could not be checked",
	cryptENoRevocationCheck:   "CRYPT_E_NO_REVOCATION_CHECK",
	cryptEFileError:           "CRYPT_E_FILE_ERROR",
	cryptESecuritySettings:    "CRYPT_E_SECURITY_SETTINGS: blocked by local policy",
	trustESystemError:         "TRUST_E_SYSTEM_ERROR",
	trustECertSignature:       "TRUST_E_CERT_SIGNATURE",
	trustEActionUnknown:       "TRUST_E_ACTION_UNKNOWN",
	trustEFail:                "TRUST_E_FAIL",
	certEUntrustedTestRoot:    "CERT_E_UNTRUSTEDTESTROOT",
	certERevocationFailure:    "CERT_E_REVOCATION_FAILURE: revocation could not be checked",
	certEInvalidPolicy:        "CERT_E_INVALID_POLICY",
	certENoTrustedCertificate: "CERT_E_UNTRUSTEDCA",
}

// leafHex is the leaf thumbprint in hex, or "unknown".
func (s PackageSignature) leafHex() string {
	if len(s.Chain) == 0 {
		return "unknown"
	}
	return hex.EncodeToString(s.Chain[0].SHA256[:])
}

// classifyTrust maps a WinVerifyTrust return value to a status. Only 0 is
// valid and only TRUST_E_NOSIGNATURE is "unsigned"; everything else,
// including "revocation could not be checked", is invalid (fail closed).
func classifyTrust(code uint32) (SigStatus, string) {
	if code == 0 {
		return SigValid, ""
	}
	name, ok := trustNames[code]
	if !ok {
		name = "unknown WinVerifyTrust error"
	}
	reason := fmt.Sprintf("%s (0x%08X)", name, code)
	if code == trustENoSignature {
		return SigUnsigned, reason
	}
	return SigInvalid, reason
}
