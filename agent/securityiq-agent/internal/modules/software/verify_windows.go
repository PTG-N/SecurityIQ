package software

import (
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	"github.com/securityiq/agent/internal/modules/patch/lockedfile"
)

// Production PackageChecker: WinVerifyTrust for the Authenticode signer and
// the MSI Property table for the ProductCode. Every DLL is loaded by its
// absolute System32 path (no DLL search order).

var (
	kernel32                = syscall.NewLazyDLL("kernel32.dll") // a KnownDLL: always System32
	procGetSystemDirectoryW = kernel32.NewProc("GetSystemDirectoryW")

	system32 = systemDirectory()

	wintrust                           = syscall.NewLazyDLL(filepath.Join(system32, "wintrust.dll"))
	procWinVerifyTrust                 = wintrust.NewProc("WinVerifyTrust")
	procWTHelperProvDataFromStateData  = wintrust.NewProc("WTHelperProvDataFromStateData")
	procWTHelperGetProvSignerFromChain = wintrust.NewProc("WTHelperGetProvSignerFromChain")
	procWTHelperGetProvCertFromChain   = wintrust.NewProc("WTHelperGetProvCertFromChain")

	msi                      = syscall.NewLazyDLL(filepath.Join(system32, "msi.dll"))
	procMsiOpenDatabaseW     = msi.NewProc("MsiOpenDatabaseW")
	procMsiDatabaseOpenViewW = msi.NewProc("MsiDatabaseOpenViewW")
	procMsiViewExecute       = msi.NewProc("MsiViewExecute")
	procMsiViewFetch         = msi.NewProc("MsiViewFetch")
	procMsiRecordGetStringW  = msi.NewProc("MsiRecordGetStringW")
	procMsiCloseHandle       = msi.NewProc("MsiCloseHandle")
)

// systemDirectory returns System32, or "" (every DLL load then fails, which
// refuses the install).
func systemDirectory() string {
	buf := make([]uint16, syscall.MAX_PATH)
	n, _, _ := procGetSystemDirectoryW.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 || int(n) >= len(buf) {
		return ""
	}
	dir := syscall.UTF16ToString(buf[:n])
	if !filepath.IsAbs(dir) {
		return ""
	}
	return dir
}

type platformChecker struct{}

const invalidHandleValue = ^uintptr(0)

// Signature verifies the package with WINTRUST_ACTION_GENERIC_VERIFY_V2: no
// UI, revocation checked for the whole chain, MD2/MD4 refused. The open,
// write-locked handle is passed in WINTRUST_FILE_INFO.hFile so the bytes
// verified are the bytes held. The state is always closed afterwards.
func (platformChecker) Signature(f *lockedfile.File) (PackageSignature, error) {
	if system32 == "" {
		return PackageSignature{}, errors.New("cannot locate the System32 directory")
	}
	if err := procWinVerifyTrust.Find(); err != nil {
		return PackageSignature{}, err
	}
	path, err := syscall.UTF16PtrFromString(f.Path())
	if err != nil {
		return PackageSignature{}, err
	}
	fi := &wintrustFileInfo{PcwszFilePath: path, HFile: f.File().Fd()}
	fi.CbStruct = uint32(unsafe.Sizeof(*fi))
	wd := &wintrustData{
		DwUIChoice:          wtdUINone,
		FdwRevocationChecks: wtdRevokeWholeChain,
		DwUnionChoice:       wtdChoiceFile,
		PFile:               fi,
		DwStateAction:       wtdStateActionVerify,
		DwProvFlags:         wtdRevocationCheckChain | wtdDisableMD2MD4,
	}
	wd.CbStruct = uint32(unsafe.Sizeof(*wd))
	action := new(winGUID)
	*action = actionGenericVerifyV2

	r, _, _ := procWinVerifyTrust.Call(invalidHandleValue, uintptr(unsafe.Pointer(action)), uintptr(unsafe.Pointer(wd)))
	defer func() {
		wd.DwStateAction = wtdStateActionClose
		procWinVerifyTrust.Call(invalidHandleValue, uintptr(unsafe.Pointer(action)), uintptr(unsafe.Pointer(wd)))
		runtime.KeepAlive(fi)
		runtime.KeepAlive(path)
		runtime.KeepAlive(f)
	}()
	code := uint32(r)
	status, reason := classifyTrust(code)
	sig := PackageSignature{Status: status, Code: code, Reason: reason}
	if status != SigValid {
		return sig, nil
	}
	ders, err := chainDER(wd.HWVTStateData)
	if err == nil {
		sig.Signer, sig.SignerCNCount, sig.Chain, err = signerFromChain(ders)
	}
	if err != nil {
		// Verified, but the signer cannot be named: fail closed.
		return PackageSignature{Status: SigInvalid, Code: code, Reason: "cannot read the signer: " + err.Error()}, nil
	}
	return sig, nil
}

// chainDER copies the DER encoding of every certificate in the primary
// signer's verified chain (CRYPT_PROVIDER_SGNR.pasCertChain, leaf first)
// out of the WinVerifyTrust state data. The copies stay valid after the
// state is closed.
func chainDER(state uintptr) ([][]byte, error) {
	if state == 0 {
		return nil, errors.New("no WinVerifyTrust state")
	}
	prov, _, _ := procWTHelperProvDataFromStateData.Call(state)
	if prov == 0 {
		return nil, errors.New("WTHelperProvDataFromStateData returned nothing")
	}
	sp, _, _ := procWTHelperGetProvSignerFromChain.Call(prov, 0, 0, 0)
	if sp == 0 {
		return nil, errors.New("WTHelperGetProvSignerFromChain returned nothing")
	}
	sgnr := *(**cryptProviderSgnr)(unsafe.Pointer(&sp))
	if uintptr(sgnr.CbStruct) < unsafe.Offsetof(sgnr.DwError)+4 {
		return nil, fmt.Errorf("unexpected CRYPT_PROVIDER_SGNR size %d", sgnr.CbStruct)
	}
	if sgnr.DwError != 0 {
		return nil, fmt.Errorf("signer error 0x%08X", sgnr.DwError)
	}
	n := sgnr.CsCertChain
	if n == 0 {
		return nil, errors.New("signer has no certificate chain")
	}
	if n > maxChainCerts {
		return nil, fmt.Errorf("signer chain has %d certificates (at most %d)", n, maxChainCerts)
	}
	out := make([][]byte, 0, n)
	for i := uint32(0); i < n; i++ {
		cp, _, _ := procWTHelperGetProvCertFromChain.Call(sp, uintptr(i))
		if cp == 0 {
			return nil, fmt.Errorf("WTHelperGetProvCertFromChain(%d) returned nothing", i)
		}
		cert := *(**cryptProviderCertHead)(unsafe.Pointer(&cp))
		if cert.PCert == 0 {
			return nil, fmt.Errorf("certificate %d of the chain is missing", i)
		}
		ctx := *(**certContext)(unsafe.Pointer(&cert.PCert))
		size := ctx.CbCertEncoded
		if ctx.PbCertEncoded == nil || size == 0 || size > maxCertDERSize {
			return nil, fmt.Errorf("certificate %d of the chain has an unexpected encoding (%d bytes)", i, size)
		}
		out = append(out, append([]byte(nil), unsafe.Slice(ctx.PbCertEncoded, size)...))
	}
	return out, nil
}

const (
	errorSuccess    = 0
	errorMoreData   = 234
	errorNoMoreItem = 259
	maxMSIRows      = 20000
)

// MSIProperties reads ProductCode, ProductName, ProductVersion and
// Manufacturer from the Property table, opening the database read-only. The
// query is a fixed string. The locked handle stays open, so the file read
// here is the file that was hashed and verified.
func (platformChecker) MSIProperties(f *lockedfile.File) (MSIProperties, error) {
	if system32 == "" {
		return MSIProperties{}, errors.New("cannot locate the System32 directory")
	}
	if err := procMsiOpenDatabaseW.Find(); err != nil {
		return MSIProperties{}, err
	}
	path, err := syscall.UTF16PtrFromString(f.Path())
	if err != nil {
		return MSIProperties{}, err
	}
	var db uint32
	// szPersist = MSIDBOPEN_READONLY (0).
	if r, _, _ := procMsiOpenDatabaseW.Call(uintptr(unsafe.Pointer(path)), 0, uintptr(unsafe.Pointer(&db))); r != errorSuccess {
		return MSIProperties{}, fmt.Errorf("MsiOpenDatabaseW: error %d", r)
	}
	defer procMsiCloseHandle.Call(uintptr(db))
	q, _ := syscall.UTF16PtrFromString("SELECT `Property`, `Value` FROM `Property`")
	var view uint32
	if r, _, _ := procMsiDatabaseOpenViewW.Call(uintptr(db), uintptr(unsafe.Pointer(q)), uintptr(unsafe.Pointer(&view))); r != errorSuccess {
		return MSIProperties{}, fmt.Errorf("MsiDatabaseOpenViewW: error %d", r)
	}
	defer procMsiCloseHandle.Call(uintptr(view))
	if r, _, _ := procMsiViewExecute.Call(uintptr(view), 0); r != errorSuccess {
		return MSIProperties{}, fmt.Errorf("MsiViewExecute: error %d", r)
	}
	var props MSIProperties
	for i := 0; ; i++ {
		if i >= maxMSIRows {
			return MSIProperties{}, errors.New("MSI Property table is too large")
		}
		var rec uint32
		r, _, _ := procMsiViewFetch.Call(uintptr(view), uintptr(unsafe.Pointer(&rec)))
		if r == errorNoMoreItem {
			break
		}
		if r != errorSuccess {
			return MSIProperties{}, fmt.Errorf("MsiViewFetch: error %d", r)
		}
		name, err1 := msiRecordString(rec, 1)
		value, err2 := msiRecordString(rec, 2)
		procMsiCloseHandle.Call(uintptr(rec))
		if err1 != nil || err2 != nil {
			return MSIProperties{}, errors.Join(err1, err2)
		}
		switch name {
		case "ProductCode":
			props.ProductCode = value
		case "ProductName":
			props.ProductName = value
		case "ProductVersion":
			props.ProductVersion = value
		case "Manufacturer":
			props.Manufacturer = value
		}
	}
	runtime.KeepAlive(path)
	runtime.KeepAlive(q)
	return props, nil
}

func msiRecordString(rec uint32, field int) (string, error) {
	buf := make([]uint16, 256)
	for tries := 0; tries < 3; tries++ {
		n := uint32(len(buf))
		r, _, _ := procMsiRecordGetStringW.Call(uintptr(rec), uintptr(field), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)))
		switch r {
		case errorSuccess:
			if int(n) > len(buf) {
				return "", errors.New("MsiRecordGetStringW overran")
			}
			return syscall.UTF16ToString(buf[:n]), nil
		case errorMoreData:
			if n > 1<<16 {
				return "", errors.New("MSI property value too long")
			}
			buf = make([]uint16, n+1)
		default:
			return "", fmt.Errorf("MsiRecordGetStringW: error %d", r)
		}
	}
	return "", errors.New("MsiRecordGetStringW: buffer did not settle")
}
