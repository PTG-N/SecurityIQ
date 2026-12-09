//go:build amd64 || arm64

package wfp

import "unsafe"

// Compile-time layout checks for 64-bit targets (Windows SDK sizes for x64
// and ARM64). A mismatch fails the build, including cross-builds such as
// GOOS=windows GOARCH=arm64. TestLayout checks every offset at run time.
var (
	_ [unsafe.Sizeof(Value0{}) - 16]byte
	_ [16 - unsafe.Sizeof(Value0{})]byte
	_ [unsafe.Sizeof(Provider0{}) - 64]byte
	_ [64 - unsafe.Sizeof(Provider0{})]byte
	_ [unsafe.Sizeof(SubLayer0{}) - 72]byte
	_ [72 - unsafe.Sizeof(SubLayer0{})]byte
	_ [unsafe.Sizeof(FilterCondition0{}) - 40]byte
	_ [40 - unsafe.Sizeof(FilterCondition0{})]byte
	_ [unsafe.Sizeof(Filter0{}) - 200]byte
	_ [200 - unsafe.Sizeof(Filter0{})]byte
	_ [unsafe.Offsetof(Filter0{}.Action) - 128]byte
	_ [128 - unsafe.Offsetof(Filter0{}.Action)]byte
	_ [unsafe.Offsetof(Filter0{}.ProviderContext) - 152]byte
	_ [152 - unsafe.Offsetof(Filter0{}.ProviderContext)]byte
	_ [unsafe.Offsetof(Filter0{}.EffectiveWeight) - 184]byte
	_ [184 - unsafe.Offsetof(Filter0{}.EffectiveWeight)]byte
	_ [unsafe.Sizeof(ByteBlob{}) - 16]byte
	_ [16 - unsafe.Sizeof(ByteBlob{})]byte
)

// Is64 is true where these structures match the Windows API.
const Is64 = true
