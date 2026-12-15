//go:build windows && !(amd64 || arm64)

package firewall

// openWFP is nil on 32-bit Windows: the WFP structures are laid out for
// 64-bit only, so enforcement is unsupported there.
var openWFP func() (wfpEngine, error)
