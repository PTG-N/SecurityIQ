//go:build !linux && !windows && !darwin

package collect

// platformCollectors: none on other platforms; Supported reports why and
// every command is answered unsupported.
func platformCollectors() map[string]collectorFunc { return map[string]collectorFunc{} }
