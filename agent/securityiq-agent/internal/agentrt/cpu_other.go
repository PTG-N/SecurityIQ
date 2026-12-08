//go:build !linux && !darwin && !windows

package agentrt

// processCPUSeconds is unavailable here; the governor then enforces memory only.
func processCPUSeconds() float64 { return 0 }
