//go:build !linux && !windows && !darwin

package config

func platformBackends() map[string]Backend { return nil }
