package main

import (
	"io"
	"log"
	"testing"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/modules/posture"
)

// Every merged module registers together: unique names, one owner per
// command, and every edr_delegate response action has an owner.
func TestAllModulesRegister(t *testing.T) {
	r := module.NewRegistry(log.New(io.Discard, "", 0))
	if err := r.Register(&posture.Module{}); err != nil {
		t.Fatal(err)
	}
	for _, m := range laneModules() {
		if err := r.Register(m); err != nil {
			t.Fatalf("register %s: %v", m.Name(), err)
		}
	}
	owned := map[command.Type]bool{}
	for _, c := range r.Commands() {
		owned[c] = true
	}
	for _, c := range []command.Type{command.TerminateProcess, command.BlockProcess, command.QuarantineFile,
		command.BlockHash, command.IsolateEndpoint, command.ScanPath, command.InstallPatches} {
		if !owned[c] {
			t.Errorf("no module handles %s", c)
		}
	}
}
