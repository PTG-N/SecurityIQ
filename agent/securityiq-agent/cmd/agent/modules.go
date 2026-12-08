package main

import "github.com/securityiq/agent/internal/module"

// laneModules lists the capability modules built by the lanes. The core lane
// adds each one here when its lane branch is merged into
// feature/endpoint-agent; a lane never edits this file.
func laneModules() []module.Module {
	return []module.Module{}
}
