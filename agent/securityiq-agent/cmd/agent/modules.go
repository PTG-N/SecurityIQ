package main

import (
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/modules/access"
	"github.com/securityiq/agent/internal/modules/appcontrol"
	"github.com/securityiq/agent/internal/modules/assist"
	"github.com/securityiq/agent/internal/modules/bitlocker"
	"github.com/securityiq/agent/internal/modules/collect"
	cfgmod "github.com/securityiq/agent/internal/modules/config"
	"github.com/securityiq/agent/internal/modules/containers"
	"github.com/securityiq/agent/internal/modules/devicecontrol"
	"github.com/securityiq/agent/internal/modules/dlp"
	"github.com/securityiq/agent/internal/modules/experience"
	"github.com/securityiq/agent/internal/modules/firewall"
	"github.com/securityiq/agent/internal/modules/inventory"
	"github.com/securityiq/agent/internal/modules/netdetect"
	"github.com/securityiq/agent/internal/modules/patch"
	"github.com/securityiq/agent/internal/modules/prevent"
	"github.com/securityiq/agent/internal/modules/ransomguard"
	"github.com/securityiq/agent/internal/modules/respond"
	"github.com/securityiq/agent/internal/modules/software"
	"github.com/securityiq/agent/internal/modules/telemetry"
	"github.com/securityiq/agent/internal/modules/webfilter"
)

// laneModules lists the capability modules built by the lanes. The core lane
// adds each one here when its lane branch is merged into
// feature/endpoint-agent; a lane never edits this file.
//
// A module whose platform implementation is missing reports `unsupported`
// at start-up instead of failing the agent.
func laneModules() []module.Module {
	return []module.Module{
		telemetry.New(),     // windows + linux lanes
		respond.New(),       // windows + linux lanes
		prevent.New(),       // prevent lane
		inventory.New(),     // prevent lane
		patch.New(),         // patch lane
		software.New(),      // patch lane
		collect.New(),       // collect lane
		access.New(),        // ztna lane (decision 14)
		webfilter.New(),     // ztna lane (decision 14)
		devicecontrol.New(), // devctl lane (decision 14, batch F1)
		cfgmod.New(),        // cfgenf lane (decision 14, batch F3); serve.go wires its rule bundle and posture trigger
		firewall.New(),      // hostfw lane (decision 14, batch F2)
		experience.New(),    // dem lane (decision 14, batch D1)
		netdetect.New(),     // netdata lane (decision 15)
		dlp.New(),           // netdata lane (decision 15)
		assist.New(),        // rassist lane (decision 14, batch D2): view-only remote assistance
		containers.New(),    // vulnmgmt lane (decision 15): container image inventory, Linux
		appcontrol.New(),    // appctl lane (decision 17, SME EPP-01): Windows App Control, audit then enforce
		bitlocker.New(),     // bitransom lane (decision 17, SME MGT-02.1): BitLocker status and recovery-key escrow
		ransomguard.New(),   // bitransom lane (decision 17, SME EPP-04): ransomware guard, stops the process tree
	}
}
