// Package containers is the container image inventory module (decision 15,
// lane vulnmgmt; docs/agent/CONTRACTS.md "Container image inventory").
//
// On COLLECT_CONTAINER_IMAGES it reads the docker overlay2 and
// containers-storage image stores of a Linux host, finds each image's OS
// release and package database (dpkg or apk; rpm is reported as not
// available) and emits container_inventory events for the server's CVE
// matching. It is read-only: it contacts no daemon, runs nothing, follows
// no symlink inside an image, and changes nothing on the device.
package containers

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

// Name is the module name in events, health and CONTRACTS.md.
const Name = "containers"

// maxPartBytes keeps one event's raw_event well under the server's 64 KiB.
const (
	maxPartBytes    = 40 << 10
	maxPartPackages = 300
	maxParts        = 200
)

var scanIDRe = regexp.MustCompile(`^cis-[0-9a-f]{24}$`)

// fixtureRoot, when set by a containersfixture build, replaces "/".
var fixtureRoot func() string

// Module implements module.Module and module.CommandHandler.
type Module struct {
	mu     sync.Mutex
	rt     module.Runtime
	health module.Health
	root   string
	busy   bool
}

// New returns the module.
func New() *Module { return &Module{root: "/"} }

// Name implements module.Module.
func (m *Module) Name() string { return Name }

// Supported implements module.Module (supported_linux.go / supported_other.go).
func (m *Module) Supported() error { return supported() }

// Start implements module.Module. Nothing runs in the background.
func (m *Module) Start(_ context.Context, rt module.Runtime) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rt = rt
	if fixtureRoot != nil {
		if r := fixtureRoot(); r != "" {
			m.root = r
		}
	}
	m.health = module.Health{State: module.Healthy, Since: time.Now()}
	return nil
}

// Stop implements module.Module.
func (m *Module) Stop(context.Context) error { return nil }

// Health implements module.Module.
func (m *Module) Health() module.Health {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.health.State == "" {
		return module.Health{State: module.Healthy, Since: time.Now()}
	}
	return m.health
}

// Handles implements module.CommandHandler.
func (m *Module) Handles() []command.Type { return []command.Type{command.CollectContainerImages} }

// Execute implements module.CommandHandler for a VERIFIED command.
func (m *Module) Execute(ctx context.Context, c command.Command) command.Result {
	res := command.Result{CommandID: c.ID, Type: c.Type, Module: Name}
	if c.Type != command.CollectContainerImages {
		res.Status, res.Detail = command.Unsupported, "not a containers command"
		return res
	}
	if err := supported(); err != nil {
		res.Status, res.Detail = command.Failed, err.Error()
		return res
	}
	scanID := c.Params["scanId"]
	if !scanIDRe.MatchString(scanID) {
		res.Status, res.Detail = command.Failed, "scanId is not a container scan key"
		return res
	}
	m.mu.Lock()
	rt, root := m.rt, m.root
	if rt == nil {
		m.mu.Unlock()
		res.Status, res.Detail = command.Failed, "module not started"
		return res
	}
	if m.busy {
		m.mu.Unlock()
		res.Status, res.Detail = command.Failed, "a container inventory is already running"
		return res
	}
	m.busy = true
	m.mu.Unlock()
	defer func() { m.mu.Lock(); m.busy = false; m.mu.Unlock() }()

	out, err := Collect(ctx, rt, Reader{Root: root}, scanID)
	if err != nil {
		res.Status, res.Detail = command.Failed, err.Error()
		return res
	}
	res.Status = command.Succeeded
	res.Detail = out.detail()
	res.Output = map[string]interface{}{"images": out.Images, "complete": out.Complete, "emitted_parts": out.Parts}
	return res
}

// Outcome summarises one collection.
type Outcome struct {
	Images   int
	Parts    int
	Complete bool
	Stores   []StoreReport
	Errors   []string
}

func (o Outcome) detail() string {
	if o.Complete {
		return "container image inventory sent"
	}
	return "container image inventory sent, incomplete"
}

// Collect discovers, inspects and emits. It fails only when no store could
// be read at all; budget pressure skips the remaining images (incomplete).
func Collect(ctx context.Context, rt module.Runtime, r Reader, scanID string) (Outcome, error) {
	images, stores, truncated := r.Discover()
	out := Outcome{Stores: stores, Complete: !truncated}
	readable := false
	for _, s := range stores {
		if s.State == StateRead {
			readable = true
		}
		if s.State == StateUnreadable {
			out.Complete = false
		}
	}
	if !readable {
		allAbsent := true
		for _, s := range stores {
			if s.State == StateUnreadable {
				allAbsent = false
			}
		}
		if !allAbsent {
			return out, errors.New("no container image store could be read")
		}
	}
	var ids []string
	for i, img := range images {
		if ctx.Err() != nil {
			out.Complete = false
			out.Errors = append(out.Errors, "stopped before every image was read")
			break
		}
		if i > 0 && !rt.Budget().Allow() {
			// Give the governor a moment, once, then stop if still over.
			select {
			case <-ctx.Done():
			case <-time.After(2 * time.Second):
			}
			if !rt.Budget().Allow() {
				out.Complete = false
				out.Errors = append(out.Errors, "resource budget reached: remaining images skipped")
				break
			}
		}
		img.Inspect()
		parts := splitPackages(img.Packages)
		if len(parts) > maxParts {
			parts = parts[:maxParts]
			out.Complete = false
			out.Errors = append(out.Errors, "image "+img.ID[:12]+": package list truncated")
		}
		for p, pkgs := range parts {
			raw := map[string]interface{}{
				"scan_id": scanID, "kind": "image", "image_id": img.ID, "part": p + 1, "parts": len(parts),
				"store": img.Store, "repo_tags": nonNil(img.RepoTags), "created": img.Created, "os": img.OS,
				"package_db": img.PackageDB, "packages_available": img.PackagesAvailable, "reason": img.Reason,
				"packages": pkgs,
			}
			if err := emit(rt, raw); err != nil {
				out.Complete = false
				out.Errors = append(out.Errors, "image "+img.ID[:12]+": "+err.Error())
				break
			}
			out.Parts++
		}
		ids = append(ids, img.ID)
		out.Images++
	}
	sum := map[string]interface{}{
		"scan_id": scanID, "kind": "summary", "images": nonNil(ids), "complete": out.Complete, "truncated": truncated,
		"stores": out.Stores, "errors": nonNil(out.Errors),
	}
	if err := emit(rt, sum); err != nil {
		return out, errors.New("summary not queued: " + err.Error())
	}
	out.Parts++
	return out, nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// splitPackages chunks the package list by count and encoded size. An image
// without packages still gets one (empty) part.
func splitPackages(pkgs []Package) [][]Package {
	if len(pkgs) == 0 {
		return [][]Package{{}}
	}
	var out [][]Package
	var cur []Package
	size := 0
	for _, p := range pkgs {
		b, _ := json.Marshal(p)
		if len(cur) > 0 && (len(cur) >= maxPartPackages || size+len(b) > maxPartBytes) {
			out = append(out, cur)
			cur, size = nil, 0
		}
		cur = append(cur, p)
		size += len(b) + 1
	}
	return append(out, cur)
}

// emit round-trips raw through JSON so the event carries plain maps, then
// queues it.
func emit(rt module.Runtime, raw map[string]interface{}) error {
	b, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	var plain map[string]interface{}
	if err := json.Unmarshal(b, &plain); err != nil {
		return err
	}
	now := time.Now().UTC()
	return rt.Emit(events.Event{
		ID: events.NewID(now), Type: events.ContainerInventory, Severity: events.SevInfo, OccurredAt: now,
		DeviceID: rt.DeviceID(), Module: Name, Raw: plain,
	})
}
