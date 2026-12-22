package module

import "sort"

// ArtefactWatcher is optional: a module that reads pushed artefacts through
// VerifiedArtefacts may implement it to be told, right after the agent
// installed and verified a new version, instead of waiting for its next
// poll (lane ti: the indicator set reaches prevent, webfilter and firewall
// within seconds). ArtefactInstalled must not block; it only schedules a
// re-read, which still goes through VerifiedArtefacts (the call itself
// carries no data and grants nothing).
type ArtefactWatcher interface {
	ArtefactInstalled(kind, version string)
}

// ArtefactInstalled tells every ArtefactWatcher about a newly installed
// module-readable artefact. A panicking watcher is logged and the others
// are still told.
func (r *Registry) ArtefactInstalled(kind, version string) {
	r.mu.RLock()
	names := append([]string(nil), r.order...)
	r.mu.RUnlock()
	sort.Strings(names)
	for _, name := range names {
		w, ok := r.get(name).(ArtefactWatcher)
		if !ok {
			continue
		}
		_ = r.guard(name, func() error { w.ArtefactInstalled(kind, version); return nil })
	}
}
