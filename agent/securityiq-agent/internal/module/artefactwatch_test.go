package module_test

import (
	"testing"

	"github.com/securityiq/agent/internal/module"
)

type artWatcher struct {
	fake
	got   []string
	panic bool
}

func (w *artWatcher) ArtefactInstalled(kind, version string) {
	if w.panic {
		panic("boom")
	}
	w.got = append(w.got, kind+"/"+version)
}

func TestArtefactInstalledReachesWatchers(t *testing.T) {
	r := module.NewRegistry(quiet())
	bad := &artWatcher{fake: fake{name: "a-bad"}, panic: true}
	good := &artWatcher{fake: fake{name: "b-good"}}
	plain := &fake{name: "c-plain"}
	for _, m := range []module.Module{bad, good, plain} {
		if err := r.Register(m); err != nil {
			t.Fatal(err)
		}
	}
	r.ArtefactInstalled(module.ArtefactIndicatorSet, "1.2")
	if len(good.got) != 1 || good.got[0] != "ARTIFACT_KIND_INDICATOR_SET/1.2" {
		t.Fatalf("watcher told %v (a panicking watcher must not stop the others)", good.got)
	}
}
