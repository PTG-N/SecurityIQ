package collect

import (
	"bytes"
	"context"
	"os/exec"
	"strings"
	"time"
)

// cmdTimeout bounds every probe. A hung probe must degrade one fact table,
// never the whole sweep.
const cmdTimeout = 8 * time.Second

// run executes a read-only probe and returns trimmed stdout.
func run(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, name, args...)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	err := cmd.Run()
	text := strings.TrimSpace(out.String())
	if err != nil {
		// Several probes signal state through a non-zero exit (spctl, csrutil).
		// Callers interpret the text; the error is advisory.
		if text == "" {
			text = strings.TrimSpace(errBuf.String())
		}
		return text, err
	}
	return text, nil
}

// have reports whether a binary exists on PATH.
func have(bin string) bool {
	_, err := exec.LookPath(bin)
	return err == nil
}

func contains(haystack, needle string) bool {
	return strings.Contains(strings.ToLower(haystack), strings.ToLower(needle))
}

// funcCollector adapts a plain function into a Collector.
type funcCollector struct {
	name string
	fn   func() ([]Row, error)
}

func (f funcCollector) Name() string             { return f.name }
func (f funcCollector) Collect() ([]Row, error)  { return f.fn() }

func collector(name string, fn func() ([]Row, error)) Collector {
	return funcCollector{name: name, fn: fn}
}

func onOff(on bool) string {
	if on {
		return "on"
	}
	return "off"
}
