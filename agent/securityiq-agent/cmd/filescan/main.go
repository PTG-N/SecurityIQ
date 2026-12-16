// Command siq-filescan scans files on the SecurityIQ server with the agent's
// own prevent engine (signed hash sets and the YARA subset), for the console's
// "scan uploaded files" action (decision 15, docs/agent/scope/detect.md).
//
// It is run by the API with fixed flags and no shell:
//
//	siq-filescan [-hash-set envelope.json] [-yara-set envelope.json] -- file...
//
// The envelopes are the exact ARTIFACT_KIND_HASH_SET / ARTIFACT_KIND_YARA_SET
// bytes the server pushes to agents. Their structure is checked
// (prevent.OpenPushedArtefact); publisher keys are optional (-key, base64),
// as on the agent. Output is one JSON document on stdout. Nothing in the
// input is executed: rules are data read by the matcher.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/securityiq/agent/internal/modules/prevent"
	"github.com/securityiq/agent/internal/sigkey"
)

const maxEnvelope = 64 << 20

type multi []string

func (m *multi) String() string     { return fmt.Sprint(*m) }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

// Output is what the API reads.
type Output struct {
	Format   string               `json:"format"`
	Versions []string             `json:"versions"`
	Results  []prevent.FileResult `json:"results"`
	Error    string               `json:"error,omitempty"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}

func run(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("siq-filescan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var hashSets, yaraSets, keys multi
	fs.Var(&hashSets, "hash-set", "signed hash_set envelope (repeatable)")
	fs.Var(&yaraSets, "yara-set", "signed yara_set envelope (repeatable)")
	fs.Var(&keys, "key", "publisher key, base64 Ed25519 or P-256 DER (repeatable)")
	maxMB := fs.Int64("max-file-mb", 64, "larger files are skipped")
	out := Output{Format: "securityiq.filescan/v1", Versions: []string{}, Results: []prevent.FileResult{}}
	fail := func(err error) int {
		out.Error = err.Error()
		_ = json.NewEncoder(stdout).Encode(out)
		return 2
	}
	if err := fs.Parse(args); err != nil {
		return fail(err)
	}
	if *maxMB < 1 || *maxMB > 1024 {
		return fail(errors.New("max-file-mb must be 1-1024"))
	}
	eng, err := buildEngine(hashSets, yaraSets, keys)
	if err != nil {
		return fail(err)
	}
	out.Versions = eng.Versions
	lim := prevent.Limits{MaxFileSize: *maxMB << 20, MaxScanBytes: *maxMB << 20}
	for _, f := range fs.Args() {
		out.Results = append(out.Results, eng.ScanFile(f, lim, nil))
	}
	if err := json.NewEncoder(stdout).Encode(out); err != nil {
		return 1
	}
	return 0
}

func buildEngine(hashSets, yaraSets, keyArgs []string) (*prevent.Engine, error) {
	if len(hashSets)+len(yaraSets) == 0 {
		return nil, errors.New("no signed hash or YARA set given; refusing to report files clean")
	}
	var keys []sigkey.PublicKey
	for _, k := range keyArgs {
		pk, err := prevent.ParseSigningKey(k)
		if err != nil {
			return nil, fmt.Errorf("key: %w", err)
		}
		keys = append(keys, pk)
	}
	eng := &prevent.Engine{Hashes: prevent.NewHashSet()}
	for _, f := range hashSets {
		a, err := open(f, keys, prevent.KindHashSet)
		if err != nil {
			return nil, err
		}
		if err := eng.Hashes.Add(a); err != nil {
			return nil, err
		}
		eng.Versions = append(eng.Versions, prevent.KindHashSet+":"+a.Version)
	}
	var srcs []prevent.RuleSource
	for _, f := range yaraSets {
		a, err := open(f, keys, prevent.KindYaraSet)
		if err != nil {
			return nil, err
		}
		srcs = append(srcs, prevent.RuleSource{Name: prevent.KindYaraSet + ":" + a.Version, Text: string(a.Payload)})
		eng.Versions = append(eng.Versions, prevent.KindYaraSet+":"+a.Version)
	}
	if len(srcs) > 0 {
		rs, err := prevent.CompileRules(srcs...)
		if err != nil {
			return nil, fmt.Errorf("compile rule sets: %w", err)
		}
		eng.Rules = rs
	}
	return eng, nil
}

func open(path string, keys []sigkey.PublicKey, kind string) (*prevent.Artefact, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxEnvelope+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxEnvelope {
		return nil, fmt.Errorf("%s: envelope larger than %d bytes", path, maxEnvelope)
	}
	a, err := prevent.OpenPushedArtefact(data, keys, kind)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return a, nil
}
