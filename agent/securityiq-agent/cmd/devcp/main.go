// Command devcp is a TEST control plane for the SecurityIQ endpoint agent.
//
// It lets someone run the real agent on a disposable VM without the NestJS
// SecurityIQ server: the agent enrols against devcp over mTLS, and the
// person issues signed catalogue commands and policies from devcp's command
// line. See README.md in this folder.
//
// Safety: loopback only unless -i-understand-this-is-a-test-server; refuses
// to run when SECURITYIQ_ENV=production; generates its own keys (never takes
// keys from the network); issues only catalogue commands, checked with the
// agent's own command.Verifier; never weakens an agent check.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

const usage = `devcp - SecurityIQ TEST control plane (NOT FOR PRODUCTION)

Usage:
  devcp serve   [-dir D] [-addr 127.0.0.1:8443] [-host NAME]... [-key p256|ed25519] [-token T]
  devcp devices [-dir D]
  devcp posture [<device|first>] [-json]   (latest posture report: summary and failing rules)
  devcp send    <device|first> <COMMAND_TYPE> [key=value ...] [-wait 60] [-lifetime 10m]
  devcp policy  <device|first> <file.json> [-wait 60]
  devcp package add <softwareId> <file.msi> --product-code {GUID} --name NAME [--version V] [--publisher P]
  devcp update  <device|first> <ARTIFACT_KIND_...> <version>
  devcp rotate-key [-not-before +1m]   (new command key; agents switch at not_before, old key accepted 24 h more)
  devcp results [-n 20] [-json]
  devcp events  [-n 20] [-f] [-type TYPE] [-json]
  devcp uploads [-json]   (artefact bundles uploaded by COLLECT_ARTEFACT)
  devcp upload get <command_id> <out-file>
  devcp token   (prints the current enrolment token)
  devcp status  [-json]   (agent URL, CA path, token, devices, module health, event counts by type)
  devcp types   (lists the command catalogue)
  devcp interrupt <pid>   (stop a process cleanly: Ctrl+Break to its console on Windows, SIGINT elsewhere)

Every subcommand takes -dir (default ./devcp-state). The CLI talks to the
running "devcp serve" through its loopback admin API.
In "send", expiresAt=+10m is turned into the Unix time 10 minutes from now.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// run is main without os.Exit, for tests.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if err := refuseProduction(); err != nil {
		fmt.Fprintln(stderr, "devcp:", err)
		return 1
	}
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(stdout, usage)
		return 2
	}
	cmd, rest := args[0], args[1:]
	var err error
	switch cmd {
	case "serve":
		err = cmdServe(ctx, rest, stdout)
	case "devices":
		err = cmdDevices(rest, stdout)
	case "posture":
		err = cmdPosture(rest, stdout)
	case "send":
		err = cmdSend(rest, stdout)
	case "policy":
		err = cmdPolicy(rest, stdout)
	case "package":
		err = cmdPackage(rest, stdout)
	case "update":
		err = cmdUpdate(rest, stdout)
	case "rotate-key":
		err = cmdRotateKey(rest, stdout)
	case "results":
		err = cmdResults(ctx, rest, stdout)
	case "events":
		err = cmdEvents(ctx, rest, stdout)
	case "uploads":
		err = cmdUploads(rest, stdout)
	case "upload":
		err = cmdUpload(rest, stdout)
	case "token":
		err = cmdToken(rest, stdout)
	case "status":
		err = cmdStatus(rest, stdout)
	case "interrupt":
		err = cmdInterrupt(rest, stdout)
	case "types":
		cmdTypes(stdout)
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
	if err != nil {
		if e, ok := err.(exitError); ok {
			return int(e)
		}
		fmt.Fprintln(stderr, "devcp:", err)
		return 1
	}
	return 0
}

// exitError ends run with a status code after the command printed why.
type exitError int

func (e exitError) Error() string { return fmt.Sprintf("exit %d", int(e)) }

// parseArgs parses flags that may appear before, between or after the
// positional arguments, and returns the positionals.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func cmdServe(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stdout)
	var o serveOptions
	var hosts multiFlag
	fs.StringVar(&o.Dir, "dir", "devcp-state", "state directory (keys, logs, artefacts)")
	fs.StringVar(&o.Addr, "addr", "127.0.0.1:8443", "agent API listen address")
	fs.StringVar(&o.AdminAddr, "admin-addr", "127.0.0.1:8444", "admin API listen address (loopback only)")
	fs.Var(&hosts, "host", "extra server certificate name (repeatable)")
	fs.StringVar(&o.KeyAlg, "key", "p256", "command key type on first run: p256 or ed25519")
	fs.StringVar(&o.Token, "token", "", "enrolment token (default: random)")
	fs.BoolVar(&o.AllowNonLoopback, "i-understand-this-is-a-test-server", false, "allow a non-loopback -addr")
	fs.DurationVar(&o.PollHold, "poll", 25*time.Second, "how long a session long poll is held")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return fmt.Errorf("serve takes no arguments, got %v", pos)
	}
	o.Hosts = hosts
	o.Out = stdout
	// Tokens are printed only to an interactive terminal; redirected output
	// (logs, the soak scripts' send-back folders) never holds one.
	o.HideTokens = !isTerminal(stdout)
	s, err := newServer(o)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	return s.Serve(ctx)
}
