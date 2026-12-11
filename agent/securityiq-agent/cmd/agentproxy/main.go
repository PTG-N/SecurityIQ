// Command agentproxy is the mTLS front end for the LOCAL PILOT stack
// (deploy/local-pilot). It stands where HAProxy stands in
// docs/agent/DEPLOY-SERVER.md section 5, for one machine running Docker:
//
//   - terminates TLS for the agents with a server certificate for localhost
//     and the host's addresses;
//   - asks for a client certificate optionally (enrolment comes without one)
//     and verifies any certificate presented against the agent-control
//     device CA the API issues from;
//   - removes every X-Client-Cert-* header the client sent and sets
//     X-Client-Cert-Sha256 only for a verified certificate;
//   - sets X-Forwarded-For to the TCP peer (replacing any client value);
//   - forwards only /api/v1/agent-control/ and never .../admin/, streaming
//     request and response bodies, to the API over plain HTTP.
//
// The API trusts X-Client-Cert-Sha256 only from this proxy's address
// (AGENT_TRUSTED_PROXY_ADDRESSES) and checks the fingerprint against its
// own certificate table, so revocation is enforced by the API.
//
// "agentproxy pilot-init" generates the local pilot's keys, CAs and secrets
// (pilotinit.go). Standard library only; nothing here starts a process.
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
)

const usage = `agentproxy - mTLS front end for the SecurityIQ LOCAL PILOT (not for production)

Usage:
  agentproxy serve -listen :8443 -upstream http://security-api:8000 \
      -cert server.pem -key server-key.pem -client-ca device-ca.pem
  agentproxy pilot-init -state /state [-hosts a,b] [-api-uid N] [-proxy-uid N] [-db-uid N] [-host-uid N] [-agents DIR]
  agentproxy pilot-init -state /state -wipe
  agentproxy healthcheck [-addr 127.0.0.1:8443] [-ca file]
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if strings.EqualFold(os.Getenv("SECURITYIQ_ENV"), "production") || os.Getenv("NODE_ENV") == "production" {
		fmt.Fprintln(stderr, "agentproxy is the local pilot's proxy and refuses to run in production (use the HAProxy set-up in docs/agent/DEPLOY-SERVER.md)")
		return 2
	}
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "serve":
		err = cmdServe(ctx, args[1:], stdout)
	case "pilot-init":
		err = cmdPilotInit(args[1:], stdout)
	case "healthcheck":
		err = cmdHealthcheck(args[1:], stdout)
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "agentproxy:", err)
		return 1
	}
	return 0
}

func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}
