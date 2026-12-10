package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
)

// cmdInterrupt asks a process to stop cleanly, as Ctrl+C would: SIGINT on
// Linux and macOS; on Windows, a Ctrl+Break to the process's own console
// (Go programs treat it as os.Interrupt). windows-soak.ps1 uses it to stop
// the background agent and devcp it started, so they run their shutdown
// (ETW session, firewall filters, spool flush) instead of being killed.
//
// It is a test convenience with no more power than the user already has:
// it signals a process id the caller names, and nothing else.
func cmdInterrupt(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("interrupt", flag.ContinueOnError)
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: devcp interrupt <pid>")
	}
	pid, err := strconv.Atoi(pos[0])
	if err != nil || pid <= 0 {
		return fmt.Errorf("interrupt: %q is not a process id", pos[0])
	}
	if err := interruptProcess(pid); err != nil {
		return fmt.Errorf("interrupt %d: %v", pid, err)
	}
	fmt.Fprintf(out, "interrupt sent to process %d\n", pid)
	return nil
}
