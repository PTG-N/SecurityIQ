//go:build linux

package main

import (
	"net"
	"os"
)

// notifyReady tells systemd (Type=notify) that every module has started, so
// a recorded isolation is back in force before network-pre.target. It writes
// one fixed string to the socket systemd created; it reads and runs nothing.
func notifyReady() {
	sendNotify(os.Getenv("NOTIFY_SOCKET"), "READY=1")
}

func sendNotify(path, msg string) {
	if path == "" {
		return
	}
	if path[0] == '@' { // abstract namespace
		path = "\x00" + path[1:]
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		return
	}
	defer c.Close()
	_, _ = c.Write([]byte(msg))
}
