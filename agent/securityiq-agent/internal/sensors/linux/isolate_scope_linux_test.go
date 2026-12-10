//go:build linux

package linux

import (
	"context"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"
)

// dialAs dials from the calling (locked) thread with its file-system uid
// set to uid, so the new socket is owned by uid (sk_uid, which nftables'
// "meta skuid" matches). setfsuid is per thread on Linux; it is restored
// before returning.
func dialAs(uid int, addr string) error {
	old, _, _ := syscall.RawSyscall(syscall.SYS_SETFSUID, uintptr(uid), 0, 0)
	defer syscall.RawSyscall(syscall.SYS_SETFSUID, old, 0, 0)
	c, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if c != nil {
		c.Close()
	}
	return err
}

// TestIsolationScopeLimitsAllowHostsToAgent (SR2-04): with the scope the
// respond module uses by default, an allowed host is reachable from the
// agent's uid only; another uid on the same endpoint is blocked, and the
// allowed host cannot open a connection in. Unscoped, both work.
func TestIsolationScopeLimitsAllowHostsToAgent(t *testing.T) {
	if _, err := FindNFT(); err != nil {
		t.Skip(err)
	}
	if syscall.Geteuid() != 0 {
		t.Skip("needs root")
	}
	host, peer := newNSThread(t), newNSThread(t)
	var err error
	host.do(func() { err = createVeth("siq-h2", "siq-p2", peer.fd) })
	if err != nil {
		t.Skip("cannot create veth: ", err)
	}
	hostIP, peerIP := netip.MustParsePrefix("10.98.0.1/24"), netip.MustParsePrefix("10.98.0.2/24")
	host.do(func() { err = linkUpWithAddr("siq-h2", hostIP) })
	if err == nil {
		peer.do(func() { err = linkUpWithAddr("siq-p2", peerIP) })
	}
	if err != nil {
		t.Fatal(err)
	}
	var soc, inbound net.Listener
	peer.do(func() { soc, err = net.Listen("tcp4", peerIP.Addr().String()+":8443") })
	if err == nil {
		host.do(func() { inbound, err = net.Listen("tcp4", hostIP.Addr().String()+":3389") })
	}
	if err != nil {
		t.Fatal(err)
	}
	defer soc.Close()
	defer inbound.Close()
	for _, ln := range []net.Listener{soc, inbound} {
		go func(ln net.Listener) {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}(ln)
	}
	const nobody = 65534
	allow := []netip.Prefix{netip.PrefixFrom(peerIP.Addr(), 32)}
	ctx := context.Background()
	fw := Firewall{Dir: t.TempDir(), Resolvers: func() []netip.Addr { return nil },
		CutFlows: func(func(netip.AddrPort, netip.AddrPort) bool) (int, error) { return 0, nil },
		Scope:    IsolationScope{HostUIDs: []uint32{0}, DNSUIDs: []uint32{0}}}
	host.do(func() { err = fw.Isolate(ctx, allow) })
	if err != nil {
		t.Fatalf("isolate: %v", err)
	}
	defer host.do(func() { _ = fw.Release(ctx) })
	var asAgent, asUser, in error
	host.do(func() {
		asAgent = dialAs(0, soc.Addr().String())
		asUser = dialAs(nobody, soc.Addr().String())
	})
	peer.do(func() { in = dialAs(0, inbound.Addr().String()) })
	if asAgent != nil {
		t.Errorf("agent uid blocked from an allowed host: %v", asAgent)
	}
	if asUser == nil {
		t.Error("SR2-04: another uid reached an allowed host while isolated")
	}
	if in == nil {
		t.Error("allowed host opened a connection in while scoped")
	}
	t.Logf("scoped: agent %v, other uid %v, inbound %v", asAgent, asUser, in)

	// allow_hosts_any_process: the pre-round-5 shape.
	fw.Scope = IsolationScope{}
	host.do(func() { err = fw.Isolate(ctx, allow) })
	if err != nil {
		t.Fatal(err)
	}
	host.do(func() { asUser = dialAs(nobody, soc.Addr().String()) })
	peer.do(func() { in = dialAs(0, inbound.Addr().String()) })
	if asUser != nil || in != nil {
		t.Errorf("unscoped: other uid %v, inbound %v; want both to work", asUser, in)
	}
}

func TestServiceUID(t *testing.T) {
	p := t.TempDir() + "/passwd"
	if err := os.WriteFile(p, []byte("root:x:0:0::/root:/bin/sh\nsystemd-resolve:x:991:991::/:/usr/sbin/nologin\nbad:x:zz:0::/:/bin/false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := passwdPath
	passwdPath = p
	defer func() { passwdPath = old }()
	if u, ok := ServiceUID("systemd-resolve"); !ok || u != 991 {
		t.Fatalf("%d %v", u, ok)
	}
	for _, n := range []string{"bad", "missing", "systemd"} {
		if _, ok := ServiceUID(n); ok {
			t.Errorf("%s found", n)
		}
	}
}
