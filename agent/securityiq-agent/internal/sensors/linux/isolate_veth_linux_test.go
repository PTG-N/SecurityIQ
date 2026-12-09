//go:build linux

package linux

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"syscall"
	"testing"
	"time"
)

// This file runs isolation for real between two private network namespaces
// joined by a veth pair: "host" (the isolated endpoint) and "peer" (a C2
// server stand-in). Nothing touches the machine's own namespace.

func nlAttr(typ uint16, payload []byte) []byte {
	l := 4 + len(payload)
	b := make([]byte, (l+3)&^3)
	binary.NativeEndian.PutUint16(b[0:], uint16(l))
	binary.NativeEndian.PutUint16(b[2:], typ)
	copy(b[4:], payload)
	return b
}

func cstrBytes(s string) []byte { return append([]byte(s), 0) }

func ifinfomsg(index int32, flags, change uint32) []byte {
	b := make([]byte, 16)
	b[0] = syscall.AF_UNSPEC
	binary.NativeEndian.PutUint32(b[4:], uint32(index))
	binary.NativeEndian.PutUint32(b[8:], flags)
	binary.NativeEndian.PutUint32(b[12:], change)
	return b
}

// rtnl sends one request in the calling thread's namespace and waits for
// its acknowledgement.
func rtnl(typ uint16, flags uint16, body []byte) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	msg := make([]byte, 16+len(body))
	ne := binary.NativeEndian
	ne.PutUint32(msg[0:], uint32(len(msg)))
	ne.PutUint16(msg[4:], typ)
	ne.PutUint16(msg[6:], syscall.NLM_F_REQUEST|syscall.NLM_F_ACK|flags)
	ne.PutUint32(msg[8:], 1)
	copy(msg[16:], body)
	if err := syscall.Sendto(fd, msg, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 8192)
	n, _, err := syscall.Recvfrom(fd, buf, 0)
	if err != nil {
		return err
	}
	if n < 20 || ne.Uint16(buf[4:]) != syscall.NLMSG_ERROR {
		return errors.New("rtnetlink: no ack")
	}
	if e := int32(ne.Uint32(buf[16:])); e != 0 {
		return fmt.Errorf("rtnetlink type %d: %w", typ, syscall.Errno(-e))
	}
	return nil
}

func createVeth(name, peer string, peerNS int) error {
	peerInfo := append(ifinfomsg(0, 0, 0), nlAttr(syscall.IFLA_IFNAME, cstrBytes(peer))...)
	ns := make([]byte, 4)
	binary.NativeEndian.PutUint32(ns, uint32(peerNS))
	peerInfo = append(peerInfo, nlAttr(28 /* IFLA_NET_NS_FD */, ns)...)
	data := nlAttr(1 /* VETH_INFO_PEER */, peerInfo)
	linkinfo := append(nlAttr(1 /* IFLA_INFO_KIND */, []byte("veth")), nlAttr(2 /* IFLA_INFO_DATA */, data)...)
	body := ifinfomsg(0, 0, 0)
	body = append(body, nlAttr(syscall.IFLA_IFNAME, cstrBytes(name))...)
	body = append(body, nlAttr(18 /* IFLA_LINKINFO */, linkinfo)...)
	return rtnl(syscall.RTM_NEWLINK, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, body)
}

func linkUpWithAddr(name string, addr netip.Prefix) error {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	if err := rtnl(syscall.RTM_NEWLINK, 0, ifinfomsg(int32(ifc.Index), syscall.IFF_UP, syscall.IFF_UP)); err != nil {
		return err
	}
	a := addr.Addr().As4()
	body := make([]byte, 8)
	body[0], body[1] = syscall.AF_INET, byte(addr.Bits())
	binary.NativeEndian.PutUint32(body[4:], uint32(ifc.Index))
	body = append(body, nlAttr(syscall.IFA_LOCAL, a[:])...)
	body = append(body, nlAttr(syscall.IFA_ADDRESS, a[:])...)
	return rtnl(syscall.RTM_NEWADDR, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, body)
}

// nsThread is a goroutine locked to an OS thread in its own namespace;
// do runs fn there.
type nsThread struct {
	work chan func()
	fd   int
}

func newNSThread(t *testing.T) *nsThread {
	t.Helper()
	n := &nsThread{work: make(chan func())}
	ready := make(chan error)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread dies with the goroutine
		if err := syscall.Unshare(syscall.CLONE_NEWNET); err != nil {
			ready <- err
			return
		}
		fd, err := syscall.Open("/proc/thread-self/ns/net", syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
		if err != nil {
			ready <- err
			return
		}
		n.fd = fd
		ready <- nil
		for fn := range n.work {
			fn()
		}
		syscall.Close(fd)
	}()
	if err := <-ready; err != nil {
		t.Skip("cannot create network namespace: ", err)
	}
	t.Cleanup(func() { close(n.work) })
	return n
}

func (n *nsThread) do(fn func()) {
	done := make(chan struct{})
	n.work <- func() { defer close(done); fn() }
	<-done
}

// TestIsolationResetsEstablishedConnections: a TCP connection opened before
// ISOLATE_ENDPOINT to a host that is not on the allow list is reset at the
// endpoint's next send, and new connections fail; a connection to an
// allowed host keeps working; release restores everything.
func TestIsolationResetsEstablishedConnections(t *testing.T) {
	if _, err := FindNFT(); err != nil {
		t.Skip(err)
	}
	host, peer := newNSThread(t), newNSThread(t)
	var err error
	host.do(func() { err = createVeth("siq-h", "siq-p", peer.fd) })
	if err != nil {
		t.Skip("cannot create veth: ", err)
	}
	hostIP, peerIP := netip.MustParsePrefix("10.99.0.1/24"), netip.MustParsePrefix("10.99.0.2/24")
	host.do(func() { err = linkUpWithAddr("siq-h", hostIP) })
	if err != nil {
		t.Fatal(err)
	}
	peer.do(func() { err = linkUpWithAddr("siq-p", peerIP) })
	if err != nil {
		t.Fatal(err)
	}

	// The peer runs two echo servers: c2 (not allowed) and soc (allowed
	// in the second half).
	var c2, soc net.Listener
	peer.do(func() {
		c2, err = net.Listen("tcp4", peerIP.Addr().String()+":4444")
		if err == nil {
			soc, err = net.Listen("tcp4", peerIP.Addr().String()+":8443")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	defer soc.Close()
	echo := func(ln net.Listener) {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}
	go echo(c2)
	go echo(soc)

	roundTrip := func(c net.Conn) error {
		c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write([]byte("ping")); err != nil {
			return err
		}
		b := make([]byte, 4)
		_, err := io.ReadFull(c, b)
		return err
	}
	var conn net.Conn
	host.do(func() {
		conn, err = net.DialTimeout("tcp4", c2.Addr().String(), 3*time.Second)
		if err == nil {
			err = roundTrip(conn)
		}
	})
	if err != nil {
		t.Fatalf("before isolation: %v", err)
	}
	defer conn.Close()

	ctx := context.Background()
	var closed int
	var cutErr error
	fw := Firewall{Dir: t.TempDir(), Resolvers: func() []netip.Addr { return nil },
		OnCut: func(n int, err error) { closed, cutErr = n, err }}
	host.do(func() { err = fw.Isolate(ctx, []netip.Prefix{netip.MustParsePrefix("192.0.2.10/32")}) })
	if err != nil {
		t.Fatalf("isolate: %v", err)
	}
	if errors.Is(cutErr, ErrDestroyUnsupported) {
		t.Logf("SOCK_DESTROY unsupported here (%v): checking the flow is blocked only", cutErr)
	} else if cutErr != nil || closed != 1 {
		t.Errorf("flow cut: closed %d, err %v; want 1 (the C2 connection)", closed, cutErr)
	}
	start := time.Now()
	host.do(func() { err = roundTrip(conn) })
	switch {
	case err == nil:
		t.Fatal("established C2 connection still carries data after isolation")
	case cutErr == nil && !errors.Is(err, syscall.ECONNABORTED) && !errors.Is(err, syscall.EPIPE):
		t.Fatalf("established C2 connection after isolation: %v, want ECONNABORTED", err)
	}
	t.Logf("C2 connection after isolation: %v (after %v)", err, time.Since(start).Round(time.Millisecond))
	host.do(func() {
		var c net.Conn
		c, err = net.DialTimeout("tcp4", c2.Addr().String(), 2*time.Second)
		if c != nil {
			c.Close()
		}
	})
	if err == nil {
		t.Fatal("new connection to a non-allowed host succeeded while isolated")
	}
	t.Logf("new connection while isolated: %v", err)

	// Allowed host: an existing connection survives a re-isolation that
	// adds it to the allow list.
	host.do(func() { err = fw.Release(ctx) })
	if err != nil {
		t.Fatal(err)
	}
	var keep net.Conn
	host.do(func() {
		keep, err = net.DialTimeout("tcp4", soc.Addr().String(), 3*time.Second)
		if err == nil {
			err = roundTrip(keep)
		}
	})
	if err != nil {
		t.Fatalf("after release: %v", err)
	}
	defer keep.Close()
	host.do(func() { err = fw.Isolate(ctx, []netip.Prefix{netip.PrefixFrom(peerIP.Addr(), 32)}) })
	if err != nil {
		t.Fatal(err)
	}
	host.do(func() { err = roundTrip(keep) })
	if err != nil {
		t.Fatalf("connection to an allowed host broken by isolation: %v", err)
	}
	host.do(func() { err = fw.Release(ctx) })
	if err != nil {
		t.Fatal(err)
	}
	t.Log("C2 connection reset, allowed connection kept")
}
