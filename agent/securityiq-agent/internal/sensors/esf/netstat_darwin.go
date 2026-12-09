//go:build darwin

package esf

import (
	"fmt"
	"sync"
	"syscall"
	"unsafe"
)

// pcblist_n has an OID_AUTO number that differs between macOS releases, so
// the MIB is looked up by name once. syscall.Sysctl(name) is not used for
// the value: it returns a string and drops a trailing NUL byte, which would
// cut the last byte of the binary record stream.
var (
	mibMu    sync.Mutex
	mibCache = map[string][]int32{}
)

// sysctlNameToMIB is sysctlnametomib(3): sysctl {CTL_SYSCTL=0,
// sysctl.name2oid=3} with the name as the "new" value. It is a lookup and
// changes nothing.
func sysctlNameToMIB(name string) ([]int32, error) {
	mibMu.Lock()
	defer mibMu.Unlock()
	if m, ok := mibCache[name]; ok {
		return m, nil
	}
	var out [12]int32 // CTL_MAXNAME
	n := uintptr(len(out) * 4)
	nb := []byte(name)
	if err := rawSysctlNew([]int32{0, 3}, (*byte)(unsafe.Pointer(&out[0])), &n, &nb[0], uintptr(len(nb))); err != nil {
		return nil, fmt.Errorf("sysctl %s: %w", name, err)
	}
	m := append([]int32(nil), out[:n/4]...)
	mibCache[name] = m
	return m, nil
}

// ReadSockets reads net.inet.<proto>.pcblist_n (proto "tcp" or "udp") and
// parses it. No privileges are needed: it is what netstat -an reads. The
// list covers IPv4 and IPv6 sockets.
func ReadSockets(proto string) ([]Socket, error) {
	if proto != "tcp" && proto != "udp" {
		return nil, fmt.Errorf("pcblist_n: unknown protocol %q", proto)
	}
	name := "net.inet." + proto + ".pcblist_n"
	mib, err := sysctlNameToMIB(name)
	if err != nil {
		return nil, err
	}
	b, err := sysctlBytes(mib)
	if err != nil {
		if err == syscall.ENOENT {
			return nil, fmt.Errorf("%s: not present on this macOS", name)
		}
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return ParsePcblistN(b, proto)
}
