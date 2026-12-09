//go:build linux

package linux

import (
	"syscall"
)

// Filesystem magic numbers (linux/magic.h and the filesystems' sources) of
// network and FUSE filesystems. A FIM root on one of them is refused.
var remoteFS = map[int64]string{
	0x6969:     "nfs",
	0x517B:     "smb",
	0xFF534D42: "cifs",
	0xFE534D42: "smb2",
	0x65735546: "fuse",
	0x01021997: "9p",
	0x5346414F: "afs",
	0x6B414653: "afs",
	0x00C36400: "ceph",
	0x47504653: "gpfs",
	0x0BD00BD0: "lustre",
	0x564C:     "ncp",
	0x7461636F: "ocfs2",
	0x01161970: "gfs2",
	0x013111A8: "ibrix",
	0xAAD7AAEA: "panfs",
	0x19830326: "fhgfs",
}

// localFS reports whether p is on a local filesystem. When statfs fails the
// answer is "not local" (fail closed) with the error as the type.
func localFS(p string) (bool, string) {
	t, err := statfsType(p)
	if err != nil {
		return false, "statfs: " + err.Error()
	}
	if name, remote := remoteFS[t&0xFFFFFFFF]; remote {
		return false, name
	}
	return true, ""
}

// statfsType returns the filesystem magic of p; tests replace it.
var statfsType = func(p string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(p, &st); err != nil {
		return 0, err
	}
	return int64(st.Type), nil
}

func devOf(p string) uint64 {
	var st syscall.Stat_t
	if err := syscall.Stat(p, &st); err != nil {
		return 0
	}
	return uint64(st.Dev)
}
