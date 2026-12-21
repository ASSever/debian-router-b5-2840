package main

import (
	"encoding/binary"
	"golang.org/x/sys/unix"
	"os"
	"syscall"
)

// systemd can grant a DynamicUser read access through a named ACL. The
// group bits then represent the ACL mask, not the owning group's access.
func serviceCredential(path string, st os.FileInfo) bool {
	stat, ok := st.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || st.Mode().Perm() != 0440 {
		return false
	}
	var acl [44]byte
	n, err := unix.Getxattr(path, "system.posix_acl_access", acl[:])
	if err != nil || n != len(acl) || binary.LittleEndian.Uint32(acl[:]) != 2 {
		return false
	}
	const unset = ^uint32(0)
	for i, entry := range [][3]uint32{{1, 4, unset}, {2, 4, uint32(os.Geteuid())}, {4, 0, unset}, {16, 4, unset}, {32, 0, unset}} {
		b := acl[4+i*8:]
		if uint32(binary.LittleEndian.Uint16(b)) != entry[0] || uint32(binary.LittleEndian.Uint16(b[2:])) != entry[1] || binary.LittleEndian.Uint32(b[4:]) != entry[2] {
			return false
		}
	}
	return true
}
