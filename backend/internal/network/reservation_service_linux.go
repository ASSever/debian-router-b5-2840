package network

import (
	"os"
	"syscall"
)

func hostsOwner(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == os.Geteuid() && int(stat.Gid) == os.Getegid() && stat.Nlink == 1
}
