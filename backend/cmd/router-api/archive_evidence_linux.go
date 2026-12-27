package main

import (
	"os"
	"syscall"
)

func ownedArchive(st os.FileInfo) bool { return privateFile(st, uint32(os.Geteuid())) }
func ownedArchiveDir(st os.FileInfo) bool {
	return st.Mode() == os.ModeDir|0700 && st.Sys().(*syscall.Stat_t).Uid == uint32(os.Geteuid())
}
func ownedCredential(st os.FileInfo) bool {
	return (st.Mode() == 0400 || st.Mode() == 0600) && st.Sys().(*syscall.Stat_t).Uid == uint32(os.Geteuid()) && st.Sys().(*syscall.Stat_t).Nlink == 1
}
func backupAvailable(dir string) *uint64 {
	st, err := os.Lstat(dir)
	if err != nil || !ownedArchiveDir(st) {
		return nil
	}
	var fs syscall.Statfs_t
	if syscall.Statfs(dir, &fs) != nil || fs.Bsize <= 0 {
		return nil
	}
	size := fs.Bavail * uint64(fs.Bsize)
	return &size
}
