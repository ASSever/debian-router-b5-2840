package main

import (
	"os"
	"syscall"
)

// Outside the API's id-mapped mount, require the private directory,
// single link, 0600 and matching dynamic UID and GID of the schedule.
func snapshotSchedule(dir string) (archiveSchedule, error) {
	if os.Geteuid() != 0 || dir != factoryState && dir != transferState {
		return loadSchedule(dir)
	}
	v, err := serviceFile("schedule")
	if err != nil {
		return archiveSchedule{}, err
	}
	if !v.Exists {
		return archiveSchedule{Revision: "initial", Hours: 24, Keep: 7, MiB: 128}, nil
	}
	var s archiveSchedule
	if strictServiceJSON(v.Data, &s) != nil || s.Revision == "" || !s.valid() {
		return s, errInvalidArchive
	}
	return s, nil
}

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
