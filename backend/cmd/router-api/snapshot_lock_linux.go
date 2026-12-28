package main

import (
	"os"
	"syscall"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/coordgate"
)

// Use the directory inode so there is no lock file to replace during restore.
// Ordinary API writes and feed refresh share it. A snapshot is exclusive.
func stateBarrier(exclusive bool) (func(), error) {
	unlock, err := lockState(proxyStateDirectory(), exclusive)
	if err == nil && coordgate.Blocked() {
		unlock()
		return nil, errCoordinatorPending
	}
	return unlock, err
}

func lockState(path string, exclusive bool) (func(), error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	mode := syscall.LOCK_SH
	if exclusive {
		mode = syscall.LOCK_EX
	}
	if err = syscall.Flock(int(f.Fd()), mode|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errSnapshotBusy
	}
	return func() { f.Close() }, nil
}
