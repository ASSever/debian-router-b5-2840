//go:build linux

package network

import (
	"os"
	"syscall"
)

func withFileLock(path string, operation func() error) error {
	return withFileLockMode(path, syscall.LOCK_EX, operation)
}

func withSharedFileLock(path string, operation func() error) error {
	return withFileLockMode(path, syscall.LOCK_SH|syscall.LOCK_NB, operation)
}

func withFileLockMode(path string, mode int, operation func() error) error {
	lock, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), mode); err != nil {
		return err
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	return operation()
}
