//go:build linux

package network

import (
	"errors"
	"os"
	"syscall"
)

func withInstalledNetworkLock(operation func() error) error {
	return withExistingLock("/run/lock/debian-router-install.lock", operation)
}

// Read-only projections may not create or repair a missing lock.
func withExistingLock(path string, operation func() error) error {
	lock, err := os.Open(path)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return ErrStaticWANPending
		}
		return err
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	return operation()
}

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

// WithSystemMaintenance serializes a system write with installations and
// network transactions. Never queue a reboot behind an in-flight change.
func (m *StaticWANManager) WithSystemMaintenance(change func() error) error {
	return m.withMaintenanceLocks(func() error {
		if err := m.SystemMaintenanceReady(); err != nil {
			return err
		}
		return change()
	})
}

// WithVPNStop serializes withdrawal of an existing local VPN permission.
// A pending network decision must not authorize a start or prevent a stop.
// The VPN owner verifies the installed generation and leaves denies intact.
func (m *StaticWANManager) WithVPNStop(change func() error) error {
	return m.withMaintenanceLocks(change)
}

func (m *StaticWANManager) withMaintenanceLocks(change func() error) error {
	f, err := os.Open("/run/lock/debian-router-install.lock")
	if err != nil {
		return err
	}
	defer f.Close()
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	return withFileLockMode(wanLockPath(m.statePath), syscall.LOCK_EX|syscall.LOCK_NB, change)
}
