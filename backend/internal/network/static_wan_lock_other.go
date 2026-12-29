//go:build !linux

package network

import (
	"errors"
	"os"
	"sync"
)

var staticWANTestLock sync.Mutex

func withExistingLock(_ string, _ func() error) error {
	return errors.New("network projection requires Linux")
}

func withInstalledNetworkLock(operation func() error) error {
	return operation()
}

func withSharedFileLock(_ string, operation func() error) error {
	if !staticWANTestLock.TryLock() {
		return errors.New("WAN configuration is busy")
	}
	defer staticWANTestLock.Unlock()
	return operation()
}

func withFileLock(path string, operation func() error) error {
	lock, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	staticWANTestLock.Lock()
	defer staticWANTestLock.Unlock()
	return operation()
}

func (m *StaticWANManager) WithVPNStop(change func() error) error {
	return m.WithSystemMaintenance(change)
}

func (m *StaticWANManager) WithSystemMaintenance(change func() error) error {
	return errors.New("system maintenance requires Linux")
}
