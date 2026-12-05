package network

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

const RestoreNetworkHold = "var/lib/debian-router-agent/restore-network"

// RestoredNetworkHeld protects the running policy during a disk restore and
// until a later boot loads the restored networkd configuration.
func RestoredNetworkHeld() bool {
	return restoredNetworkHeld(filepath.Dir(staticWANStatePath))
}

func restoredNetworkHeld(parent string) bool {
	if _, err := os.Lstat(filepath.Join(parent, "restore-journal.json")); !errors.Is(err, os.ErrNotExist) {
		return true
	}
	saved, err := os.ReadFile(filepath.Join(parent, filepath.Base(RestoreNetworkHold)))
	if err != nil {
		return !errors.Is(err, os.ErrNotExist)
	}
	boot, err := currentBoot()
	return err != nil || strings.TrimSpace(string(saved)) == boot
}

func CurrentRestoreBoot() (string, error) { return currentBoot() }
