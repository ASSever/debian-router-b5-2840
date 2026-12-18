package proxy

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

const stateFile = "proxy-subscription.json"

var (
	ErrServerNotFound      = errors.New("server_not_found")
	ErrSubscriptionChanged = errors.New("subscription_changed")
)

// ReadServer resolves an opaque member ID against the displayed revision.
// Pre-migration callers can still use the original line on the original revision.
func ReadServer(directory, id string, member int) (Server, error) {
	state, err := LoadCatalog(directory)
	if err != nil {
		return Server{}, err
	}
	if state.Report.ID == "" {
		return Server{}, ErrServerNotFound
	}
	if state.Report.ID != id {
		return Server{}, ErrSubscriptionChanged
	}
	if id == state.LegacyRevision && state.LegacyIDs[member] != 0 {
		member = state.LegacyIDs[member]
	}
	for _, server := range state.Servers {
		if server.Line == member {
			return server, nil
		}
	}
	return Server{}, ErrServerNotFound
}

func ReadReport(directory string) (Report, error) {
	state, err := LoadCatalog(directory)
	return state.Report, err
}

// Save atomically replaces the subscription. The temporary file is created with mode 0600.
func Save(directory string, subscription Subscription) error {
	staged, err := os.CreateTemp(directory, ".proxy-subscription-*")
	if err != nil {
		return err
	}
	defer os.Remove(staged.Name())
	defer staged.Close()
	if err := json.NewEncoder(staged).Encode(subscription); err != nil {
		return err
	}
	if err := staged.Sync(); err != nil {
		return err
	}
	if err := staged.Close(); err != nil {
		return err
	}
	if err := os.Rename(staged.Name(), filepath.Join(directory, stateFile)); err != nil {
		return err
	}
	return syncProfileDirectory(directory)
}
