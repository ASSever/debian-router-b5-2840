package network

import (
	"context"
	"errors"
	"syscall"
	"time"
)

// Short background reconciliations also take wan.lock. Wait only for entry
// into a status read. Never replay a read or queue a mutation.
func withNetworkReadLock(ctx context.Context, path string, read func() error) error {
	wait, cancel := context.WithTimeout(ctx, 550*time.Millisecond)
	defer cancel()
	for {
		if err := wait.Err(); err != nil {
			return err
		}
		entered := false
		err := withSharedFileLock(path, func() error {
			entered = true
			return read()
		})
		if entered || !errors.Is(err, syscall.EWOULDBLOCK) {
			return err
		}
		select {
		case <-wait.Done():
			return wait.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}
