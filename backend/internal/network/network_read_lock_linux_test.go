package network

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestNetworkReadLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wan.lock")
	lock, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}

	calls := 0
	read := func() error {
		calls++
		return syscall.EWOULDBLOCK // A failure inside the read must not replay it.
	}
	started := time.Now()
	err = withNetworkReadLock(t.Context(), path, read)
	if !errors.Is(err, context.DeadlineExceeded) || calls != 0 || time.Since(started) > 2*time.Second {
		t.Fatalf("busy lock: error %v, reads %d", err, calls)
	}

	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(15*time.Millisecond, cancel)
	if err := withNetworkReadLock(ctx, path, read); !errors.Is(err, context.Canceled) || calls != 0 {
		t.Fatalf("cancelled wait: error %v, reads %d", err, calls)
	}

	unlocked := make(chan error, 1)
	time.AfterFunc(55*time.Millisecond, func() {
		unlocked <- syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	})
	err = withNetworkReadLock(t.Context(), path, read)
	if unlockErr := <-unlocked; unlockErr != nil {
		t.Fatal(unlockErr)
	}
	if !errors.Is(err, syscall.EWOULDBLOCK) || calls != 1 {
		t.Fatalf("short contention: error %v, reads %d", err, calls)
	}
	if err := withNetworkReadLock(t.Context(), filepath.Join(path, "missing"), read); err == nil || calls != 1 {
		t.Fatalf("invalid path: error %v, reads %d", err, calls)
	}
}
