//go:build linux

package proxy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// The installer can provision a direct profile before the first writer
// creates .lock. That writer must leave the lock in place. Check again
// after the read so the export cannot span its first acquisition.
func WithSnapshotRead(read func() error) error {
	return withSnapshotRead(ProfileStatePath, read)
}

func withSnapshotRead(root string, read func() error) error {
	return withProfileRead(root, false, read)
}

// WithPreparationRead requires an existing locked generation before
// publishing any durable intent. Post-facto checks alone cannot fence the
// very first profile writer.
func WithPreparationRead(read func() error) error {
	return withProfileRead(ProfileStatePath, true, read)
}

// WithGenerationWrite takes the existing lock exclusively and never
// creates a missing generation during preflight.
func WithGenerationWrite(write func() error) error {
	return withProfileLock(ProfileStatePath, true, unix.LOCK_EX, write)
}
func withProfileRead(root string, requireLock bool, read func() error) error {
	return withProfileLock(root, requireLock, unix.LOCK_SH, read)
}
func withProfileLock(root string, requireLock bool, mode int, read func() error) error {
	dir, err := os.Lstat(root)
	if errors.Is(err, os.ErrNotExist) && !requireLock {
		if err := read(); err != nil {
			return err
		}
		if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
			return ErrProfileUnavailable
		}
		return nil
	}
	if err != nil || !dir.IsDir() {
		return ErrProfileUnavailable
	}
	path := filepath.Join(root, ".lock")
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	var lock os.FileInfo
	if err == nil {
		defer f.Close()
		lock, err = f.Stat()
		if err != nil || !lock.Mode().IsRegular() || unix.Flock(int(f.Fd()), mode|unix.LOCK_NB) != nil {
			return ErrProfileUnavailable
		}
	} else if requireLock || !errors.Is(err, os.ErrNotExist) {
		return ErrProfileUnavailable
	}
	if requireLock {
		if _, err := os.Lstat(filepath.Join(root, "pending")); !errors.Is(err, os.ErrNotExist) {
			return ErrProfileUnavailable
		}
	}
	if err := read(); err != nil {
		return err
	}
	if current, err := os.Lstat(root); err != nil || !os.SameFile(dir, current) {
		return ErrProfileUnavailable
	}
	current, err := os.Lstat(path)
	if lock == nil && errors.Is(err, os.ErrNotExist) || lock != nil && err == nil && os.SameFile(lock, current) {
		return nil
	}
	return ErrProfileUnavailable
}

func lockProfiles(ctx context.Context, root string) (func(), error) {
	return lockFile(ctx, filepath.Join(root, ".lock"))
}

func lockFile(ctx context.Context, path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err == nil {
			return func() { f.Close() }, nil
		} else if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			f.Close()
			return nil, err
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-tick.C:
		}
	}
}
