package proxy

import (
	"context"
	"errors"
	"os"
)

// LockSnapshot serializes capture with profile writers and recovery. The
// installation lock already excludes creation of the initial configuration.
func LockSnapshot(ctx context.Context) (func(), error) {
	info, err := os.Lstat(ProfileStatePath)
	if errors.Is(err, os.ErrNotExist) {
		return func() {}, nil
	}
	if err != nil || !info.IsDir() {
		return nil, ErrProfileUnavailable
	}
	return lockProfiles(ctx, ProfileStatePath)
}
