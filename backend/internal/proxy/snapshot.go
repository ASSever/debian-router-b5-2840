package proxy

import (
	"bytes"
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

// CheckSnapshotProfile checks the selected endpoints, not just the current
// catalog ID. A refresh of an unrelated source can legitimately change that
// ID. Preserve the active profile's numbering when checking a legacy catalog.
func CheckSnapshotProfile(catalog Subscription, p Profile, compiled []byte) error {
	lines, err := profileLines(p)
	if err != nil {
		return err
	}
	if len(lines) > 0 {
		if _, err = catalog.BindProfile(p); err != nil {
			return err
		}
	}
	byID := make(map[int]Server, len(catalog.Servers))
	for _, server := range catalog.Servers {
		if _, exists := byID[server.Line]; exists || server.Line < 1 {
			return ErrSubscriptionChanged
		}
		byID[server.Line] = server
	}
	change := ProfileChange{Profile: p}
	for _, line := range lines {
		id := line
		if p.SubscriptionID == catalog.LegacyRevision && catalog.LegacyIDs[line] != 0 {
			id = catalog.LegacyIDs[line]
		}
		server, ok := byID[id]
		if !ok {
			return ErrSubscriptionChanged
		}
		server.Line = line
		change.Servers = append(change.Servers, server)
	}
	want, err := CompileProfile(change)
	if err != nil || !bytes.Equal(bytes.TrimSpace(compiled), want) {
		return errors.New("profile generation conflict")
	}
	return nil
}
