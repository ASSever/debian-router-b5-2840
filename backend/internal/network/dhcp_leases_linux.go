package network

import (
	"errors"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

func ReadLANDHCPLeaseFile() (LANDHCPLeases, error) {
	// A rewrite can occur during the read. Try once more before reporting an
	// unavailable snapshot instead of treating a partial rewrite as current.
	for range 2 {
		leases, err := readLANDHCPLeaseFile(lanLeaseFile)
		if !errors.Is(err, errLANDHCPLeaseFileChanged) {
			return leases, err
		}
	}
	return LANDHCPLeases{}, ErrLANDHCPLeasesUnavailable
}

var errLANDHCPLeaseFileChanged = errors.New("LAN lease file changed during read")

func readLANDHCPLeaseFile(path string) (LANDHCPLeases, error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if errors.Is(err, unix.ENOENT) {
		return LANDHCPLeases{Entries: []LANDHCPLease{}, ObservedAt: time.Now().UTC()}, nil
	}
	if err != nil {
		return LANDHCPLeases{}, ErrLANDHCPLeasesUnavailable
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	before, err := file.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Size() > maxLANLeaseFileBytes {
		return LANDHCPLeases{}, ErrLANDHCPLeasesUnavailable
	}
	data, err := io.ReadAll(io.LimitReader(file, maxLANLeaseFileBytes+1))
	if err != nil || len(data) > maxLANLeaseFileBytes {
		return LANDHCPLeases{}, ErrLANDHCPLeasesUnavailable
	}
	after, err := file.Stat()
	if err != nil {
		return LANDHCPLeases{}, ErrLANDHCPLeasesUnavailable
	}
	if before.Size() != int64(len(data)) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return LANDHCPLeases{}, errLANDHCPLeaseFileChanged
	}
	now, updated := time.Now().UTC(), after.ModTime().UTC()
	entries, skipped := parseLANDHCPLeases(data, now)
	return LANDHCPLeases{Entries: entries, ObservedAt: now, SourceUpdatedAt: &updated, SkippedRows: skipped}, nil
}
