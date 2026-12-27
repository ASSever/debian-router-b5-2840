package proxy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadSnapshotLock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".lock")
	read := func() error { return nil }
	if withSnapshotRead(filepath.Join(dir, "missing"), read) != nil || withSnapshotRead(dir, read) != nil {
		t.Fatal("pristine installation")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("created lock")
	}
	if err := withSnapshotRead(dir, func() error { return os.WriteFile(path, nil, 0600) }); err == nil {
		t.Fatal("missed first writer")
	}
	release, err := lockProfiles(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if withSnapshotRead(dir, read) == nil {
		t.Fatal("writer active")
	}
	release()
	if err := withSnapshotRead(dir, read); err != nil {
		t.Fatal(err)
	}
	if os.Remove(path) != nil || os.Symlink("/dev/null", path) != nil {
		t.Fatal("fixture")
	}
	if withSnapshotRead(dir, read) == nil {
		t.Fatal("followed symlink")
	}
}
