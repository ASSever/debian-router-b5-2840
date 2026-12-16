package network

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestReadLANDHCPLeaseFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsmasq.leases")
	missing, err := readLANDHCPLeaseFile(path)
	if err != nil || missing.Entries == nil || len(missing.Entries) != 0 || missing.SourceUpdatedAt != nil {
		t.Fatalf("unexpected missing file snapshot: %+v (%v)", missing, err)
	}
	if err := os.WriteFile(path, []byte("0 02:00:00:00:00:02 192.0.2.200 * *\n"), 0600); err != nil {
		t.Fatal(err)
	}
	stamp := time.Unix(1700000000, 0)
	if err := os.Chtimes(path, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	snapshot, err := readLANDHCPLeaseFile(path)
	if err != nil || len(snapshot.Entries) != 1 || snapshot.SourceUpdatedAt == nil || !snapshot.SourceUpdatedAt.Equal(stamp) {
		t.Fatalf("unexpected lease snapshot: %+v (%v)", snapshot, err)
	}
	link := path + ".link"
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readLANDHCPLeaseFile(link); err != ErrLANDHCPLeasesUnavailable {
		t.Fatalf("symlink returned %v", err)
	}
	fifo := path + ".fifo"
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readLANDHCPLeaseFile(fifo); err != ErrLANDHCPLeasesUnavailable {
		t.Fatalf("FIFO returned %v", err)
	}
}
