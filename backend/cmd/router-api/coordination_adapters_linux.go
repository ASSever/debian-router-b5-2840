package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/database"
)

// The fixed rehearsal fits in three bounded files, two atomic journal
// replacements and a reserve for cancellation even on a small filesystem.
const maxCoordImage = 1 << 20

func roomForRehearsal(path string) bool {
	var stat syscall.Statfs_t
	return syscall.Statfs(path, &stat) == nil && stat.Bsize > 0 && stat.Bavail >= uint64(8*maxCoordImage/int64(stat.Bsize)+1) && stat.Ffree >= 16
}

func rehearsalDB(ctx context.Context, id string) ([]byte, error) {
	db, err := database.Open(":memory:")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if _, err = conn.ExecContext(ctx, "INSERT INTO settings (key,value) VALUES ('rehearsal.id',?)", id); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err = snapshotBackupDB(ctx, conn, &buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func fixtureFile(owner, id string) []byte {
	switch owner {
	case "wan":
		return []byte("# " + id + "\n[Network]\nDHCP=ipv4\n")
	case "lan":
		return []byte("# " + id + "\n[Network]\nAddress=192.0.2.1/24\n")
	}
	return nil
}

// Scratch files are private and uncommitted until the prepared journal
// is published. A killed writer can leave only these known partial names.
func writeCoordImage(path string, data []byte) error {
	if len(data) == 0 || len(data) > maxCoordImage {
		return errCoordSnapshot
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err = f.Write(data); err != nil {
		return err
	}
	return f.Sync()
}

func (c rehearsal) capture(ctx context.Context, j *coordJournal) error {
	if err := c.checkpoint("journal"); err != nil {
		return err
	}
	if err := os.Mkdir(c.work(), 0700); err != nil {
		return err
	}
	if err := syncCoordDir(c.dir); err != nil {
		return err
	}
	for _, owner := range j.Order {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := c.checkpoint("copy-" + owner); err != nil {
			return err
		}
		data := fixtureFile(owner, j.ID)
		if owner == "devices" {
			var err error
			data, err = rehearsalDB(ctx, j.ID)
			if err != nil {
				return err
			}
		}
		if err := writeCoordImage(filepath.Join(c.work(), owner), data); err != nil {
			return err
		}
		j.Hashes = append(j.Hashes, fmt.Sprintf("%x", sha256.Sum256(data)))
		if err := c.checkpoint("saved-" + owner); err != nil {
			return err
		}
	}
	if err := syncCoordDir(c.work()); err != nil {
		return err
	}
	if err := c.verify(ctx, j); err != nil {
		return err
	}
	return c.checkpoint("last-adapter")
}

func (c rehearsal) verify(ctx context.Context, j *coordJournal) error {
	info, err := os.Lstat(c.work())
	if err != nil || !coordOwned(info, true) {
		return errCoordRecovery
	}
	files, err := os.ReadDir(c.work())
	if err != nil || len(files) != len(j.Order) {
		return errCoordRecovery
	}
	for i, owner := range j.Order {
		data, err := readCoordBytes(filepath.Join(c.work(), owner), maxCoordImage)
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != j.Hashes[i] {
			return errCoordRecovery
		}
		if owner == "devices" {
			settings, err := database.ReadRestoreSettings(ctx, data, 2)
			if err != nil || settings["rehearsal.id"] != j.ID {
				return errCoordRecovery
			}
		} else if !bytes.Equal(data, fixtureFile(owner, j.ID)) {
			return errCoordRecovery
		}
	}
	return ctx.Err()
}
