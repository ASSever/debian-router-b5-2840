package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/database"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

var errSnapshotBusy = errors.New("configuration changed or busy")

type snapshotFormat struct {
	Version       int       `json:"version"`
	CreatedAt     time.Time `json:"created_at"`
	SourceSchema  int       `json:"source_schema"`
	ArchiveSchema int       `json:"archive_schema"`
	Revision      string    `json:"revision"`
	Included      []string  `json:"included"`
	Excluded      []string  `json:"excluded"`
}

func describeSnapshot(now time.Time, settings map[string]string, configs []privilegedagent.BackupConfig) snapshotFormat {
	f := snapshotFormat{Version: 2, CreatedAt: now.UTC(), SourceSchema: 4, ArchiveSchema: 2,
		Included: []string{"database/router.db"},
		Excluded: []string{"admin-credentials", "sessions", "audit", "revision-history", "traffic", "monitor-history", "ssh", "tls-private-keys", "wireguard-private-keys", "managed-ddns-mqtt-secrets", "containers", "runtime"}}
	hashes := map[string]string{}
	for _, cfg := range configs {
		f.Included = append(f.Included, "configs/"+cfg.Name)
		hashes[cfg.Name] = fmt.Sprintf("%x", sha256.Sum256(cfg.Data))
	}
	slices.Sort(f.Included)
	// JSON sorts string keys. Do not include timestamps or physical SQLite pages.
	body, _ := json.Marshal(struct{ Settings, Files map[string]string }{settings, hashes})
	f.Revision = fmt.Sprintf("%x", sha256.Sum256(body))
	return f
}

func snapshotScratch() (string, error) {
	dir := ""
	if runtime.GOOS == "linux" {
		dir = "/dev/shm"
	}
	return os.MkdirTemp(dir, "router-backup-")
}

// The API already holds its exclusive write barrier. Use a single connection
// across both data_version reads. A commit from any other process invalidates
// the capture, including one made while the agent was reading the files.
func captureSnapshot(ctx context.Context, db *sql.DB, dir string, now time.Time, load func(context.Context) ([]privilegedagent.BackupConfig, error)) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	var before, after int64
	if err = conn.QueryRowContext(ctx, "PRAGMA data_version").Scan(&before); err != nil {
		return err
	}
	configs, err := load(ctx)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "router.db")
	if err = snapshotBackupDB(ctx, conn, path); err != nil {
		return err
	}
	if err = conn.QueryRowContext(ctx, "PRAGMA data_version").Scan(&after); err != nil {
		return err
	}
	if before != after {
		return errSnapshotBusy
	}
	settings, err := database.ReadRestoreSettings(ctx, path, 2)
	if err != nil {
		return err
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	total := info.Size() + 32768
	for _, c := range configs {
		total += int64(len(c.Data))
	}
	if total > maxRestoreBytes || len(configs) > 61 {
		return errors.New("snapshot too large")
	}
	return writeSnapshot(ctx, dir, now, configs, describeSnapshot(now, settings, configs))
}

// Only an operator with access to the private service state and agent can
// request a local snapshot. No caller-supplied paths or archive data on stdout.
func saveLocalSnapshot(state string) error {
	if runtime.GOOS != "linux" || !filepath.IsAbs(state) {
		return errSnapshotBusy
	}
	release, err := stateBarrier(true)
	if err != nil {
		return err
	}
	defer release()
	if _, err = os.Lstat(filepath.Join(state, restoreJournalName)); !errors.Is(err, os.ErrNotExist) {
		return errSnapshotBusy
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(state, "router.db")+"?mode=ro")
	if err != nil {
		return err
	}
	defer db.Close()
	dir, err := snapshotScratch()
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if err = captureSnapshot(ctx, db, dir, time.Now(), loadBackupConfigs); err != nil {
		return err
	}
	return publishLocal(state, filepath.Join(dir, backupFilename))
}

func publishLocal(state, path string) error {
	dir := filepath.Join(state, "snapshots")
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return errors.New("unsafe snapshot directory")
	}
	source, err := os.Open(path)
	if err != nil {
		return err
	}
	defer source.Close()
	f, err := os.CreateTemp(dir, ".partial-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = io.Copy(f, source)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	if err = os.Link(f.Name(), filepath.Join(dir, "snapshot-"+rand.Text()+".zip")); err != nil {
		return err
	}
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer parent.Close()
	return parent.Sync()
}
