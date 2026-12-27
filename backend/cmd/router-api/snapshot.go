package main

import (
	"bytes"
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
	"reflect"
	"runtime"
	"slices"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/database"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

var errSnapshotBusy = errors.New("configuration changed or busy")

type snapshotFormat struct {
	Coverage        []snapshotClass `json:"coverage,omitempty"`
	AgentGeneration string          `json:"agent_generation,omitempty"`
	APIGeneration   string          `json:"api_generation,omitempty"`
	Version         int             `json:"version"`
	CreatedAt       time.Time       `json:"created_at"`
	SourceSchema    int             `json:"source_schema"`
	ArchiveSchema   int             `json:"archive_schema"`
	Revision        string          `json:"revision"`
	Included        []string        `json:"included"`
	Excluded        []string        `json:"excluded"`
}

func describeSnapshot(now time.Time, settings map[string]string, configs []privilegedagent.BackupConfig) snapshotFormat {
	f := snapshotFormat{Version: 4, CreatedAt: now.UTC(), SourceSchema: 4, ArchiveSchema: 2,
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

// The API already holds its exclusive write barrier. Use a single connection
// across both data_version reads. A commit from any other process invalidates
// the capture, including one made while the agent was reading the files.
func captureSnapshot(ctx context.Context, db *sql.DB, out io.Writer, now time.Time, encrypted bool, load func(context.Context) ([]privilegedagent.BackupConfig, error)) error {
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
	var image bytes.Buffer
	if err = snapshotBackupDB(ctx, conn, &image); err != nil {
		return err
	}
	if err = conn.QueryRowContext(ctx, "PRAGMA data_version").Scan(&after); err != nil {
		return err
	}
	if before != after {
		return errSnapshotBusy
	}
	// Both responses are produced under the agent's installation, network
	// and proxy locks. Across the SQLite backup the API barrier is still
	// held. Refuse a changed subscription, service generation or filename.
	again, err := load(ctx)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(configs, again) {
		return errSnapshotBusy
	}
	if err = conn.QueryRowContext(ctx, "PRAGMA data_version").Scan(&after); err != nil {
		return err
	}
	if before != after {
		return errSnapshotBusy
	}
	if !encrypted && requiresEncryption(configs) {
		return errBackupNeedsEncryption
	}
	settings, err := database.ReadRestoreSettings(ctx, image.Bytes(), 2)
	if err != nil {
		return err
	}
	total := int64(image.Len() + 32768)
	for _, c := range configs {
		total += int64(len(c.Data))
	}
	if err := privilegedagent.ValidateNetworkBackup(configs); err != nil {
		return err
	}
	if total > maxRestoreBytes || len(configs) > maxSnapshotEntries-3 {
		return errors.New("snapshot too large")
	}
	configs, err = publicFiles(configs)
	if err != nil {
		return err
	}
	if err = privilegedagent.ValidateNetworkBackup(configs); err != nil {
		return err
	}
	format := describeSnapshot(now, settings, configs)
	total = int64(image.Len() + 32768)
	for _, c := range configs {
		total += int64(len(c.Data))
	}
	if total > maxRestoreBytes || len(configs) > maxSnapshotEntries-3 {
		return errInvalidArchive
	}
	format.Version = 5
	format.excludePrivate()
	if err := format.inventory(settings, image.Len(), configs); err != nil {
		return err
	}
	if data, err := json.Marshal(format); err != nil || len(data) > 32768 {
		return errInvalidArchive
	}
	return writeSnapshot(ctx, out, &image, now, configs, format)
}

// Only an operator with access to the private service state and agent can
// request a local snapshot. No caller-supplied paths or archive data on stdout.
func saveLocalSnapshot(state string, encrypted bool) error {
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
	var body bytes.Buffer
	if err = captureSnapshot(ctx, db, &body, time.Now(), encrypted, loadBackupConfigs); err != nil {
		return err
	}
	defer clear(body.Bytes())
	data := body.Bytes()
	suffix := ".zip"
	if encrypted {
		pass, err := localPassphrase()
		if err != nil {
			return err
		}
		data, err = sealPassword(data, pass)
		if err != nil {
			return err
		}
		plain, err := openArchive(data, pass)
		if err != nil || !bytes.Equal(plain, body.Bytes()) {
			return errors.New("verification failed")
		}
		clear(plain)
		suffix += ".age"
	}
	if _, err = verifiedBackup(ctx, body.Bytes(), encrypted); err != nil {
		return err
	}
	return publishLocal(state, "snapshots", "snapshot-"+rand.Text()+suffix, data)
}

func publishLocal(state, folder, name string, data []byte) error {
	dir := filepath.Join(state, folder)
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil || !ownedArchiveDir(info) {
		return errors.New("unsafe snapshot directory")
	}
	f, err := os.CreateTemp(dir, ".partial-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	saved, err := os.ReadFile(f.Name())
	if err != nil || !bytes.Equal(saved, data) {
		return errInvalidArchive
	}
	if err = os.Link(f.Name(), filepath.Join(dir, name)); err != nil {
		return err
	}
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer parent.Close()
	return parent.Sync()
}
