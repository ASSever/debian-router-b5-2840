package main

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

func TestSnapshotConcurrentCommit(t *testing.T) {
	db, _ := newAdministratorDB(t)
	ctx := t.Context()
	var id int
	var name, path string
	if err := db.QueryRow("PRAGMA database_list").Scan(&id, &name, &path); err != nil {
		t.Fatal(err)
	}
	other, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	dir := t.TempDir()
	err = captureSnapshot(ctx, db, io.Discard, time.Now(), false, func(context.Context) ([]privilegedagent.BackupConfig, error) {
		_, err := other.Exec("INSERT INTO settings VALUES ('interleaved','true')")
		return nil, err
	})
	if !errors.Is(err, errSnapshotBusy) {
		t.Fatalf("concurrent write: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, backupFilename)); !os.IsNotExist(err) {
		t.Fatal("published mixed snapshot")
	}
}
func TestSnapshotRevisionAndSecretPolicy(t *testing.T) {
	db, _ := newAdministratorDB(t)
	ctx := t.Context()
	dir := t.TempDir()
	cfg := privilegedagent.BackupConfig{Name: "reference/monitor.json", Data: []byte(`{"interval_seconds":91,"timeout_seconds":3,"targets":[{"name":"lab-9","kind":"tcp","path":"local","address":"127.0.0.1:8081"}]}`)}
	if err := createBackup(ctx, db, dir, time.Now(), snapshotFixture([]privilegedagent.BackupConfig{cfg})); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, backupFilename))
	if err != nil {
		t.Fatal(err)
	}
	result, err := parseRestoreArchive(ctx, raw, t.TempDir())
	if err != nil || len(result.configs) != 0 || result.settings["admin.password_hash"] != "" {
		t.Fatalf("unsafe snapshot: %v", err)
	}
	f := describeSnapshot(time.Now(), result.settings, []privilegedagent.BackupConfig{cfg})
	if f.Revision != describeSnapshot(time.Time{}, result.settings, []privilegedagent.BackupConfig{cfg}).Revision {
		t.Fatal("unstable revision")
	}
	cfg.Data = []byte("{\"ntp\":true}")
	if f.Revision == describeSnapshot(time.Now(), result.settings, []privilegedagent.BackupConfig{cfg}).Revision {
		t.Fatal("missed file change")
	}
	if err = os.Mkdir(filepath.Join(dir, "snapshots"), 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(filepath.Join(dir, "snapshots", "exists"), 0700); err != nil {
		t.Fatal(err)
	}
	if err = publishLocal(dir, "snapshots", "exists", raw); err == nil {
		t.Fatal("overwrote destination")
	}
	entries, err := os.ReadDir(filepath.Join(dir, "snapshots"))
	if err != nil || len(entries) != 1 {
		t.Fatal("partial archive published")
	}
}
