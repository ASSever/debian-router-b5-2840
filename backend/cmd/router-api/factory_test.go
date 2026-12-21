package main

import (
	"context"
	"errors"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/admin"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/database"
	"path/filepath"
	"testing"
)

func TestFactoryResetAtomic(t *testing.T) {
	dir := t.TempDir()
	db, err := database.Open(filepath.Join(dir, "router.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	var first, next string
	if _, err := admin.Initialize(ctx, db, func(s string) error { first = s; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO settings VALUES ('test','fixture'); INSERT INTO device_profiles(zone,mac) VALUES('lan','fixture')"); err != nil {
		t.Fatal(err)
	}
	account, err := admin.Verify(ctx, db, first)
	if err != nil {
		t.Fatal(err)
	}
	failed := errors.New("console failure")
	if err := resetWithBackup(ctx, db, dir, account, func(string) error { return failed }); !errors.Is(err, failed) {
		t.Fatal(err)
	}
	var count int
	if err := db.QueryRow("SELECT count(*) FROM device_profiles").Scan(&count); err != nil || count != 1 {
		t.Fatal("partial reset")
	}
	if err := resetWithBackup(ctx, db, dir, account, func(s string) error { next = s; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Verify(ctx, db, first); err == nil {
		t.Fatal("old password accepted")
	}
	if change, err := admin.Authenticate(ctx, db, next); err != nil || !change {
		t.Fatal("initial login failed")
	}
	if err := resetWithBackup(ctx, db, dir, account, func(string) error { return nil }); err == nil {
		t.Fatal("stale authorization")
	}
}
