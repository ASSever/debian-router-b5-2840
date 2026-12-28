package devices

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/database"
)

func TestCancelImportedProfileAfterFirstObservation(t *testing.T) {
	db, err := database.Open(filepath.Join(t.TempDir(), "router.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	p := ArchivedProfile{Key: Key{Zone: "lan", MAC: "02:00:00:00:00:08"}, Settings: Settings{Name: "trial", OfflineAfterMinutes: 45}}
	old, err := CaptureProfile(ctx, tx, p.Key)
	if err != nil || old.Exists || !ProfileRoom(ctx, tx, p.Key) {
		t.Fatal(err)
	}
	if err = MergeProfiles(ctx, tx, []ArchivedProfile{p}); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec("UPDATE device_profiles SET first_seen=7,last_seen=19"); err != nil {
		t.Fatal(err)
	}
	if err = RestoreProfile(ctx, tx, old); err != nil {
		t.Fatal(err)
	}
	if got, e := CaptureProfile(ctx, tx, p.Key); e != nil || got != old {
		t.Fatal("managed fields survived cancellation")
	}
	var count int
	if err = tx.QueryRow("SELECT count(*) FROM device_profiles WHERE first_seen=7 AND last_seen=19 AND revision=0 AND name='' AND offline_after_minutes=15").Scan(&count); err != nil || count != 1 {
		t.Fatal("observations lost")
	}
}
