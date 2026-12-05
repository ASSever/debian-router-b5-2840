package desiredstate

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/database"
)

func TestRevisionAndLegacyCompatibility(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "router.db")
	db, err := database.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("INSERT INTO settings (key, value) VALUES ('admin.password_hash','fixture'), ('existing','keep')"); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(ctx, db); err != nil || got.Revision != 0 || got.WAN.Mode != WANUnknown {
		t.Fatalf("initial state: %+v %v", got, err)
	}
	invalid := Empty()
	invalid.Version++
	if _, err := Save(ctx, db, 0, invalid, false); !errors.Is(err, ErrVersion) {
		t.Fatalf("version rejection: %v", err)
	}
	doc := Empty()
	doc.WAN.Mode = WANDHCP
	if got, err := Save(ctx, db, 0, doc, true); err != nil || got.Revision != 0 || got.WAN.Mode != WANDHCP {
		t.Fatalf("preview: %+v %v", got, err)
	}
	var count int
	if err := db.QueryRow("SELECT count(*) FROM settings").Scan(&count); err != nil || count != 2 {
		t.Fatalf("preview or invalid write changed DB: %d %v", count, err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	start := make(chan struct{})
	for _, candidate := range []Document{doc, Empty()} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := Save(ctx, db, 0, candidate, false)
			errs <- err
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	successes, conflicts := 0, 0
	for err := range errs {
		switch {
		case err == nil:
			successes++
		case errors.Is(err, ErrConflict):
			conflicts++
		default:
			t.Fatal(err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("writers: successes=%d conflicts=%d", successes, conflicts)
	}
	before, err := Read(ctx, db)
	if err != nil || before.Revision != 1 {
		t.Fatalf("saved: %+v %v", before, err)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := database.WriteRestoredSettings(ctx, tx, map[string]string{
		database.DesiredSettingKey: "archived draft", "existing": "restored",
	}, "restore-fixture"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	reopened, err := database.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if got, err := Read(ctx, reopened); err != nil || got.Revision != before.Revision || got.WAN.Mode != before.WAN.Mode {
		t.Fatalf("reopened after legacy restore: %+v %v", got, err)
	}
	var hash string
	if err := reopened.QueryRow("SELECT value FROM settings WHERE key='admin.password_hash'").Scan(&hash); err != nil || hash != "fixture" {
		t.Fatalf("administrator value changed: %v", err)
	}
	if _, err := reopened.Exec("UPDATE settings SET value = '{\"revision\":1,\"version\":2}' WHERE key = ?", database.DesiredSettingKey); err != nil {
		t.Fatal(err)
	}
	if _, err := Save(ctx, reopened, 1, doc, false); !errors.Is(err, ErrVersion) {
		t.Fatalf("stored future version was not rejected: %v", err)
	}
}
