package desiredstate

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/database"
)

func TestAuditedRevisionCompetingRollbacks(t *testing.T) {
	db, err := database.Open(filepath.Join(t.TempDir(), "router.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := t.Context()
	stamp := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	event := database.AuditEvent{Time: stamp, Action: "save", Object: "desired-config"}
	if _, err := Commit(ctx, db, 0, Document{Version: Version, WAN: WAN{Mode: WANDHCP}}, event); err != nil {
		t.Fatal(err)
	}
	source := int64(0)
	event.Source, event.Action = &source, "rollback"
	results := make(chan error, 2)
	for i := 0; i < cap(results); i++ {
		go func() {
			_, err := Commit(ctx, db, 1, Document{}, event)
			results <- err
		}()
	}
	var succeeded, conflicts int
	for i := 0; i < cap(results); i++ {
		switch err := <-results; {
		case err == nil:
			succeeded++
		case errors.Is(err, ErrConflict):
			conflicts++
		default:
			t.Fatal(err)
		}
	}
	current, err := Read(ctx, db)
	if err != nil || succeeded != 1 || conflicts != 1 || current.Revision != 2 || current.WAN.Mode != WANUnknown {
		t.Fatalf("unexpected rollback outcome: %+v, success %d, conflict %d, %v", current, succeeded, conflicts, err)
	}
	records, err := database.ReadAudit(ctx, db, stamp, 0, 50)
	if err != nil || len(records) != 2 || records[0].Source == nil || *records[0].Source != 0 {
		t.Fatalf("unexpected audit: %v, %v", records, err)
	}
}
