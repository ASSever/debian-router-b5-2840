package database

import (
	"path/filepath"
	"testing"
	"time"
)

func TestAuditRetentionAndStableCursor(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "router.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := t.Context()
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	event := AuditEvent{Time: now.Add(-AuditRetention), Action: "save", Object: "desired-config", Result: "success"}
	if err := RecordAudit(ctx, db, event); err != nil {
		t.Fatal(err)
	}
	visible, err := ReadAudit(ctx, db, now, 0, 50)
	if err != nil || len(visible) != 0 {
		t.Fatalf("expired audit event visible: %v", err)
	}
	if _, err := db.ExecContext(ctx, `WITH RECURSIVE seq(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM seq WHERE i < 1000)
		INSERT INTO config_audit(occurred_at, session_id, correlation_id, action, object_type, result)
		SELECT ?, 'fixture', 'fixture', 'save', 'desired-config', 'success' FROM seq`, now.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	event.Time = now
	if err := RecordAudit(ctx, db, event); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM config_audit").Scan(&count); err != nil || count != AuditLimit {
		t.Fatalf("audit count = %d, want %d: %v", count, AuditLimit, err)
	}
	first, err := ReadAudit(ctx, db, now, 0, 50)
	if err != nil || len(first) != 50 {
		t.Fatalf("invalid first page: %v", err)
	}
	if err := RecordAudit(ctx, db, event); err != nil {
		t.Fatal(err)
	}
	second, err := ReadAudit(ctx, db, now, first[49].ID, 50)
	if err != nil || len(second) != 50 || second[0].ID != first[49].ID-1 {
		t.Fatalf("audit cursor changed after insertion: %v", err)
	}
}
