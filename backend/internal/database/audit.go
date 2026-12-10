package database

import (
	"context"
	"database/sql"
	"time"
)

const AuditLimit = 1000
const AuditRetention = 30 * 24 * time.Hour

type AuditEvent struct {
	ID          int64     `json:"id"`
	Time        time.Time `json:"time"`
	Session     string    `json:"session_id"`
	Correlation string    `json:"correlation_id"`
	Action      string    `json:"action"`
	Object      string    `json:"object_type"`
	Result      string    `json:"result"`
	Before      *int64    `json:"revision_before"`
	After       *int64    `json:"revision_after"`
	Source      *int64    `json:"source_revision"`
}

// AppendAudit must run in the same SQLite transaction as a revision change.
func AppendAudit(ctx context.Context, tx *sql.Tx, event AuditEvent) error {
	if _, err := tx.ExecContext(ctx, `INSERT INTO config_audit
		(occurred_at, session_id, correlation_id, action, object_type, result, revision_before, revision_after, source_revision)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, event.Time.UnixMilli(), event.Session, event.Correlation,
		event.Action, event.Object, event.Result, event.Before, event.After, event.Source); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM config_audit WHERE occurred_at <= ? OR id IN (
		SELECT id FROM config_audit ORDER BY id DESC LIMIT -1 OFFSET ?)`,
		event.Time.Add(-AuditRetention).UnixMilli(), AuditLimit)
	return err
}

func RecordAudit(ctx context.Context, db *sql.DB, event AuditEvent) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := AppendAudit(ctx, tx, event); err != nil {
		return err
	}
	return tx.Commit()
}

func ReadAudit(ctx context.Context, db *sql.DB, now time.Time, before int64, limit int) ([]AuditEvent, error) {
	rows, err := db.QueryContext(ctx, `SELECT id, occurred_at, session_id, correlation_id, action,
		object_type, result, revision_before, revision_after, source_revision FROM config_audit
		WHERE occurred_at > ? AND (? = 0 OR id < ?) ORDER BY id DESC LIMIT ?`,
		now.Add(-AuditRetention).UnixMilli(), before, before, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	events := make([]AuditEvent, 0, limit)
	for rows.Next() {
		var event AuditEvent
		var stamp int64
		if err := rows.Scan(&event.ID, &stamp, &event.Session, &event.Correlation, &event.Action,
			&event.Object, &event.Result, &event.Before, &event.After, &event.Source); err != nil {
			return nil, err
		}
		event.Time = time.UnixMilli(stamp).UTC()
		events = append(events, event)
	}
	return events, rows.Err()
}
