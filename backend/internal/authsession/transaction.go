package authsession

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

// Only the policy for future logins participates. Never include a live
// session or its individual deadlines in a transferable or undo image.
func CapturePolicy(ctx context.Context, tx *sql.Tx) (string, error) {
	var raw string
	err := tx.QueryRowContext(ctx, "SELECT value FROM settings WHERE key=?", policyKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	var p Policy
	if err != nil || len(raw) > 1024 || json.Unmarshal([]byte(raw), &p) != nil || !p.Valid() {
		return "", ErrConflict
	}
	return raw, nil
}
func RestorePolicy(ctx context.Context, tx *sql.Tx, raw string) error {
	if raw == "" {
		_, err := tx.ExecContext(ctx, "DELETE FROM settings WHERE key=?", policyKey)
		return err
	}
	var p Policy
	if json.Unmarshal([]byte(raw), &p) != nil || !p.Valid() {
		return ErrConflict
	}
	_, err := tx.ExecContext(ctx, "INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)", policyKey, raw)
	return err
}
