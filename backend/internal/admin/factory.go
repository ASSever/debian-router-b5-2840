package admin

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/database"
)

// ResetSettings requires the same connection that took the backup. SQLite's
// data_version is connection-local and changes on commits from other writers.
func ResetSettings(ctx context.Context, conn *sql.Conn, version int64, account VerifiedAccount, present func(string) error) error {
	password, hash, err := newPassword()
	if err != nil {
		return err
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := account.Recheck(ctx, tx); err != nil {
		return err
	}
	var current int64
	if err := tx.QueryRowContext(ctx, "PRAGMA data_version").Scan(&current); err != nil || current != version {
		return errors.New("state changed since backup")
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions;
 DELETE FROM device_profiles;
 DELETE FROM desired_revisions;
 DELETE FROM settings;`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO settings(key,value) VALUES (?,?),(?,?)", passwordKey, hash, mustChangeKey, "1"); err != nil {
		return err
	}
	if err := database.AppendAudit(ctx, tx, database.AuditEvent{Time: time.Now(), Session: "console", Correlation: "local", Action: "factory_reset", Object: "settings", Result: "success"}); err != nil {
		return err
	}
	var valid bool
	if err := tx.QueryRowContext(ctx, `SELECT
 (SELECT count(*) FROM settings)=2 AND
 (SELECT value FROM settings WHERE key=?)=? AND
 (SELECT value FROM settings WHERE key=?)='1' AND
 NOT EXISTS (SELECT 1 FROM sessions) AND
 NOT EXISTS (SELECT 1 FROM desired_revisions) AND
 NOT EXISTS (SELECT 1 FROM device_profiles)`, passwordKey, hash, mustChangeKey).Scan(&valid); err != nil || !valid {
		return errors.New("factory state mismatch")
	}
	if err := present(password); err != nil {
		return err
	}
	return tx.Commit()
}
