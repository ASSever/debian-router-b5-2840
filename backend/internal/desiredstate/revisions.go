package desiredstate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"math"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/database"
)

const revisionLimit = 256

var ErrRevisionUnavailable = errors.New("revision_unavailable")

func storeRevision(ctx context.Context, tx *sql.Tx, snapshot Snapshot, stamp int64) error {
	data, err := json.Marshal(snapshot)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(data)
	_, err = tx.ExecContext(ctx, `INSERT INTO desired_revisions (revision, created_at, document, digest)
		VALUES (?, ?, ?, ?) ON CONFLICT(revision) DO NOTHING`, snapshot.Revision, stamp, string(data), digest[:])
	return err
}

func historicalRevision(ctx context.Context, tx *sql.Tx, revision int64, cutoff int64) (Document, error) {
	var data, digest []byte
	err := tx.QueryRowContext(ctx, `SELECT document, digest FROM desired_revisions
		WHERE revision = ? AND created_at > ?`, revision, cutoff).Scan(&data, &digest)
	if errors.Is(err, sql.ErrNoRows) {
		return Document{}, ErrRevisionUnavailable
	}
	if err != nil {
		return Document{}, err
	}
	var snapshot Snapshot
	expected := sha256.Sum256(data)
	if !bytes.Equal(digest, expected[:]) || json.Unmarshal(data, &snapshot) != nil ||
		snapshot.Revision != revision || snapshot.Document.Validate() != nil {
		return Document{}, ErrRevisionUnavailable
	}
	return snapshot.Document, nil
}

// Commit validates and records a draft revision and its audit metadata atomically.
// A rollback reads a retained snapshot in the same transaction and creates a new revision.
func Commit(ctx context.Context, db *sql.DB, expected int64, doc Document, event database.AuditEvent) (Snapshot, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return Snapshot{}, err
	}
	defer tx.Rollback()
	current, _, err := load(ctx, tx)
	if err != nil {
		return Snapshot{}, err
	}
	if current.Revision != expected || expected == math.MaxInt64 {
		return Snapshot{}, ErrConflict
	}
	cutoff := event.Time.Add(-database.AuditRetention).UnixMilli()
	if event.Source != nil {
		if *event.Source < 0 || *event.Source >= expected {
			return Snapshot{}, ErrRevisionUnavailable
		}
		doc, err = historicalRevision(ctx, tx, *event.Source, cutoff)
		if err != nil {
			return Snapshot{}, err
		}
	}
	if err := doc.Validate(); err != nil {
		return Snapshot{}, err
	}
	next := Snapshot{Revision: expected + 1, Document: doc}
	data, err := json.Marshal(next)
	if err != nil {
		return Snapshot{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO settings (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, database.DesiredSettingKey, string(data)); err != nil {
		return Snapshot{}, err
	}
	for _, snapshot := range []Snapshot{current, next} {
		if err := storeRevision(ctx, tx, snapshot, event.Time.UnixMilli()); err != nil {
			return Snapshot{}, err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM desired_revisions WHERE created_at <= ? OR revision IN (
		SELECT revision FROM desired_revisions ORDER BY revision DESC LIMIT -1 OFFSET ?)`, cutoff, revisionLimit); err != nil {
		return Snapshot{}, err
	}
	event.Result, event.Before, event.After = "success", &current.Revision, &next.Revision
	if err := database.AppendAudit(ctx, tx, event); err != nil {
		return Snapshot{}, err
	}
	return next, tx.Commit()
}
