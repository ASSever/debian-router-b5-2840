package monitor

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

type Event struct {
	ID     string    `json:"id"`
	At     time.Time `json:"at"`
	Kind   string    `json:"kind"`
	Target string    `json:"target"`
	Path   string    `json:"path"`
	To     string    `json:"to,omitempty"`
	Reason string    `json:"reason"`
}

const incidentSchema = `CREATE TABLE IF NOT EXISTS incidents(
 id INTEGER PRIMARY KEY AUTOINCREMENT, revision TEXT NOT NULL, target TEXT NOT NULL,
 path TEXT NOT NULL, reason TEXT NOT NULL, started INTEGER NOT NULL, ended INTEGER);
 CREATE UNIQUE INDEX IF NOT EXISTS open_incident ON incidents(revision,target) WHERE ended IS NULL;`

func trackIncident(ctx context.Context, tx *sql.Tx, s Sample) error {
	if s.Result == OK {
		_, err := tx.ExecContext(ctx, "UPDATE incidents SET ended=? WHERE revision=? AND target=? AND ended IS NULL", s.CheckedAt.UnixMilli(), s.Revision, s.Target)
		return err
	}
	_, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO incidents(revision,target,path,reason,started) VALUES(?,?,?,?,?)", s.Revision, s.Target, s.Path, s.Result, s.CheckedAt.UnixMilli())
	return err
}

func (h *History) events(ctx context.Context) ([]Event, error) {
	rows, err := h.db.QueryContext(ctx, "SELECT id,target,path,reason,started,ended FROM incidents ORDER BY coalesce(ended,started) DESC LIMIT 100")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	events := []Event{}
	for rows.Next() {
		var e Event
		var id, at int64
		var end sql.NullInt64
		if err := rows.Scan(&id, &e.Target, &e.Path, &e.Reason, &at, &end); err != nil {
			return nil, err
		}
		e.ID = fmt.Sprintf("probe-%d", id)
		e.Kind = "outage"
		e.At = time.UnixMilli(at).UTC()
		events = append(events, e)
		if end.Valid {
			e.Kind = "recovered"
			e.Reason = OK
			e.At = time.UnixMilli(end.Int64).UTC()
			events = append(events, e)
		}
	}
	return events, rows.Err()
}
