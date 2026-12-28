package devices

import (
	"context"
	"database/sql"
	"errors"
)

// ProfileImage deliberately excludes observations. A compensating update
// must never move first_seen or last_seen back in time.
type ProfileImage struct {
	ArchivedProfile
	Exists   bool
	Revision int64
}

func CaptureProfile(ctx context.Context, tx *sql.Tx, key Key) (ProfileImage, error) {
	var p ProfileImage
	p.Key = key
	err := tx.QueryRowContext(ctx, `SELECT name,comment,offline_after_minutes,revision FROM device_profiles WHERE zone=? AND mac=?`, key.Zone, key.MAC).Scan(&p.Name, &p.Comment, &p.OfflineAfterMinutes, &p.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		return p, nil
	}
	// An observation-only row has no managed profile. Its content must
	// be equivalent to absence for idempotent retries after compensation.
	if err == nil && p.Revision == 0 && p.Settings == (Settings{OfflineAfterMinutes: 15}) {
		p.Settings = Settings{}
		return p, nil
	}
	p.Exists = err == nil
	return p, err
}

func ProfileRoom(ctx context.Context, tx *sql.Tx, key Key) bool {
	var n int
	return tx.QueryRowContext(ctx, "SELECT count(*) FROM device_profiles WHERE NOT(zone=? AND mac=?)", key.Zone, key.MAC).Scan(&n) == nil && n < maxProfiles
}

// RestoreProfile runs inside the same transaction as the comparison. A
// newly observed device cannot be removed by cancelling an older import.
func RestoreProfile(ctx context.Context, tx *sql.Tx, p ProfileImage) error {
	var query string
	args := []any{p.Zone, p.MAC}
	if p.Exists {
		query = `UPDATE device_profiles SET name=?,comment=?,offline_after_minutes=?,revision=? WHERE zone=? AND mac=?`
		args = append([]any{p.Name, p.Comment, p.OfflineAfterMinutes, p.Revision}, args...)
	} else {
		query = `DELETE FROM device_profiles WHERE zone=? AND mac=? AND first_seen=0 AND last_seen=0`
	}
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	count, err := res.RowsAffected()
	if err == nil && count == 0 && !p.Exists {
		res, err = tx.ExecContext(ctx, `UPDATE device_profiles SET name='',comment='',offline_after_minutes=15,revision=0 WHERE zone=? AND mac=? AND (first_seen<>0 OR last_seen<>0)`, args...)
		if err != nil {
			return err
		}
		count, err = res.RowsAffected()
	}
	if err != nil || count != 1 {
		return ErrInvalid
	}
	return nil
}
