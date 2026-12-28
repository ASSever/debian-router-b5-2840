package devices

import (
	"context"
	"database/sql"
)

// ProfilesFit counts observation-only rows too. MergeProfiles rechecks
// the actual limit in the write transaction.
func ProfilesFit(ctx context.Context, tx *sql.Tx, rows []ArchivedProfile) bool {
	var n int
	if tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM device_profiles").Scan(&n) != nil {
		return false
	}
	for _, r := range rows {
		var exists bool
		if tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM device_profiles WHERE zone=? AND mac=?)", r.Zone, r.MAC).Scan(&exists) != nil {
			return false
		}
		if !exists {
			n++
		}
	}
	return n <= maxProfiles
}
