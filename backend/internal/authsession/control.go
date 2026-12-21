package authsession

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
)

// The previous release can still read sessions.expires_at. Keep the idle
// deadline there as well, so reverting the binary never extends a session.
// Private metadata uses the existing admin namespace, excluded from exports.
const policyKey = "admin.session_policy"
const prefix = "admin.session."

var ErrConflict = errors.New("session list changed")

type Policy struct {
	Idle     int64 `json:"idle"`
	Absolute int64 `json:"absolute"`
}

func (p Policy) Valid() bool { return p.Idle >= 1 && p.Idle <= p.Absolute && p.Absolute <= 720 }

type stamp struct{ Created, Seen, Limit, Idle int64 }
type Entry struct {
	ID      string `json:"id"`
	Created int64  `json:"created"`
	Seen    int64  `json:"seen"`
	Expires int64  `json:"expires"`
	Limit   int64  `json:"limit"`
	Current bool   `json:"current"`
	digest  []byte
}
type Inventory struct {
	Sessions []Entry `json:"sessions"`
	Policy   Policy  `json:"policy"`
	Revision string  `json:"revision"`
}

func policy(ctx context.Context, tx *sql.Tx) (Policy, error) {
	var raw string
	err := tx.QueryRowContext(ctx, "SELECT value FROM settings WHERE key=?", policyKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return Policy{720, 720}, nil
	}
	var p Policy
	if err != nil {
		return p, err
	}
	if json.Unmarshal([]byte(raw), &p) != nil || !p.Valid() {
		return p, ErrConflict
	}
	return p, nil
}
func put(ctx context.Context, tx *sql.Tx, key string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)", key, string(raw))
	return err
}
func metadata(digest []byte) string { return prefix + hex.EncodeToString(digest) }
func insert(ctx context.Context, tx *sql.Tx, digest []byte, now int64) error {
	p, err := policy(ctx, tx)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM settings WHERE key GLOB 'admin.session.*' AND key NOT IN (SELECT 'admin.session.'||lower(hex(token_hash)) FROM sessions)"); err != nil {
		return err
	}
	var count int
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM sessions").Scan(&count); err != nil {
		return err
	}
	if count >= 128 {
		return ErrConflict
	}
	s := stamp{now, now, now + p.Absolute*60, p.Idle * 60}
	if err = put(ctx, tx, metadata(digest), s); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO sessions(token_hash, expires_at) VALUES (?, ?)", digest, now+s.Idle)
	return err
}
func remove(ctx context.Context, tx *sql.Tx, digest []byte) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE token_hash=?", digest); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "DELETE FROM settings WHERE key=?", metadata(digest))
	return err
}

const readSessions = `SELECT s.token_hash,s.expires_at,m.value FROM sessions s
 LEFT JOIN settings m ON m.key='admin.session.'||lower(hex(s.token_hash))
 WHERE s.expires_at>?`

func readStamp(raw sql.NullString, expires int64) (stamp, error) {
	if !raw.Valid {
		// Legacy sessions had a fixed lifetime and no activity history.
		return stamp{expires - int64(Lifetime.Seconds()), 0, expires, int64(Lifetime.Seconds())}, nil
	}
	var s stamp
	if json.Unmarshal([]byte(raw.String), &s) != nil || s.Limit < expires || s.Seen < s.Created || s.Idle < 60 || s.Idle > 43200 || s.Limit-s.Created > 43200 {
		return stamp{}, ErrConflict
	}
	return s, nil
}

func Check(ctx context.Context, db *sql.DB, token string, now time.Time, touch bool) (bool, error) {
	if token == "" || len(token) > 128 {
		return false, nil
	}
	digest := sha256.Sum256([]byte(token))
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var hash []byte
	var expires int64
	var raw sql.NullString
	err = tx.QueryRowContext(ctx, readSessions+" AND s.token_hash=?", now.Unix(), digest[:]).Scan(&hash, &expires, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	s, err := readStamp(raw, expires)
	if err != nil {
		return false, err
	}
	if touch && now.Unix() >= s.Created && now.Unix() > s.Seen {
		s.Seen = now.Unix()
		if err = put(ctx, tx, metadata(hash), s); err != nil {
			return false, err
		}
		next := min(s.Limit, s.Seen+s.Idle)
		if next != expires {
			if _, err = tx.ExecContext(ctx, "UPDATE sessions SET expires_at=? WHERE token_hash=?", next, hash); err != nil {
				return false, err
			}
		}
	}
	return true, tx.Commit()
}

func inventory(ctx context.Context, tx *sql.Tx, current []byte, now int64) (Inventory, error) {
	var v Inventory
	p, err := policy(ctx, tx)
	if err != nil {
		return v, err
	}
	v.Policy = p
	rows, err := tx.QueryContext(ctx, readSessions+" ORDER BY s.token_hash LIMIT 129", now)
	if err != nil {
		return v, err
	}
	defer rows.Close()
	found := false
	h := sha256.New()
	encoded, _ := json.Marshal(p)
	h.Write(encoded)
	for rows.Next() {
		var item Entry
		var raw sql.NullString
		if err = rows.Scan(&item.digest, &item.Expires, &raw); err != nil {
			return v, err
		}
		s, err := readStamp(raw, item.Expires)
		if err != nil {
			return v, err
		}
		id := sha256.Sum256(append([]byte("router-session-reference-v1:"), item.digest...))
		item.ID = hex.EncodeToString(id[:16])
		item.Created, item.Seen, item.Limit = s.Created, s.Seen, s.Limit
		item.Current = bytes.Equal(item.digest, current)
		found = found || item.Current
		h.Write(id[:])
		v.Sessions = append(v.Sessions, item)
	}
	if err = rows.Err(); err != nil {
		return v, err
	}
	if !found || len(v.Sessions) > 128 {
		return v, ErrConflict
	}
	v.Revision = hex.EncodeToString(h.Sum(nil))
	return v, nil
}

type Change struct {
	Action   string `json:"action"`
	ID       string `json:"id"`
	Revision string `json:"revision"`
	Policy   Policy `json:"policy"`
}

func (c Change) Valid() bool {
	if len(c.Revision) != 64 {
		return false
	}
	switch c.Action {
	case "revoke":
		_, err := hex.DecodeString(c.ID)
		return len(c.ID) == 32 && err == nil && c.Policy == (Policy{})
	case "others", "all":
		return c.ID == "" && c.Policy == (Policy{})
	case "policy":
		return c.ID == "" && c.Policy.Valid()
	}
	return false
}

func Manage(ctx context.Context, db *sql.DB, token string, now time.Time, c *Change) (Inventory, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return Inventory{}, err
	}
	defer tx.Rollback()
	digest := sha256.Sum256([]byte(token))
	before, err := inventory(ctx, tx, digest[:], now.Unix())
	if err != nil {
		return Inventory{}, err
	}
	if c == nil {
		return before, tx.Commit()
	}
	if !c.Valid() || c.Revision != before.Revision {
		return Inventory{}, ErrConflict
	}
	if c.Action == "policy" {
		if err = put(ctx, tx, policyKey, c.Policy); err != nil {
			return Inventory{}, err
		}
	} else {
		removed := 0
		for _, item := range before.Sessions {
			if c.Action == "all" || (!item.Current && (c.Action == "others" || item.ID == c.ID)) {
				if err = remove(ctx, tx, item.digest); err != nil {
					return Inventory{}, err
				}
				removed++
			}
		}
		if c.Action == "revoke" && removed != 1 {
			return Inventory{}, ErrConflict
		}
		if c.Action == "all" {
			if _, err = tx.ExecContext(ctx, "DELETE FROM sessions; DELETE FROM settings WHERE key GLOB 'admin.session.*'"); err != nil {
				return Inventory{}, err
			}
			return Inventory{}, tx.Commit()
		}
	}
	after, err := inventory(ctx, tx, digest[:], now.Unix())
	if err != nil {
		return Inventory{}, err
	}
	return after, tx.Commit()
}
