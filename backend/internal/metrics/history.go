package metrics

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Each tier owns a bounded number of UTC buckets. Existing samples and their
// schema stay readable by r129, which ignores the additional table.
var tiers = [...]struct{ seconds, rows int64 }{
	{30, 120}, {300, 288}, {1800, 336}, {21600, 360}, {86400, 365},
}

type budgets [len(tiers)]int64

func parseBudgets(input string) (budgets, error) {
	var out budgets
	if input == "" {
		return out, nil
	}
	parts := strings.Split(input, ",")
	if len(parts) != len(out) {
		return out, errors.New("expected five history limits")
	}
	for i, v := range parts {
		n, err := strconv.ParseInt(v, 10, 32)
		if err != nil || n < 1 || n > tiers[i].rows {
			return out, fmt.Errorf("invalid history limit for step %d", tiers[i].seconds)
		}
		out[i] = n
	}
	return out, nil
}

type Volume struct {
	Download uint64 `json:"download_bytes"`
	Upload   uint64 `json:"upload_bytes"`
}

type Source struct {
	Device     string `json:"device_id,omitempty"`
	Address    string `json:"address"`
	Segment    string `json:"segment"`
	Generation string `json:"generation"`
}
type Entry struct {
	Source
	Volume
}
type Bucket struct {
	Start int64 `json:"start"`
	Volume
	Observed  int64 `json:"observed_ms"`
	Unknown   bool  `json:"unknown"`
	Reset     bool  `json:"reset"`
	Truncated bool  `json:"truncated"`
}
type window struct {
	Bucket
	Entries   []Entry         `json:"entries,omitempty"`
	Ownership map[string]Span `json:"ownership,omitempty"`
}
type History struct {
	Step      int64    `json:"step"`
	Buckets   []Bucket `json:"buckets"`
	Totals    []Entry  `json:"totals"`
	Truncated bool     `json:"truncated"`
}

const maxSources = 512
const maxBucketBytes = 128 << 10
const maxExact = 1<<53 - 1

func (v *Volume) add(other Volume) bool {
	if v.Download > maxExact || v.Upload > maxExact || other.Download > maxExact-v.Download || other.Upload > maxExact-v.Upload {
		return false
	}
	v.Download += other.Download
	v.Upload += other.Upload
	return true
}

func (w *window) mergeEntries(entries []Entry) {
	ids := make(map[Source]int, len(w.Entries))
	for i, e := range w.Entries {
		ids[e.Source] = i
	}
	for _, e := range entries {
		if i, ok := ids[e.Source]; ok {
			if !w.Entries[i].Volume.add(e.Volume) {
				w.Truncated = true
			}
		} else if len(w.Entries) < maxSources {
			ids[e.Source] = len(w.Entries)
			w.Entries = append(w.Entries, e)
		} else {
			w.Truncated = true
		}
	}
}

func (s *Store) saveHistory(ctx context.Context, tx *sql.Tx, at time.Time, delta window) error {
	for i, t := range tiers {
		limit := s.limits[i]
		if limit == 0 {
			limit = t.rows
		}
		start := at.Unix() / t.seconds * t.seconds
		var w window
		var raw []byte
		err := tx.QueryRowContext(ctx, "SELECT payload FROM traffic_v1 WHERE step=? AND start=?", t.seconds, start).Scan(&raw)
		if err == nil {
			if err = json.Unmarshal(raw, &w); err != nil {
				return err
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		w.Start = start
		w.Unknown = w.Unknown || delta.Unknown
		w.Reset = w.Reset || delta.Reset
		w.Truncated = w.Truncated || delta.Truncated
		if w.Volume.add(delta.Volume) {
			w.Observed += delta.Observed
			w.mergeEntries(delta.Entries)
			w.mergeOwnership(delta.Ownership)
		} else {
			w.Unknown = true
			w.Truncated = true
		}
		raw, err = json.Marshal(w)
		if err != nil {
			return err
		}
		if len(raw) > maxBucketBytes && len(w.Ownership) > 0 {
			// Timing metadata must never displace historical source totals.
			w.Ownership = nil
			w.Truncated = true
			raw, err = json.Marshal(w)
			if err != nil {
				return err
			}
		}
		if len(raw) > maxBucketBytes {
			w.Entries = nil
			w.Truncated = true
			raw, err = json.Marshal(w)
			if err != nil {
				return err
			}
		}
		if _, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO traffic_v1(step,start,payload) VALUES(?,?,?)", t.seconds, start, raw); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "DELETE FROM traffic_v1 WHERE step=? AND start<=?", t.seconds, start-limit*t.seconds); err != nil {
			return err
		}
	}
	return nil
}

var ErrRange = errors.New("invalid history range")
var ErrBudget = errors.New("history query exceeds budget")

// History returns UTC-aligned buckets in [from,to). Missing buckets are
// explicit. A partially measured interval keeps its bytes and quality flags.
func (s *Store) History(ctx context.Context, from, to, step int64) (History, error) {
	h := History{Step: step, Totals: []Entry{}}
	var limit int64
	for _, t := range tiers {
		if t.seconds == step {
			limit = t.rows
		}
	}
	if limit == 0 || from < 0 || to <= from || to > 253402300800 || from%step != 0 || to%step != 0 || (to-from)/step > limit {
		return h, ErrRange
	}
	for t := from; t < to; t += step {
		h.Buckets = append(h.Buckets, Bucket{Start: t, Unknown: true})
	}
	var totals window
	err := s.windows(ctx, from, to, step, func(w window) {
		h.Buckets[(w.Start-from)/step] = w.Bucket
		totals.mergeEntries(w.Entries)
		h.Truncated = h.Truncated || w.Truncated
	})
	h.Truncated = h.Truncated || totals.Truncated
	h.Totals = append(h.Totals, totals.Entries...)
	return h, err
}

// Both readers enforce the same payload and query budgets. The device reader
// filters each bucket before any cross-bucket aggregation or source cap.
func (s *Store) windows(ctx context.Context, from, to, step int64, visit func(window)) error {
	rows, err := s.db.QueryContext(ctx, "SELECT start,payload FROM traffic_v1 WHERE step=? AND start>=? AND start<? ORDER BY start", step, from, to)
	if err != nil {
		return err
	}
	defer rows.Close()
	remaining := 16 << 20
	for rows.Next() {
		var start int64
		var raw []byte
		if err := rows.Scan(&start, &raw); err != nil {
			return err
		}
		remaining -= len(raw)
		if remaining < 0 || len(raw) > maxBucketBytes {
			return ErrBudget
		}
		var w window
		if err := json.Unmarshal(raw, &w); err != nil {
			return err
		}
		if w.Start != start || start%step != 0 {
			return errors.New("invalid history bucket")
		}
		visit(w)
	}
	return rows.Err()
}
