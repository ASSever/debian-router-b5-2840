package metrics

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

// Reader does not create, migrate or write the database. A lazy connection
// lets the API recover when the first sample arrives after API startup.
func Reader(path, health string) (*Store, error) {
	u := url.URL{Scheme: "file", Path: filepath.ToSlash(path), RawQuery: "mode=ro&_pragma=busy_timeout(1500)"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return &Store{db: db, health: health}, nil
}

func (s *Store) Available() bool {
	if s.health == "" {
		return true
	}
	_, err := os.Stat(s.health)
	return err == nil
}

func (s *Store) ready(ok bool) error {
	if s.health == "" {
		return nil
	}
	if !ok {
		if err := os.Remove(s.health); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	return os.WriteFile(s.health, nil, 0600)
}

// Reject duplicated samples after fast restarts and never move the
// persistent time axis backwards. Resume when the clock catches up.
func (s *Store) saveTick(ctx context.Context, p Point) error {
	var last sql.NullInt64
	if err := s.db.QueryRowContext(ctx, "SELECT max(sampled_at_ms) FROM samples").Scan(&last); err != nil {
		return err
	}
	delta := p.At.Sub(time.UnixMilli(last.Int64))
	if last.Valid && delta < 0 {
		return errors.New("metrics clock moved backwards")
	}
	if last.Valid && delta < Interval-time.Second {
		return nil
	}
	return s.Save(ctx, p)
}

func continuous(last, now time.Time) bool {
	if last.IsZero() {
		return false
	}
	elapsed := now.Sub(last)
	skew := now.UTC().Sub(last.UTC()) - elapsed
	return elapsed > 0 && elapsed <= 2*Interval && skew.Abs() <= 2*time.Second
}

func Run(ctx context.Context, dir, socket, runtime string) error {
	if runtime == "" || !filepath.IsAbs(dir) {
		return errors.New("collector requires service directories")
	}
	lock, err := lockCollector(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	store, err := Open(ctx, filepath.Join(dir, "metrics.db"))
	if err != nil {
		return err
	}
	defer store.Close()
	store.limits, err = parseBudgets(os.Getenv("ROUTER_METRICS_ROWS"))
	if err != nil {
		return err
	}
	store.health = filepath.Join(runtime, "available")
	if err := store.ready(false); err != nil {
		return err
	}
	defer store.ready(false)
	return Collect(ctx, store, socket, dir)
}
