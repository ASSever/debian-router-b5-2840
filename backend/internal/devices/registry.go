package devices

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const SampleInterval = 30 * time.Second
const maxProfiles = 2048
const defaultOfflineMinutes = 15

var (
	ErrInvalid  = errors.New("invalid_device_profile")
	ErrMissing  = errors.New("device_not_found")
	ErrConflict = errors.New("device_revision_conflict")
	ErrLimit    = errors.New("device_profile_limit")
)

type Settings struct {
	Name                string `json:"name"`
	Comment             string `json:"comment"`
	OfflineAfterMinutes int    `json:"offline_after_minutes"`
}

type Profile struct {
	Key
	Settings
	Revision  uint64 `json:"revision"`
	FirstSeen int64  `json:"first_seen,omitempty"`
	LastSeen  int64  `json:"last_seen,omitempty"`
}

type Device struct {
	Profile
	ID        string    `json:"device_id"`
	Addresses []Address `json:"addresses"`
	Presence  string    `json:"presence"`
}

type List struct {
	ObservedAt  *time.Time `json:"observed_at"`
	Unavailable []string   `json:"unavailable"`
	Stale       bool       `json:"stale"`
	Truncated   bool       `json:"truncated"`
	Devices     []Device   `json:"devices"`
}

type Registry struct {
	db      *sql.DB
	mu      sync.RWMutex
	current observations
}

func New(db *sql.DB) *Registry { return &Registry{db: db} }

// Observe is called by the single periodic collector independently of HTTP reads.
func (r *Registry) Observe(ctx context.Context, source Sources, now time.Time) error {
	r.mu.RLock()
	previous := r.current
	r.mu.RUnlock()
	next := buildObservations(source, now.UTC(), previous)
	if err := r.recordSightings(ctx, next); err != nil {
		return err
	}
	r.mu.Lock()
	r.current = next
	r.mu.Unlock()
	return nil
}

func (r *Registry) recordSightings(ctx context.Context, observation observations) error {
	var seen []Key
	for key, addresses := range observation.devices {
		if slices.ContainsFunc(addresses, func(a Address) bool {
			return a.Confidence != "conflict" && (a.Leased || a.NUD == "REACHABLE")
		}) {
			seen = append(seen, key)
		}
	}
	if len(seen) == 0 {
		return nil
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, key := range seen {
		stamp := observation.at.Unix()
		if _, err := tx.ExecContext(ctx, `INSERT INTO device_profiles(zone, mac, first_seen, last_seen)
			SELECT ?, ?, ?, ?
			WHERE (SELECT count(*) FROM device_profiles) < ?
				OR EXISTS(SELECT 1 FROM device_profiles WHERE zone = ? AND mac = ?)
			ON CONFLICT(zone, mac) DO UPDATE SET
				first_seen = CASE WHEN first_seen = 0 THEN excluded.first_seen ELSE min(first_seen, excluded.first_seen) END,
				last_seen = max(last_seen, excluded.last_seen)`, key.Zone, key.MAC, stamp, stamp, maxProfiles, key.Zone, key.MAC); err != nil {
			return err
		}
	}
	return tx.Commit()
}

const profileColumns = "zone, mac, name, comment, offline_after_minutes, revision, first_seen, last_seen"

func (r *Registry) List(ctx context.Context, now time.Time) (List, error) {
	r.mu.RLock()
	observation := r.current
	r.mu.RUnlock()
	list := List{Devices: []Device{}, Unavailable: []string{},
		Stale:     observation.at.IsZero() || now.Before(observation.at) || now.Sub(observation.at) > 2*SampleInterval,
		Truncated: observation.truncated}
	if !observation.at.IsZero() {
		list.ObservedAt = &observation.at
		list.Unavailable = observation.unavailable
	}
	profiles := make(map[Key]Profile)
	rows, err := r.db.QueryContext(ctx, "SELECT "+profileColumns+" FROM device_profiles")
	if err != nil {
		return List{}, err
	}
	defer rows.Close()
	for rows.Next() {
		p, err := scanProfile(rows)
		if err != nil {
			return List{}, err
		}
		profiles[p.Key] = p
	}
	if err := rows.Err(); err != nil {
		return List{}, err
	}
	for key := range observation.devices {
		if _, ok := profiles[key]; !ok {
			profiles[key] = Profile{Key: key, Settings: Settings{OfflineAfterMinutes: defaultOfflineMinutes}}
		}
	}
	for key, profile := range profiles {
		device := Device{ID: key.ID(), Profile: profile, Addresses: observation.devices[key], Presence: "unknown"}
		if device.Addresses == nil {
			device.Addresses = []Address{}
		}
		if !list.Stale {
			switch {
			case slices.ContainsFunc(device.Addresses, func(a Address) bool { return a.Confidence == "observed" }):
				device.Presence = "observed"
			case key.Zone == observation.zone && observation.neighborsOK && !slices.Contains(observation.unavailable, "dhcp") &&
				!observation.truncated && profile.LastSeen > 0 && profile.OfflineAfterMinutes > 0 &&
				now.Sub(time.Unix(profile.LastSeen, 0)) >= time.Duration(profile.OfflineAfterMinutes)*time.Minute:
				device.Presence = "offline"
			}
		}
		list.Devices = append(list.Devices, device)
	}
	slices.SortFunc(list.Devices, func(a, b Device) int {
		if zone := strings.Compare(a.Zone, b.Zone); zone != 0 {
			return zone
		}
		return strings.Compare(a.MAC, b.MAC)
	})
	return list, nil
}

type profileScanner interface{ Scan(...any) error }

func scanProfile(row profileScanner) (Profile, error) {
	var p Profile
	err := row.Scan(&p.Zone, &p.MAC, &p.Name, &p.Comment, &p.OfflineAfterMinutes, &p.Revision, &p.FirstSeen, &p.LastSeen)
	return p, err
}

func (r *Registry) Save(ctx context.Context, key Key, edit Settings, revision uint64) (Profile, error) {
	key.MAC = canonicalMAC(key.MAC)
	edit.Name, edit.Comment = strings.TrimSpace(edit.Name), strings.TrimSpace(edit.Comment)
	if key.MAC == "" || len(key.Zone) == 0 || len(key.Zone) > 15 ||
		!validText(edit.Name, 64) || !validText(edit.Comment, 512) ||
		edit.OfflineAfterMinutes < 0 || edit.OfflineAfterMinutes > 10080 || revision > 1<<53-1 {
		return Profile{}, ErrInvalid
	}
	r.mu.RLock()
	_, observed := r.current.devices[key]
	r.mu.RUnlock()
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return Profile{}, err
	}
	defer tx.Rollback()
	existing, err := scanProfile(tx.QueryRowContext(ctx, "SELECT "+profileColumns+" FROM device_profiles WHERE zone = ? AND mac = ?", key.Zone, key.MAC))
	if errors.Is(err, sql.ErrNoRows) {
		if !observed {
			return Profile{}, ErrMissing
		}
		if revision != 0 {
			return Profile{}, ErrConflict
		}
		var count int
		if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM device_profiles").Scan(&count); err != nil {
			return Profile{}, err
		}
		if count >= maxProfiles {
			return Profile{}, ErrLimit
		}
	} else if err != nil {
		return Profile{}, err
	} else if existing.Revision != revision {
		return Profile{}, ErrConflict
	}
	result, err := scanProfile(tx.QueryRowContext(ctx, `INSERT INTO device_profiles
		(zone, mac, name, comment, offline_after_minutes, revision) VALUES (?, ?, ?, ?, ?, 1)
		ON CONFLICT(zone, mac) DO UPDATE SET name = excluded.name, comment = excluded.comment,
			offline_after_minutes = excluded.offline_after_minutes, revision = device_profiles.revision + 1
		RETURNING `+profileColumns, key.Zone, key.MAC, edit.Name, edit.Comment, edit.OfflineAfterMinutes))
	if err != nil {
		return Profile{}, err
	}
	return result, tx.Commit()
}

func validText(value string, limit int) bool {
	return utf8.ValidString(value) && utf8.RuneCountInString(value) <= limit &&
		!strings.ContainsFunc(value, unicode.IsControl)
}
