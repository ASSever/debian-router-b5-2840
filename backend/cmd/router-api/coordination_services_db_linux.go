package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/authsession"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/devices"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const apiPrivateDir = "/var/lib/private/debian-router-b5-2840"

// Refuse migration, database creation or a new journal mode. We only own
// two logical records, not the database page image or any running sessions.
func serviceDB(ctx context.Context, write bool, fn func(*sql.Tx) error) error {
	path := filepath.Join(apiPrivateDir, "router.db")
	if _, err := serviceAccess(path, true, true); err != nil {
		return err
	}
	mode := "ro"
	if write {
		mode = "rw"
	}
	db, err := sql.Open("sqlite", "file:"+path+"?mode="+mode+"&_pragma=busy_timeout(3000)&_pragma=trusted_schema(0)&_pragma=foreign_keys(1)")
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var schema int
	var journal string
	if tx.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journal) != nil || journal != "delete" ||
		tx.QueryRowContext(ctx, `SELECT count(*)=4 AND min(version)=1 AND max(version)=4 AND NOT EXISTS
 (SELECT 1 FROM sqlite_schema WHERE type='trigger' AND tbl_name IN ('settings','device_profiles')) FROM schema_migrations`).Scan(&schema) != nil || schema != 1 {
		return errCoordRecovery
	}
	if err = fn(tx); err != nil {
		return err
	}
	if write {
		return tx.Commit()
	}
	return nil
}

func (p servicePart) databaseValue(ctx context.Context, tx *sql.Tx) (serviceValue, error) {
	v, err := serviceAccess(filepath.Join(apiPrivateDir, "router.db"), true, true)
	if err != nil {
		return v, err
	}
	if len(p.Batch) > 0 {
		if p.Kind != "devices" {
			return v, os.ErrInvalid
		}
		images := make([]devices.ProfileImage, len(p.Batch))
		for i, key := range p.Batch {
			images[i], err = devices.CaptureProfile(ctx, tx, key)
			if err != nil {
				return v, err
			}
		}
		v.Data, err = json.Marshal(images)
	} else if p.Kind == "devices" {
		var a devices.ProfileImage
		a, err = devices.CaptureProfile(ctx, tx, p.Device)
		if err == nil {
			v.Data, err = json.Marshal(a)
		}
	} else {
		var raw string
		raw, err = authsession.CapturePolicy(ctx, tx)
		v.Data = []byte(raw)
	}
	return v, err
}

func (p servicePart) writeDatabase(ctx context.Context, undo bool) error {
	return serviceDB(ctx, true, func(tx *sql.Tx) error {
		got, err := p.databaseValue(ctx, tx)
		from, to := p.pair(undo)
		if err != nil {
			return err
		}
		if got.equal(to) {
			return nil
		}
		if !got.equal(from) {
			return errCoordBusy
		}
		if p.Kind == "panel" {
			return authsession.RestorePolicy(ctx, tx, string(to.Data))
		}
		if len(p.Batch) > 0 {
			var images []devices.ProfileImage
			if json.Unmarshal(to.Data, &images) != nil || len(images) != len(p.Batch) {
				return os.ErrInvalid
			}
			rows := make([]devices.ArchivedProfile, len(images))
			for i, image := range images {
				if image.Key != p.Batch[i] {
					return os.ErrInvalid
				}
				if undo {
					if err := devices.RestoreProfile(ctx, tx, image); err != nil {
						return err
					}
				}
				rows[i] = image.ArchivedProfile
			}
			if undo {
				return nil
			}
			return devices.MergeProfiles(ctx, tx, rows)
		}
		var row devices.ProfileImage
		if json.Unmarshal(to.Data, &row) != nil || row.Key != p.Device {
			return os.ErrInvalid
		}
		if undo {
			return devices.RestoreProfile(ctx, tx, row)
		}
		return devices.MergeProfiles(ctx, tx, []devices.ArchivedProfile{row.ArchivedProfile})
	})
}
func (s *serviceImage) planDatabase(ctx context.Context, in serviceInput) error {
	if in.Device == nil && in.Policy == nil && in.profiles == nil {
		return nil
	}
	return serviceDB(ctx, false, func(tx *sql.Tx) error {
		if in.profiles != nil {
			if in.Device != nil {
				return os.ErrInvalid
			}
			part, err := planDeviceBatch(ctx, tx, *in.profiles)
			if err != nil {
				return err
			}
			s.Parts = append(s.Parts, part)
		}
		if in.Device != nil {
			names, e := roles.Runtime()
			if e != nil || in.Device.Zone != names.LAN {
				return os.ErrInvalid
			}
			raw, err := json.Marshal([]devices.ArchivedProfile{*in.Device})
			if err != nil {
				return err
			}
			rows, err := devices.ReadProfiles(string(raw))
			if err != nil || len(rows) != 1 {
				return os.ErrInvalid
			}
			p := servicePart{Kind: "devices", Device: in.Device.Key}
			p.Before, err = p.databaseValue(ctx, tx)
			if err != nil {
				return err
			}
			var old devices.ProfileImage
			if json.Unmarshal(p.Before.Data, &old) != nil || old.Revision < 0 || old.Revision >= 1<<53-1 || old.Exists && old.Settings == in.Device.Settings {
				return os.ErrInvalid
			}
			if !old.Exists && !devices.ProfileRoom(ctx, tx, p.Device) {
				return devices.ErrLimit
			}
			p.After = p.Before
			p.After.Data, err = json.Marshal(devices.ProfileImage{ArchivedProfile: *in.Device, Exists: true, Revision: old.Revision + 1})
			if err != nil {
				return err
			}
			s.Parts = append(s.Parts, p)
		}
		if in.Policy != nil {
			if !in.Policy.Valid() {
				return os.ErrInvalid
			}
			p := servicePart{Kind: "panel"}
			var err error
			p.Before, err = p.databaseValue(ctx, tx)
			if err != nil {
				return err
			}
			policy := authsession.Policy{Idle: 720, Absolute: 720}
			if len(p.Before.Data) > 0 && json.Unmarshal(p.Before.Data, &policy) != nil || policy == *in.Policy {
				return os.ErrInvalid
			}
			p.After = p.Before
			p.After.Data, err = json.Marshal(in.Policy)
			if err != nil {
				return err
			}
			s.Parts = append(s.Parts, p)
		}
		return nil
	})
}

func planDeviceBatch(ctx context.Context, tx *sql.Tx, rows []devices.ArchivedProfile) (servicePart, error) {
	p := servicePart{Kind: "devices"}
	names, err := roles.Runtime()
	if err != nil || len(rows) < 2 {
		return p, os.ErrInvalid
	}
	data, err := json.Marshal(rows)
	if err != nil {
		return p, err
	}
	checked, err := devices.ReadProfiles(string(data))
	if err != nil || !devices.ProfilesFit(ctx, tx, checked) {
		return p, os.ErrInvalid
	}
	for _, row := range checked {
		if row.Zone != names.LAN {
			return p, os.ErrInvalid
		}
		p.Batch = append(p.Batch, row.Key)
	}
	p.Before, err = p.databaseValue(ctx, tx)
	var images []devices.ProfileImage
	if err != nil || json.Unmarshal(p.Before.Data, &images) != nil || len(images) != len(checked) {
		return p, os.ErrInvalid
	}
	for i, old := range images {
		if old.Revision < 0 || old.Revision >= 1<<53-1 || old.Exists && old.Settings == checked[i].Settings {
			return p, os.ErrInvalid
		}
		images[i] = devices.ProfileImage{ArchivedProfile: checked[i], Exists: true, Revision: old.Revision + 1}
	}
	p.After = p.Before
	p.After.Data, err = json.Marshal(images)
	return p, err
}
