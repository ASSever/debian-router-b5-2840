package devices

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"regexp"
)

type ArchivedProfile struct {
	Key
	Settings
}

var archiveZone = regexp.MustCompile("^[a-zA-Z0-9_.-]{1,15}$")

func ReadProfiles(raw string) ([]ArchivedProfile, error) {
	if raw == "" {
		return nil, nil
	}
	var profiles []ArchivedProfile
	decoder := json.NewDecoder(bytes.NewBufferString(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&profiles) != nil || profiles == nil || decoder.Decode(new(any)) != io.EOF || len(profiles) > maxProfiles {
		return nil, ErrInvalid
	}
	seen := map[Key]bool{}
	for _, p := range profiles {
		if seen[p.Key] || !archiveZone.MatchString(p.Zone) || p.MAC == "" || p.MAC != canonicalMAC(p.MAC) || !validText(p.Name, 64) || !validText(p.Comment, 512) || p.OfflineAfterMinutes < 0 || p.OfflineAfterMinutes > 10080 {
			return nil, ErrInvalid
		}
		seen[p.Key] = true
	}
	return profiles, nil
}

// Preserve observations and any local profiles not in the archive.
func MergeProfiles(ctx context.Context, tx *sql.Tx, profiles []ArchivedProfile) error {
	for _, p := range profiles {
		var got Settings
		err := tx.QueryRowContext(ctx, `INSERT INTO device_profiles
 (zone,mac,name,comment,offline_after_minutes,revision) VALUES(?,?,?,?,?,1)
 ON CONFLICT(zone,mac) DO UPDATE SET name=excluded.name, comment=excluded.comment,
 offline_after_minutes=excluded.offline_after_minutes, revision=device_profiles.revision+1
 RETURNING name,comment,offline_after_minutes`, p.Zone, p.MAC, p.Name, p.Comment, p.OfflineAfterMinutes).Scan(&got.Name, &got.Comment, &got.OfflineAfterMinutes)
		if err != nil || got != p.Settings {
			return errors.New("profile restore failed")
		}
	}
	var count int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM device_profiles").Scan(&count); err != nil || count > maxProfiles {
		return ErrLimit
	}
	return nil
}
