package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/devices"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/monitor"
	agent "github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

const previewRoute = "/api/backup/preview"

type previewTicket struct {
	session, archive, base [32]byte
	expires                time.Time
}
type difference struct {
	Component string `json:"component"`
	Changes   int    `json:"changes"`
	Available bool   `json:"available"`
}
type restorePreview struct {
	Plan        string       `json:"plan"`
	Version     int          `json:"version"`
	Created     time.Time    `json:"created"`
	Bytes       int          `json:"bytes"`
	Entries     int          `json:"entries"`
	Schema      int          `json:"schema"`
	Differences []difference `json:"differences"`
	Report      backupReport `json:"report"`
}
type restoreInputs struct {
	Files    []agent.BackupConfig
	Profiles []devices.ArchivedProfile
}

func (a *api) liveInputs(ctx context.Context) (restoreInputs, error) {
	var in restoreInputs
	files, err := loadBackupConfigs(ctx)
	if err != nil {
		return in, err
	}
	in.Files = files
	rows, err := a.db.QueryContext(ctx, "SELECT zone,mac,name,comment,offline_after_minutes FROM device_profiles WHERE name!='' OR comment!='' OR offline_after_minutes!=15 ORDER BY zone,mac")
	if err != nil {
		return in, err
	}
	defer rows.Close()
	for rows.Next() {
		var p devices.ArchivedProfile
		if err = rows.Scan(&p.Zone, &p.MAC, &p.Name, &p.Comment, &p.OfflineAfterMinutes); err != nil {
			return in, err
		}
		in.Profiles = append(in.Profiles, p)
	}
	return in, rows.Err()
}
func findFile(files []agent.BackupConfig, name string) (agent.BackupConfig, bool) {
	for _, f := range files {
		if f.Name == name {
			return f, true
		}
	}
	return agent.BackupConfig{}, false
}
func changedProfiles(current, archived []devices.ArchivedProfile) []devices.ArchivedProfile {
	index := map[devices.Key]devices.Settings{}
	for _, p := range current {
		index[p.Key] = p.Settings
	}
	var result []devices.ArchivedProfile
	for _, p := range archived {
		if s, ok := index[p.Key]; !ok || s != p.Settings {
			result = append(result, p)
		}
	}
	return result
}
func previewChanges(in restoreInputs, archive restoreArchive) []difference {
	count, allow := agent.CheckPool(in.Files, archive.configs)
	profiles := changedProfiles(in.Profiles, archive.profiles)
	mon := difference{Component: "monitor"}
	if next, ok := findFile(archive.configs, agent.RestoreMonitor); ok {
		if prev, exists := findFile(in.Files, next.Name); !exists || !bytes.Equal(prev.Data, next.Data) {
			mon.Changes = 1
			mon.Available = monitor.ValidateBackup(next.Data) == nil
		}
	}
	return []difference{{"devices", len(profiles), len(profiles) > 0}, mon, {"network", count, allow}}
}
func selectComponents(names string, in restoreInputs, archive restoreArchive, diffs []difference) (restoreArchive, bool) {
	result := restoreArchive{expected: agent.RestoreBase(in.Files)}
	allowed := map[string]bool{}
	for _, d := range diffs {
		allowed[d.Component] = d.Available
	}
	for _, component := range strings.Split(names, ",") {
		if !allowed[component] {
			return restoreArchive{}, false
		}
		delete(allowed, component)
		switch component {
		case "devices":
			result.profiles = changedProfiles(in.Profiles, archive.profiles)
		case "monitor", "network":
			name := agent.RestoreMonitor
			if component == "network" {
				name = agent.RestoreLAN
			}
			file, ok := findFile(archive.configs, name)
			if !ok {
				return restoreArchive{}, false
			}
			result.configs = append(result.configs, file)
		default:
			return restoreArchive{}, false
		}
	}
	return result, true
}

// Both routes hold the exclusive write guard. Only bounded, expiring digests
// survive the request. The browser has to resubmit the same authenticated ZIP.
func (a *api) selectRestore(w http.ResponseWriter, r *http.Request, archive restoreArchive, raw []byte) (restoreArchive, bool) {
	var none restoreArchive
	if r.URL.RawQuery != "" {
		writeJSON(w, 400, map[string]string{"error": "invalid_selection"})
		return none, false
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	in, err := a.liveInputs(ctx)
	if err != nil {
		writeJSON(w, 409, map[string]string{"error": "snapshot_busy"})
		return none, false
	}
	data, err := json.Marshal(in)
	if err != nil {
		writeJSON(w, 503, map[string]string{"error": "preview_failed"})
		return none, false
	}
	defer clear(data)
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		writeJSON(w, 403, map[string]string{"error": "reauth_required"})
		return none, false
	}
	now := a.now()
	ticket := previewTicket{sha256.Sum256([]byte(cookie.Value)), sha256.Sum256(raw), sha256.Sum256(data), now.Add(5 * time.Minute)}
	diffs := previewChanges(in, archive)
	for k, t := range a.previews {
		if !t.expires.After(now) {
			delete(a.previews, k)
		}
	}
	if r.URL.Path == previewRoute {
		if a.previews == nil {
			a.previews = map[string]previewTicket{}
		}
		if len(a.previews) >= 64 {
			writeJSON(w, 429, map[string]string{"error": "preview_limit"})
			return none, false
		}
		plan := rand.Text()
		a.previews[plan] = ticket
		writeJSON(w, 200, restorePreview{plan, archive.format.Version, archive.format.CreatedAt, len(raw), archive.entries, 2, diffs, describeBackup(archive, len(raw), r.Header.Get("Content-Type") != "application/zip")})
		return none, false
	}
	plan := r.Header.Get("X-Restore-Plan")
	prev, ok := a.previews[plan]
	if !ok || prev.session != ticket.session || prev.archive != ticket.archive || prev.base != ticket.base || r.Header.Get("X-Restore-Confirm") != "apply" {
		writeJSON(w, 409, map[string]string{"error": "preview_required"})
		return none, false
	}
	delete(a.previews, plan)
	selected, ok := selectComponents(r.Header.Get("X-Restore-Components"), in, archive, diffs)
	if !ok {
		writeJSON(w, 400, map[string]string{"error": "invalid_selection"})
		return none, false
	}
	selected.plan = plan
	return selected, true
}
