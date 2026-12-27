package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/managed"
	agent "github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

// Never expose source filenames, free-form values, hashes of settings,
// provider URLs, or key material through the summary.
type backupReport struct {
	Version   int      `json:"version"`
	Bytes     int      `json:"bytes"`
	Included  []string `json:"included"`
	Excluded  []string `json:"excluded"`
	Missing   []string `json:"missing"`
	Secrets   string   `json:"secrets"`
	Integrity bool     `json:"integrity"`
	Decrypted bool     `json:"decrypted"`
}

func describeBackup(a restoreArchive, n int, decrypted bool) backupReport {
	out := backupReport{Version: a.format.Version, Bytes: n, Integrity: true, Decrypted: decrypted, Secrets: "legacy"}
	if a.format.Version < 5 {
		out.Missing = []string{"legacy-inventory", "credential-review"}
	} else {
		out.Secrets = "references"
		for class, mode := range referencePolicy(a.resources) {
			switch mode {
			case "reissue", "reenter", "confirm-recipient", "separate":
				out.Missing = append(out.Missing, class)
			}
		}
	}
	if a.format.Version >= 4 {
		// validateMembers has already matched the complete canonical inventory.
		out.Excluded = slices.Clone(a.format.Excluded)
		byID := map[string]bool{}
		for _, row := range a.format.Coverage {
			if len(row.Members) > 0 {
				out.Included = append(out.Included, row.ID)
				byID[row.ID] = true
			}
			if row.Use == "excluded" {
				out.Excluded = append(out.Excluded, row.ID)
			}
		}
		for _, row := range a.format.Coverage {
			if len(row.Members) == 0 {
				continue
			}
			for _, id := range row.Requires {
				if !byID[id] {
					out.Missing = append(out.Missing, id)
				}
			}
		}
	} else {
		out.Included = []string{"database"}
		out.Excluded = []string{"legacy-inventory"}
	}
	slices.Sort(out.Missing)
	out.Missing = slices.Compact(out.Missing)
	slices.Sort(out.Excluded)
	out.Excluded = slices.Compact(out.Excluded)
	return out
}

func verifiedBackup(ctx context.Context, raw []byte, decrypted bool) (backupReport, error) {
	a, err := parseRestoreArchive(ctx, raw, "")
	if err != nil {
		return backupReport{}, err
	}
	return describeBackup(a, len(raw), decrypted), nil
}

type backupEstimate struct {
	Report             backupReport `json:"report"`
	EncryptedBytes     int64        `json:"encrypted_bytes"`
	Free               *uint64      `json:"free"`
	EncryptionRequired bool         `json:"encryption_required"`
	ScheduleRevision   string       `json:"schedule_revision"`
}

func (a *api) estimateBackup(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	// A projection must not refresh the session or consume a permit.
	r.Header.Set("X-Router-Passive", "1")
	if !a.authorizeAdministrator(w, r) {
		return
	}
	if r.URL.RawQuery != "" {
		writeJSON(w, 400, map[string]string{"error": "invalid_estimate"})
		return
	}
	// Estimates may wait on the agent. They must never block logout or
	// monopolize the single connection used for administrator sessions.
	if !a.estimating.TryLock() {
		writeJSON(w, 409, map[string]string{"error": "snapshot_busy"})
		return
	}
	defer a.estimating.Unlock()
	if !a.writes.TryRLock() {
		writeJSON(w, 409, map[string]string{"error": "snapshot_busy"})
		return
	}
	defer a.writes.RUnlock()
	root := proxyStateDirectory()
	release, err := stateBarrier(false)
	if err != nil {
		writeJSON(w, 409, map[string]string{"error": "snapshot_busy"})
		return
	}
	defer release()
	if _, err = os.Lstat(filepath.Join(root, restoreJournalName)); !errors.Is(err, os.ErrNotExist) {
		writeJSON(w, 409, map[string]string{"error": "snapshot_busy"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	var b bytes.Buffer
	defer func() { clear(b.Bytes()) }()
	guarded := false
	path, err := filepath.Abs(filepath.Join(root, "router.db"))
	if err != nil {
		writeJSON(w, 503, map[string]string{"error": "estimate_unavailable"})
		return
	}
	source := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro"}
	reader, err := sql.Open("sqlite", source.String())
	if err != nil {
		writeJSON(w, 503, map[string]string{"error": "estimate_unavailable"})
		return
	}
	defer reader.Close()
	reader.SetMaxOpenConns(1)
	err = captureSnapshot(ctx, reader, &b, a.now(), true, func(ctx context.Context) ([]agent.BackupConfig, error) {
		files, err := loadBackupConfigs(ctx)
		if err == nil {
			guarded = requiresEncryption(files)
		}
		return files, err
	})
	if err != nil {
		code := 503
		if errors.Is(err, errSnapshotBusy) {
			code = 409
		}
		writeJSON(w, code, map[string]string{"error": "estimate_unavailable"})
		return
	}
	parsed, err := parseRestoreArchive(ctx, b.Bytes(), "")
	var schedule archiveSchedule
	if err != nil || json.Unmarshal(parsed.resources["reference/schedule.json"], &schedule) != nil {
		writeJSON(w, 503, map[string]string{"error": "estimate_unavailable"})
		return
	}
	folder := filepath.Join(root, scheduleFolder)
	if _, err = os.Lstat(folder); errors.Is(err, os.ErrNotExist) {
		folder = root
	}
	// Reserve space for age framing and an extra chunk, before any rotation.
	bound := int64(b.Len() + 4096 + 16*(1+b.Len()/65536))
	if !a.authorizeAdministrator(w, r) {
		return
	}
	writeJSON(w, 200, backupEstimate{describeBackup(parsed, b.Len(), false), bound, backupAvailable(folder), guarded, schedule.Revision})
}

const recordsFile = "archive-records.json"
const protectionFile = "archive-protected.json"
const restoreTimeFile = "archive-restored.json"

type backupAttempt struct {
	At      int64         `json:"at"`
	Report  *backupReport `json:"report,omitempty"`
	Problem string        `json:"problem,omitempty"`
}
type backupAttempts struct {
	Success *backupAttempt `json:"success,omitempty"`
	Failure *backupAttempt `json:"failure,omitempty"`
}
type backupHistory struct {
	Manual    backupAttempts `json:"manual"`
	Scheduled backupAttempts `json:"scheduled"`
}
type restoreTime struct {
	At int64 `json:"at"`
}

// These files belong only to local diagnostics. None is a snapshot input.
func optionalRecord(root, name string, v any) error {
	path := filepath.Join(root, name)
	st, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !ownedArchive(st) || st.Size() > managed.Limit {
		return errInvalidArchive
	}
	return managed.Load(path, v)
}

func storeRecord(root, name string, value any) error {
	path := filepath.Join(root, name)
	if st, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) && (err != nil || !ownedArchive(st)) {
		return errInvalidArchive
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) >= managed.Limit {
		return errInvalidArchive
	}
	if err = managed.Save(root, name, value); err != nil {
		return err
	}
	d, err := os.Open(root)
	if err != nil {
		return err
	}
	defer d.Close()
	if err = d.Sync(); err != nil {
		return err
	}
	st, err := os.Lstat(path)
	if err != nil || !ownedArchive(st) || st.Size() > managed.Limit {
		return errInvalidArchive
	}
	data, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(bytes.TrimSpace(data), raw) {
		return errInvalidArchive
	}
	return nil
}

// The scheduler serializes its own attempts. HTTP handoff runs after the
// configuration barrier is released and may finish concurrently with it.
func (a *api) recordAttempt(automatic bool, report *backupReport, problem string) {
	a.scheduler.records.Lock()
	defer a.scheduler.records.Unlock()
	root := proxyStateDirectory()
	if !filepath.IsAbs(root) {
		return
	}
	var h backupHistory
	if a.scheduler.unsaved != nil {
		h = *a.scheduler.unsaved
	} else if optionalRecord(root, recordsFile, &h) != nil {
		a.scheduler.unavailable = true
		return
	}
	entry := backupAttempt{At: a.now().Unix(), Report: report, Problem: problem}
	slot := &h.Manual
	if automatic {
		slot = &h.Scheduled
	}
	if problem != "" {
		slot.Failure = &entry
	} else {
		slot.Success = &entry
	}
	if storeRecord(root, recordsFile, h) != nil {
		a.scheduler.unsaved = &h
		return
	}
	a.scheduler.unsaved = nil
	a.scheduler.unavailable = false
}

func (a *api) readAttempts(root string, state *scheduleState) {
	a.scheduler.records.Lock()
	defer a.scheduler.records.Unlock()
	if a.scheduler.unsaved != nil {
		state.History = *a.scheduler.unsaved
		state.HistoryUnavailable = true
	} else if a.scheduler.unavailable || optionalRecord(root, recordsFile, &state.History) != nil {
		state.History = backupHistory{}
		state.HistoryUnavailable = true
	}
	var restored restoreTime
	if optionalRecord(root, restoreTimeFile, &restored) != nil {
		state.HistoryUnavailable = true
	} else {
		state.Restored = restored.At
	}
	s := state.History.Scheduled
	state.Failed = a.scheduler.failed || s.Failure != nil && (s.Success == nil || s.Failure.At > s.Success.At)
}
