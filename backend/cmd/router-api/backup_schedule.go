package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"syscall"
	"time"

	"filippo.io/age"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/managed"
)

const scheduleFile = "archive-schedule.json"
const scheduleFolder = "scheduled"
const scheduleRoute = "/api/backup/schedule"

type archiveSchedule struct {
	Revision  string `json:"revision"`
	Enabled   bool   `json:"enabled"`
	Recipient string `json:"recipient"`
	Hours     int    `json:"hours"`
	Keep      int    `json:"keep"`
	MiB       int    `json:"mib"`
}

func (s archiveSchedule) valid() bool {
	if s.Hours < 1 || s.Hours > 720 || s.Keep < 1 || s.Keep > 64 || s.MiB < 1 || s.MiB > 4096 {
		return false
	}
	if s.Recipient == "" {
		return !s.Enabled
	}
	_, err := age.ParseX25519Recipient(s.Recipient)
	return err == nil
}

type scheduleState struct {
	Config             archiveSchedule `json:"config"`
	Count              int             `json:"count"`
	Bytes              int64           `json:"bytes"`
	Latest             int64           `json:"latest"`
	Failed             bool            `json:"failed"`
	History            backupHistory   `json:"history"`
	HistoryUnavailable bool            `json:"history_unavailable"`
	Restored           int64           `json:"restored"`
	Items              []scheduledItem `json:"items"`
	Protected          string          `json:"protected,omitempty"`
	Truncated          bool            `json:"truncated"`
	ProtectionError    bool            `json:"protection_error"`
}
type scheduler struct {
	sync.Mutex
	failed      bool
	records     sync.Mutex
	unsaved     *backupHistory
	unavailable bool
}

func loadSchedule(root string) (archiveSchedule, error) {
	var s archiveSchedule
	path := filepath.Join(root, scheduleFile)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return archiveSchedule{Revision: "initial", Hours: 24, Keep: 7, MiB: 128}, nil
	}
	if err != nil || !ownedArchive(info) || managed.Load(path, &s) != nil || s.Revision == "" || !s.valid() {
		return s, errors.New("invalid backup schedule")
	}
	return s, nil
}

var autoName = regexp.MustCompile(`^auto-[0-9]{13}-[A-Z2-7]{26}\.age$`)

type scheduledFile struct {
	path string
	size int64
	info os.FileInfo
}

func inspectSchedule(root string) (scheduleState, []scheduledFile, error) {
	var state scheduleState
	s, err := loadSchedule(root)
	if err != nil {
		return state, nil, err
	}
	state.Config = s
	dir := filepath.Join(root, scheduleFolder)
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return state, nil, nil
	}
	if err != nil || !ownedArchiveDir(info) {
		return state, nil, errors.New("unsafe archive folder")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return state, nil, err
	}
	var files []scheduledFile
	for _, entry := range entries {
		if !autoName.MatchString(entry.Name()) {
			continue
		}
		info, err := entry.Info()
		if err != nil || !ownedArchive(info) || info.Size() > maxSealedBytes || info.Size() == 0 || state.Count >= 128 {
			return state, nil, errors.New("unsafe archive")
		}
		files = append(files, scheduledFile{filepath.Join(dir, entry.Name()), info.Size(), info})
		state.Count++
		state.Bytes += info.Size()
		state.Latest = max(state.Latest, info.ModTime().Unix())
	}
	return state, files, nil
}

func (a *api) schedulePanel(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPut {
		r.Header.Set("X-Router-Passive", "1")
	}
	if !a.authorizeAdministrator(w, r) {
		return
	}
	if r.URL.RawQuery != "" {
		writeJSON(w, 400, map[string]string{"error": "invalid_schedule"})
		return
	}
	var input struct {
		Config   archiveSchedule `json:"config"`
		Password string          `json:"password"`
		Confirm  bool            `json:"confirm"`
	}
	write := r.Method == http.MethodPut
	if write {
		if !sameOrigin(r) {
			writeJSON(w, 403, map[string]string{"error": "origin_rejected"})
			return
		}
		if decodeLimitedJSON(w, r, &input, 4096) != nil || !input.Confirm || !input.Config.valid() {
			writeJSON(w, 400, map[string]string{"error": "invalid_schedule"})
			return
		}
		if !a.verifyAgain(w, r, input.Password) {
			return
		}
	}
	root := proxyStateDirectory()
	if !a.scheduler.TryLock() {
		writeJSON(w, 409, map[string]string{"error": "snapshot_busy"})
		return
	}
	defer a.scheduler.Unlock()
	state, files, err := inspectSchedule(root)
	if err == nil && write {
		if input.Config.Revision != state.Config.Revision {
			writeJSON(w, 409, map[string]string{"error": "stale_schedule"})
			return
		}
		input.Config.Revision = rand.Text()
		if err = managed.Save(root, scheduleFile, input.Config); err == nil {
			state, files, err = inspectSchedule(root)
			if err == nil && state.Config != input.Config {
				err = errors.New("schedule readback")
			}
		}
	}
	if err != nil {
		writeJSON(w, 503, map[string]string{"error": "schedule_unavailable"})
		return
	}
	a.readAttempts(root, &state)
	describeScheduled(root, &state, files)
	writeJSON(w, 200, state)
}

func (a *api) scheduleArchives(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		a.checkSchedule(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func (a *api) checkSchedule(ctx context.Context) {
	if !a.writes.TryLock() {
		return
	}
	defer a.writes.Unlock()
	a.scheduler.Lock()
	defer a.scheduler.Unlock()
	root := proxyStateDirectory()
	state, files, err := inspectSchedule(root)
	s := state.Config
	if err != nil {
		a.scheduler.failed = true
		a.recordAttempt(true, nil, "inventory")
		return
	}
	if !s.Enabled {
		return
	}
	now := a.now()
	// A bare filename may be a legacy copy or an interrupted write.
	// Only a published receipt may postpone the next run.
	if state.Count > 0 && now.Before(time.Unix(state.Latest, 0).Add(time.Duration(s.Hours)*time.Hour)) {
		for _, file := range files {
			if file.info.ModTime().Unix() != state.Latest {
				continue
			}
			var receipt archiveReceipt
			name := filepath.Base(file.path)
			if optionalRecord(filepath.Dir(file.path), name+".report", &receipt) == nil && receipt.Name == name && receipt.Report.Integrity {
				return
			}
		}
	}
	if state.Count >= 128 {
		a.scheduler.failed = true
		a.recordAttempt(true, nil, "quota")
		return
	}
	release, err := stateBarrier(true)
	if err != nil {
		return
	}
	defer release()
	if _, err = os.Lstat(filepath.Join(root, restoreJournalName)); !errors.Is(err, os.ErrNotExist) {
		a.scheduler.failed = true
		a.recordAttempt(true, nil, "busy")
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	var buf bytes.Buffer
	err = captureSnapshot(ctx, a.db, &buf, now, true, loadBackupConfigs)
	var report backupReport
	if err == nil {
		report, err = verifiedBackup(ctx, buf.Bytes(), false)
	}
	if err == nil {
		err = publishScheduled(root, state, files, now, buf.Bytes(), report, rand.Text())
	}
	clear(buf.Bytes())
	var detail *backupReport
	if report.Integrity {
		detail = &report
	}
	a.recordAttempt(true, detail, backupProblem(err))
	a.scheduler.failed = err != nil
	result := "success"
	if err != nil {
		result = "failed"
	}
	event := a.configAuditEvent(&http.Request{}, "scheduled", "backup")
	event.Result = result
	a.persistConfigAudit(ctx, event)
}

func backupProblem(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, errSnapshotBusy):
		return "busy"
	case errors.Is(err, errProtectedCopy):
		return "protected"
	case errors.Is(err, errRotation):
		return "rotation"
	case errors.Is(err, errArchiveQuota):
		return "quota"
	case errors.Is(err, syscall.ENOSPC):
		return "space"
	case errors.Is(err, errBackupNeedsEncryption):
		return "encryption"
	default:
		return "unavailable"
	}
}
