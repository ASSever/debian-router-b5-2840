package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sync"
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
	Config archiveSchedule `json:"config"`
	Count  int             `json:"count"`
	Bytes  int64           `json:"bytes"`
	Latest int64           `json:"latest"`
	Failed bool            `json:"failed"`
}
type scheduler struct {
	sync.Mutex
	failed bool
}

func loadSchedule(root string) (archiveSchedule, error) {
	var s archiveSchedule
	path := filepath.Join(root, scheduleFile)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return archiveSchedule{Revision: "initial", Hours: 24, Keep: 7, MiB: 128}, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || managed.Load(path, &s) != nil || s.Revision == "" || !s.valid() {
		return s, errors.New("invalid backup schedule")
	}
	return s, nil
}

var autoName = regexp.MustCompile(`^auto-[0-9]{13}-[A-Z2-7]{26}\.age$`)

type scheduledFile struct {
	path string
	size int64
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
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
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
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			return state, nil, errors.New("unsafe archive")
		}
		files = append(files, scheduledFile{filepath.Join(dir, entry.Name()), info.Size()})
		state.Count++
		state.Bytes += info.Size()
		state.Latest = max(state.Latest, info.ModTime().Unix())
	}
	return state, files, nil
}

func (a *api) schedulePanel(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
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
	state, _, err := inspectSchedule(root)
	if err == nil && write {
		if input.Config.Revision != state.Config.Revision {
			writeJSON(w, 409, map[string]string{"error": "stale_schedule"})
			return
		}
		input.Config.Revision = rand.Text()
		if err = managed.Save(root, scheduleFile, input.Config); err == nil {
			state, _, err = inspectSchedule(root)
			if err == nil && state.Config != input.Config {
				err = errors.New("schedule readback")
			}
		}
	}
	if err != nil {
		writeJSON(w, 503, map[string]string{"error": "schedule_unavailable"})
		return
	}
	state.Failed = a.scheduler.failed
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
		return
	}
	if !s.Enabled {
		return
	}
	now := a.now()
	if state.Count > 0 && now.Before(time.Unix(state.Latest, 0).Add(time.Duration(s.Hours)*time.Hour)) {
		return
	}
	release, err := stateBarrier(true)
	if err != nil {
		return
	}
	defer release()
	if _, err = os.Lstat(filepath.Join(root, restoreJournalName)); !errors.Is(err, os.ErrNotExist) {
		a.scheduler.failed = true
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	var buf bytes.Buffer
	err = captureSnapshot(ctx, a.db, &buf, now, true, loadBackupConfigs)
	if err == nil {
		err = saveScheduled(root, state, files, now, buf.Bytes())
	}
	clear(buf.Bytes())
	a.scheduler.failed = err != nil
	result := "success"
	if err != nil {
		result = "failed"
	}
	event := a.configAuditEvent(&http.Request{}, "scheduled", "backup")
	event.Result = result
	a.persistConfigAudit(ctx, event)
}

func saveScheduled(root string, state scheduleState, files []scheduledFile, now time.Time, raw []byte) error {
	recipient, err := age.ParseX25519Recipient(state.Config.Recipient)
	if err != nil {
		return err
	}
	sealed, err := sealArchive(raw, recipient)
	if err != nil {
		return err
	}
	quota := int64(state.Config.MiB) << 20
	if int64(len(sealed)) > quota {
		return errors.New("archive exceeds quota")
	}
	name := fmt.Sprintf("auto-%013d-%s.age", now.UnixMilli(), rand.Text())
	if !autoName.MatchString(name) {
		return errors.New("invalid schedule time")
	}
	// Always publish and sync first. Never delete a good backup to make room.
	if err = publishLocal(root, scheduleFolder, name, sealed); err != nil {
		return err
	}
	size := state.Bytes + int64(len(sealed))
	for len(files) >= state.Config.Keep || size > quota {
		if len(files) == 0 {
			return errors.New("invalid archive inventory")
		}
		if err = os.Remove(files[0].path); err != nil {
			return err
		}
		size -= files[0].size
		files = files[1:]
	}
	return nil
}
