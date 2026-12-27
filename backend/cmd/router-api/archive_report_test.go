package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/managed"
	agent "github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

func scheduleFixture(t *testing.T, root string) (*age.X25519Identity, archiveSchedule) {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	cfg := archiveSchedule{Revision: rand.Text(), Enabled: true, Hours: 1, Keep: 2, MiB: 1, Recipient: id.Recipient().String()}
	if err := managed.Save(root, scheduleFile, cfg); err != nil {
		t.Fatal(err)
	}
	return id, cfg
}

func TestSnapshotScheduleProtection(t *testing.T) {
	root := t.TempDir()
	t.Setenv("STATE_DIRECTORY", root)
	db, _ := newAdministratorDB(t)
	_, net := inputPair(t)
	id, cfg := scheduleFixture(t, root)
	now := time.Now()
	var buf bytes.Buffer
	if err := captureSnapshot(t.Context(), db, &buf, now, true, func(context.Context) ([]agent.BackupConfig, error) { return snapshotFixture(net[:2:2]), nil }); err != nil {
		t.Fatal(err)
	}
	rep, err := verifiedBackup(t.Context(), buf.Bytes(), false)
	if err != nil || rep.Version != 5 || !rep.Integrity || rep.Decrypted || len(rep.Included) == 0 || len(rep.Missing) == 0 || rep.Secrets != "references" {
		t.Fatal("inventory", err)
	}
	if _, err = verifiedBackup(t.Context(), buf.Bytes()[:buf.Len()-3], true); err == nil {
		t.Fatal("incomplete ZIP")
	}
	inspect := func() (scheduleState, []scheduledFile) {
		t.Helper()
		s, files, err := inspectSchedule(root)
		if err != nil {
			t.Fatal(err)
		}
		describeScheduled(root, &s, files)
		return s, files
	}
	publish := func(suffix string) error {
		s, files := inspect()
		return publishScheduled(root, s, files, now, buf.Bytes(), rep, suffix)
	}
	suffix := rand.Text()
	if err = publish(suffix); err != nil {
		t.Fatal(err)
	}
	s, files := inspect()
	first := s.Items[0]
	if first.Report == nil || first.Report.Decrypted || first.VerifiedAt > 0 || !reflect.DeepEqual(*first.Report, rep) {
		t.Fatal("not decrypted yet")
	}
	before := inputEvidence(t, files[0].path)
	if publish(suffix) == nil {
		t.Fatal("overwritten")
	}
	wrong, _ := age.GenerateX25519Identity()
	pin := func(key string) error { return verifyAndPin(t.Context(), root, first.Name, key) }
	if pin(wrong.String()) == nil {
		t.Fatal("wrong key")
	}
	if err = pin(id.String()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, inputEvidence(t, files[0].path)) {
		t.Fatal("verification changed archive")
	}
	for range 3 {
		if err = publish(rand.Text()); err != nil {
			t.Fatal(err)
		}
	}
	s, _ = inspect()
	if s.Count != 2 || s.Protected != first.Name || s.ProtectionError {
		t.Fatal("pin lost")
	}
	for _, item := range s.Items {
		if item.Report == nil || item.Report.Decrypted != (item.Name == first.Name) || (item.VerifiedAt != 0) != item.Report.Decrypted {
			t.Fatal("incorrect recipient evidence")
		}
	}
	cfg.Keep = 1
	if managed.Save(root, scheduleFile, cfg) != nil || !errors.Is(publish(rand.Text()), errProtectedCopy) {
		t.Fatal("quota must not evict pin")
	}
	if !reflect.DeepEqual(before, inputEvidence(t, files[0].path)) {
		t.Fatal("lost pinned copy")
	}
	if os.WriteFile(files[0].path, []byte("damaged"), 0600) != nil {
		t.Fatal("tamper fixture")
	}
	s, _ = inspect()
	if !s.ProtectionError || s.Protected != "" || !errors.Is(publish(rand.Text()), errProtectedCopy) {
		t.Fatal("stale pin")
	}
	for _, item := range s.Items {
		if item.Name == first.Name && item.Report != nil {
			t.Fatal("modified file offered")
		}
	}
}

func TestSnapshotScheduleHistory(t *testing.T) {
	root := t.TempDir()
	t.Setenv("STATE_DIRECTORY", root)
	now := time.Unix(1780000000, 0)
	a := api{now: func() time.Time { return now }}
	var state scheduleState
	a.readAttempts(root, &state)
	if entries, _ := os.ReadDir(root); len(entries) != 0 {
		t.Fatal("read created files")
	}
	a.recordAttempt(true, &backupReport{Version: 5, Integrity: true}, "")
	a.recordAttempt(false, nil, "busy")
	now = now.Add(time.Hour)
	a.recordAttempt(true, nil, "rotation")
	a.recordAttempt(false, &backupReport{Version: 5, Integrity: true, Decrypted: true}, "")
	other := api{}
	other.readAttempts(root, &state)
	if state.HistoryUnavailable || !state.Failed || state.History.Scheduled.Success.Report.Decrypted || state.History.Scheduled.Failure.Problem != "rotation" || !state.History.Manual.Success.Report.Decrypted || state.History.Manual.Failure.Problem != "busy" || state.Restored != 0 {
		t.Fatal("history after restart")
	}
	if err := storeRecord(root, restoreTimeFile, restoreTime{now.Unix() - 10}); err != nil {
		t.Fatal(err)
	}
	other.readAttempts(root, &state)
	if state.Restored != now.Unix()-10 {
		t.Fatal("restoration date")
	}
	if err := os.Chmod(filepath.Join(root, recordsFile), 0644); err != nil {
		t.Fatal(err)
	}
	other.readAttempts(root, &state)
	if !state.HistoryUnavailable || state.History.Manual.Success != nil {
		t.Fatal("unsafe history")
	}
	if storeRecord(root, recordsFile, strings.Repeat("x", managed.Limit)) == nil {
		t.Fatal("oversized history")
	}
}
