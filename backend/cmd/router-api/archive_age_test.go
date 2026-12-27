package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"filippo.io/age"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/managed"
	agent "github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSealedSnapshot(t *testing.T) {
	if testing.Short() {
		t.Skip("full strength password KDF")
	}
	if _, err := sealPassword([]byte("test"), "short"); err == nil {
		t.Fatal("short password")
	}
	p := "synthetic test passphrase"
	raw := bytes.Repeat([]byte("private fixture"), 8000)
	sealed, err := sealPassword(raw, p)
	if err != nil || bytes.Contains(sealed, raw[:30]) {
		t.Fatal("seal")
	}
	plain, err := openArchive(sealed, p)
	if err != nil || !bytes.Equal(plain, raw) {
		t.Fatal("decrypt")
	}
	if b, e := openArchive(sealed, p+"!"); e == nil || len(b) != 0 {
		t.Fatal("wrong password")
	}
	if b, e := openArchive(sealed[:len(sealed)-1], p); e == nil || len(b) != 0 {
		t.Fatal("truncated")
	}
	sealed[len(sealed)-2] ^= 1
	if b, e := openArchive(sealed, p); e == nil || len(b) != 0 {
		t.Fatal("corrupt")
	}
}
func TestScheduleRetention(t *testing.T) {
	root := t.TempDir()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	s := archiveSchedule{Revision: "initial", Enabled: true, Hours: 1, Keep: 2, MiB: 1}
	if s.valid() {
		t.Fatal("no recipient")
	}
	s.Recipient = id.String()
	if s.valid() {
		t.Fatal("private key accepted")
	}
	s.Recipient = id.Recipient().String()
	if err := managed.Save(root, scheduleFile, s); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1780000000, 0)
	store := func(size int) error {
		state, files, err := inspectSchedule(root)
		if err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Hour)
		return publishScheduled(root, state, files, now, bytes.Repeat([]byte("x"), size), backupReport{}, rand.Text())
	}
	// Require a real recipient check before rotation may remove any copy.
	db, _ := newAdministratorDB(t)
	_, net := inputPair(t)
	var buf bytes.Buffer
	if err := captureSnapshot(t.Context(), db, &buf, now, true, func(context.Context) ([]agent.BackupConfig, error) { return snapshotFixture(net[:2:2]), nil }); err != nil {
		t.Fatal(err)
	}
	report, err := verifiedBackup(t.Context(), buf.Bytes(), false)
	if err != nil {
		t.Fatal(err)
	}
	state, files, err := inspectSchedule(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := publishScheduled(root, state, files, now, buf.Bytes(), report, rand.Text()); err != nil {
		t.Fatal(err)
	}
	if store(500) != nil || store(500) == nil {
		t.Fatal("unconfirmed rotation")
	}
	_, files, err = inspectSchedule(root)
	if err != nil || len(files) != 2 {
		t.Fatal("initial copies")
	}
	if err := verifyAndPin(t.Context(), root, filepath.Base(files[0].path), id.String()); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, scheduleFolder)
	other := filepath.Join(dir, "manual.age")
	if err := os.WriteFile(other, nil, 0600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := store(600000); err != nil {
			t.Fatal(err)
		}
	}
	state, files, err = inspectSchedule(root)
	if err != nil || state.Count != 2 || state.Bytes > 1<<20 {
		t.Fatal("quota")
	}
	if store(1<<20) == nil {
		t.Fatal("oversize archive")
	}
	data, err := os.ReadFile(files[1].path)
	if err != nil {
		t.Fatal("lost last copy")
	}
	if b, e := openArchive(data, id.String()); e != nil || len(b) != 600000 {
		t.Fatal("recipient")
	}
	for i := 0; i < 3; i++ {
		if err := store(200); err != nil {
			t.Fatal(err)
		}
	}
	if state, _, err := inspectSchedule(root); err != nil || state.Count != 2 {
		t.Fatal("retention")
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatal("lost unrelated file")
	}
}
