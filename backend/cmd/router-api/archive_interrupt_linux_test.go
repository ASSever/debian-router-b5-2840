package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/database"
	agent "github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

func TestSnapshotScheduleFinalization(t *testing.T) {
	db, _ := newAdministratorDB(t)
	root := t.TempDir()
	socket := filepath.Join(root, "fixture.sock")
	t.Setenv("ROUTER_AGENT_SOCKET", socket)
	id := "0123456789abcdef0123456789abcdef"
	journal := func() {
		if err := agent.SaveRestoreJSON(filepath.Join(root, restoreJournalName), apiRestoreJournal{ID: id}); err != nil {
			t.Fatal(err)
		}
	}
	assertMissing := func() {
		if _, err := os.Stat(filepath.Join(root, restoreTimeFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("false restore date")
		}
	}
	ctx := t.Context()
	journal()
	scheduleAgent(t, socket)
	if ok, err := recoverRestore(ctx, db, root); ok || err != nil {
		t.Fatal("uncommitted recovery", err)
	}
	assertMissing()
	journal()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if database.CommitSelectiveRestore(ctx, tx, id) != nil || tx.Commit() != nil {
		t.Fatal("commit decision")
	}
	t.Setenv("ROUTER_AGENT_SOCKET", socket+".down")
	if ok, err := recoverRestore(ctx, db, root); !ok || err == nil {
		t.Fatal("pending finalization")
	}
	assertMissing()
	t.Setenv("ROUTER_AGENT_SOCKET", socket)
	if ok, err := recoverRestore(ctx, db, root); !ok || err != nil {
		t.Fatal("finalization", err)
	}
	var at restoreTime
	if optionalRecord(root, restoreTimeFile, &at) != nil || at.At <= 0 {
		t.Fatal("missing timestamp")
	}
}

func TestSnapshotScheduleInterrupt(t *testing.T) {
	if point := os.Getenv("B5_LAB_SCHEDULE_STOP"); point != "" {
		if len(os.Args) < 3 || os.Args[len(os.Args)-1] != "private-scheduler-child" {
			t.Fatal("invalid child")
		}
		root, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		s, files, err := inspectSchedule(root)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(os.Stdin)
		if err != nil {
			t.Fatal(err)
		}
		report, err := verifiedBackup(t.Context(), raw, false)
		if err != nil {
			t.Fatal(err)
		}
		err = publishWithCheckpoints(root, s, files, time.Now(), raw, report, rand.Text(), func(at string) {
			if at == point {
				_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
			}
		})
		t.Fatal("missed checkpoint", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	db, _ := newAdministratorDB(t)
	_, net := inputPair(t)
	var buf bytes.Buffer
	if err := captureSnapshot(t.Context(), db, &buf, time.Now(), true, func(context.Context) ([]agent.BackupConfig, error) { return snapshotFixture(net[:2:2]), nil }); err != nil {
		t.Fatal(err)
	}
	report, err := verifiedBackup(t.Context(), buf.Bytes(), false)
	if err != nil {
		t.Fatal(err)
	}
	for _, point := range []string{"before", "object", "done"} {
		t.Run(point, func(t *testing.T) {
			root := t.TempDir()
			id, cfg := scheduleFixture(t, root)
			if err := publishScheduled(root, scheduleState{Config: cfg}, nil, time.Now().Add(-time.Hour), buf.Bytes(), report, rand.Text()); err != nil {
				t.Fatal(err)
			}
			_, files, err := inspectSchedule(root)
			if err != nil || len(files) != 1 {
				t.Fatal("fixture")
			}
			first := filepath.Base(files[0].path)
			if err = verifyAndPin(t.Context(), root, first, id.String()); err != nil {
				t.Fatal(err)
			}
			child := exec.CommandContext(t.Context(), exe, "-test.run=^TestSnapshotScheduleInterrupt$", "private-scheduler-child")
			child.Dir = root
			child.Stdin = bytes.NewReader(buf.Bytes())
			child.Env = []string{"B5_LAB_SCHEDULE_STOP=" + point}
			var exit *exec.ExitError
			if !errors.As(child.Run(), &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
				t.Fatal("not killed at checkpoint")
			}
			s, files, err := inspectSchedule(root)
			if err != nil {
				t.Fatal(err)
			}
			describeScheduled(root, &s, files)
			if s.Protected != first || s.ProtectionError || s.Count != map[string]int{"before": 1, "object": 2, "done": 2}[point] {
				t.Fatal("pin or count")
			}
			for _, i := range s.Items {
				if i.Name == first {
					continue
				}
				if (i.Report == nil) != (point == "object") || i.VerifiedAt != 0 {
					t.Fatal("wrong interrupted state")
				}
			}
			sealed, err := readScheduled(root, first)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := openArchive(sealed, id.String())
			if err != nil || !bytes.Equal(raw, buf.Bytes()) {
				t.Fatal("previous copy lost")
			}
		})
	}
}
