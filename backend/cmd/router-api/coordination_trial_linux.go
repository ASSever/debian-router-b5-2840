package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"golang.org/x/sys/unix"
)

// This drill flips one known synthetic value. The legacy preparation
// ledger stays byte-compatible. Both namespaces share the same admission
// lock and active record, but never accept one another's IDs.
const trialDurationUS = int64(30 * time.Second / time.Microsecond)
const trialValue = "synthetic-generation-v1\n"

var bootPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type trialWindow struct {
	Boot                string
	StartUS, DeadlineUS int64
}

type trialSystem struct {
	now                func() (string, int64, error)
	available          func(string) error
	arm, ready, disarm func(coordJournal) error
}

func trialNow() (string, int64, error) {
	boot, err := network.CurrentRestoreBoot()
	if err != nil || !bootPattern.MatchString(boot) {
		return "", 0, errCoordRecovery
	}
	var ts unix.Timespec
	if err = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return "", 0, err
	}
	return boot, ts.Nano() / 1000, nil
}

func (c rehearsal) prefix(next uint64) string {
	if c.services {
		next |= 7 << 61
	} else if c.file {
		next |= 13 << 60
	} else if c.foundation {
		next |= 3 << 62
	} else if c.trial != nil {
		next |= 1 << 63
	}
	return fmt.Sprintf("%016x", next)
}

func (j coordJournal) closed() bool {
	return j.Stage == "cancelling" || j.Stage == "confirmed" || j.Stage == "rolled-back"
}

func (j coordJournal) receipt() coordReceipt {
	r := coordReceipt{ID: j.ID, Revision: j.Revision, RequestDigest: j.RequestDigest}
	if j.File != nil {
		d := j.File
		r.File = &fileDecision{Key: d.Key, Classes: d.Classes, Reason: d.Reason, Deadline: d.Deadline}
	}
	if j.Stage != "cancelling" {
		r.Outcome = j.Stage
	}
	return r
}

func (r coordReceipt) reply() coordReply {
	stage := r.Outcome
	if stage == "" {
		stage = "cancelled"
	}
	return coordReply{Stage: stage, ID: r.ID, Revision: r.Revision}
}

func (c rehearsal) validOutcome(outcome string) bool {
	return outcome == "" || c.trial != nil && (outcome == "confirmed" || outcome == "rolled-back")
}

func (c rehearsal) validRequestDigest(d string) bool {
	return c.services && validRevision(d) || !c.services && d == ""
}
func (c rehearsal) validMode(j coordJournal) bool {
	if !c.validRequestDigest(j.RequestDigest) {
		return false
	}
	duration := trialDurationUS
	if c.foundation || c.services {
		duration = foundationDurationUS
	}
	if j.Services != c.services || j.Foundation != c.foundation || !j.Foundation && j.BaseRevision != 0 || (j.Original != nil) != (c.trial != nil && !c.foundation && !c.services) || (j.OriginBoot != "" || c.trial != nil) && !bootPattern.MatchString(j.OriginBoot) {
		return false
	}
	switch j.Stage {
	case "preparing", "prepared", "cancelling":
		return j.Window == nil
	}
	w := j.Window
	return c.trial != nil && w != nil && w.Boot == j.OriginBoot && bootPattern.MatchString(w.Boot) && w.StartUS > 0 && w.DeadlineUS > w.StartUS && w.DeadlineUS-w.StartUS == duration
}

func (c rehearsal) fixture() (bool, error) {
	b, err := readCoordBytes(filepath.Join(c.dir, "value"), 64)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil || string(b) != trialValue {
		return false, errCoordRecovery
	}
	return true, nil
}

func (c rehearsal) setFixture(want bool) error {
	current, err := c.fixture()
	if err != nil {
		return err
	}
	if current != want {
		file := privilegedagent.RestoreFile{Exists: want, Data: []byte(trialValue), Mode: 0600}
		if err = privilegedagent.WriteRestoreFile(filepath.Join(c.dir, "value"), file); err != nil {
			return err
		}
	}
	if got, err := c.fixture(); err != nil || got != want {
		return errCoordRecovery
	}
	return syncCoordDir(c.dir)
}

func (c rehearsal) persistStage(j *coordJournal, stage string) error {
	j.Stage = stage
	if saveCoord(c.active, j) != nil || c.checkpoint(stage) != nil {
		return errCoordRecovery
	}
	return nil
}

// An unknown clock is never permission to write or confirm. A new boot
// expires every unconfirmed window, regardless of the wall clock.
func (s *trialSystem) remaining(w *trialWindow) int64 {
	boot, now, err := s.now()
	if err != nil || w.Boot != boot || now < w.StartUS || now >= w.DeadlineUS {
		return 0
	}
	return w.DeadlineUS - now
}

func (c rehearsal) armTrial(ctx context.Context, j *coordJournal) (coordReply, error) {
	var empty coordReply
	sys := c.trial
	current, err := c.fixture()
	if err != nil || current != *j.Original || c.verify(ctx, j) != nil || !c.free(c.dir) || sys.available(j.ID) != nil {
		return empty, errCoordRecovery
	}
	boot, now, err := sys.now()
	if err != nil || boot != j.OriginBoot {
		return empty, errCoordRecovery
	}
	j.Window = &trialWindow{boot, now, now + trialDurationUS}
	if c.persistStage(j, "arming") != nil || sys.arm(*j) != nil || sys.ready(*j) != nil || c.checkpoint("armed") != nil {
		return empty, errCoordRecovery
	}
	// No fixture write before readback of both the boot service and timer.
	if c.verify(ctx, j) != nil || c.persistStage(j, "applying") != nil || sys.ready(*j) != nil || sys.remaining(j.Window) < 1_000_000 {
		return empty, errCoordRecovery
	}
	if c.setFixture(!current) != nil || c.checkpoint("changed") != nil || c.persistStage(j, "waiting") != nil {
		return empty, errCoordRecovery
	}
	return j.reply(), nil
}

// Every caller, including the independent worker, rereads the durable
// decision under the same exclusive directory lock before entering here.
func (c rehearsal) runTrial(ctx context.Context, log coordLog, j *coordJournal, action string) (coordReply, error) {
	var empty coordReply
	if c.trial == nil {
		return empty, errCoordInput
	}
	if j.Window == nil {
		if j.Stage == "prepared" && action == "arm" {
			return c.armTrial(ctx, j)
		}
		return empty, errCoordBusy
	}
	if j.closed() {
		value, err := c.fixture()
		if err != nil || (value != *j.Original) != (j.Stage == "confirmed") {
			return empty, errCoordRecovery
		}
		if action == "inspect" || action == "status" || action == "prepare" {
			return j.reply(), nil
		}
		return c.finish(log, j)
	}
	if c.verify(ctx, j) != nil {
		return empty, errCoordRecovery
	}
	current, err := c.fixture()
	if err != nil || j.Stage == "waiting" && current == *j.Original || j.Stage == "arming" && current != *j.Original {
		return empty, errCoordRecovery
	}
	switch action {
	case "inspect", "status", "prepare", "arm":
		return j.reply(), nil
	case "confirm":
		if j.Stage != "waiting" {
			return empty, errCoordBusy
		}
		if c.trial.ready(*j) == nil && c.trial.remaining(j.Window) > 0 {
			if c.persistStage(j, "confirmed") != nil {
				return empty, errCoordRecovery
			}
			return c.finish(log, j)
		}
	case "recover":
		if j.Stage == "waiting" && c.trial.remaining(j.Window) > 0 {
			return j.reply(), nil
		}
	case "cancel":
	default:
		return empty, errCoordInput
	}
	if j.Stage != "reverting" && c.persistStage(j, "reverting") != nil {
		return empty, errCoordRecovery
	}
	if c.setFixture(*j.Original) != nil || c.checkpoint("restored") != nil || c.persistStage(j, "rolled-back") != nil {
		return empty, errCoordRecovery
	}
	return c.finish(log, j)
}
