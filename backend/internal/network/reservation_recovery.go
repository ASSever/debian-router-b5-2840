package network

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const reservationTimer = "router-reservation-revert-"

func (w reservationWriter) armBatch(ctx context.Context, id string) error {
	unit := reservationTimer + id
	args := rollbackCommand(unit, 40*time.Second, w.executable, "reservation-revert", id)
	if _, err := w.run(ctx, "/usr/bin/systemd-run", args...); err != nil {
		return err
	}
	state, err := w.run(ctx, "/usr/bin/systemctl", "--system", "show", "--property=ActiveState", "--value", unit+".timer")
	if err != nil || strings.TrimSpace(state) != "active" {
		return ErrReservationsUnavailable
	}
	return nil
}

func (w reservationWriter) stopFinishedBatch(id string) {
	log, err := loadReservationLog(w.statePath)
	if err != nil || log.Pending != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, _ = w.run(ctx, "/usr/bin/systemctl", "--system", "stop", reservationTimer+id+".timer")
}

func (m *StaticWANManager) RevertReservations(ctx context.Context, id string) error {
	if !ValidReservationID(id) {
		return ErrReservationInvalid
	}
	return m.batchWriter().retryRevert(ctx, id)
}

func (w reservationWriter) retryRevert(ctx context.Context, id string) error {
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(2 * time.Second):
			}
		}
		err = withFileLock(wanLockPath(w.statePath), func() error {
			return w.recoverBatch(ctx, id, nil)
		})
		if err == nil {
			return nil
		}
	}
	return err
}

// At startup, restore bytes before the ordinary LAN service reconstruction.
// A timer that races startup or a new operation must match the pending ID.
func (w reservationWriter) recoverBatch(ctx context.Context, id string, bootstrap func() error) error {
	log, err := loadReservationLog(w.statePath)
	if err != nil {
		return err
	}
	p := log.Pending
	if p == nil || id != "" && id != p.ID {
		if bootstrap != nil {
			return bootstrap()
		}
		return nil
	}
	for _, path := range []string{w.stagePath(p.ID), w.testPath(p.ID)} {
		if err = removeRegularFile(path); err != nil {
			return err
		}
	}
	data, info, err := w.checkedHosts()
	if err != nil || info.Mode() != p.Mode {
		return ErrReservationsUnavailable
	}
	if !bytes.Equal(data, p.Before) {
		if !p.Switching || reservationHash(data) != p.CandidateHash {
			return ErrReservationChanged
		}
		path := w.stagePath(p.ID)
		if err = writeReservationStage(path, p.Before, p.Mode); err != nil {
			return err
		}
		if err = os.Rename(path, w.reservationPath()); err != nil {
			return err
		}
		if err = syncTransactionDirectory(filepath.Dir(path)); err != nil {
			return err
		}
	}
	if bootstrap != nil {
		if err = bootstrap(); err != nil {
			return err
		}
	} else if p.Switching {
		if err = w.reloadReservations(ctx, true); err != nil {
			return err
		}
	}
	if p.Switching {
		if err = w.checkGeneration(ctx, p.Before, p.Mode, p.Base, "", false); err != nil {
			return err
		}
	}
	out := ReservationOutcome{ID: p.ID, Stage: "rolled-back", Revision: p.Base}
	return log.finish(w.statePath, reservationReceipt{out, p.RequestHash})
}
