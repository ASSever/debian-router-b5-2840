package network

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

func renderReservations(final []DHCPReservation) []byte {
	var buf bytes.Buffer
	for _, e := range final {
		buf.WriteString(e.MAC + "," + e.Address + "\n")
	}
	return buf.Bytes()
}

// All operations below, including retries, run under wan.lock. Lease
// issuance is independent, so re-sample before and after the switch.
type reservationWriter struct {
	*StaticWANManager
	sample func(context.Context, ReservationBatch) (reservationBase, error)
}

func (m *StaticWANManager) batchWriter() reservationWriter {
	return reservationWriter{m, m.reservationSnapshot}
}

func (m *StaticWANManager) CommitReservations(ctx context.Context, c ReservationCommit) (ReservationOutcome, error) {
	var out ReservationOutcome
	if err := c.CheckShape(); err != nil {
		return out, err
	}
	err := withInstalledNetworkLock(func() error {
		return withFileLock(wanLockPath(m.statePath), func() error {
			var err error
			out, err = m.batchWriter().commit(ctx, c)
			return err
		})
	})
	return out, err
}

func (w reservationWriter) candidate(ctx context.Context, c ReservationCommit) (reservationBase, []DHCPReservation, error) {
	base, err := w.sample(ctx, c.Batch)
	if err != nil {
		return base, nil, err
	}
	if base.lan.DHCPDisabled() || base.revision() != c.Revision {
		return base, nil, ErrReservationChanged
	}
	preview, err := base.resolve(c.Batch)
	if err != nil {
		return base, nil, err
	}
	if !preview.Valid {
		return base, nil, ErrReservationConflict
	}
	return base, preview.Final, nil
}

func (w reservationWriter) commit(ctx context.Context, c ReservationCommit) (ReservationOutcome, error) {
	var empty ReservationOutcome
	log, err := loadReservationLog(w.statePath)
	if err != nil {
		return empty, err
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return empty, err
	}
	hash := reservationHash(raw)
	if r, err := log.find(c.ID); err == nil {
		if r.RequestHash != hash {
			return empty, ErrReservationChanged
		}
		return r.Outcome, nil
	}
	if !strings.HasPrefix(c.ID, log.prefix()) {
		return empty, ErrReservationChanged
	}
	if err = requireStableNetwork(w.statePath); err != nil {
		return empty, err
	}
	base, final, err := w.candidate(ctx, c)
	if err != nil {
		return empty, err
	}
	before, info, err := w.checkedHosts()
	if err != nil {
		return empty, err
	}
	_, entries, err := parseReservationFile(before)
	if err != nil || !slices.Equal(entries, base.entries) {
		return empty, ErrReservationChanged
	}
	pid, err := w.reservationService(ctx, base.lan)
	if err != nil {
		return empty, err
	}

	next := base
	next.entries = final
	result := ReservationOutcome{ID: c.ID, Stage: "confirmed", Revision: next.revision(), Changed: !slices.Equal(entries, final)}
	if !result.Changed {
		if _, _, err = w.candidate(ctx, c); err != nil {
			return empty, err
		}
		if err = log.finish(w.statePath, reservationReceipt{result, hash}); err != nil {
			return empty, err
		}
		return result, nil
	}
	data := renderReservations(final)
	log.Pending = &reservationUndo{ID: c.ID, RequestHash: hash, Before: before, Base: c.Revision, Mode: info.Mode(), CandidateHash: reservationHash(data)}
	for _, tmp := range []string{w.stagePath(c.ID), w.testPath(c.ID)} {
		if _, err := os.Lstat(tmp); !os.IsNotExist(err) {
			return empty, ErrReservationsUnavailable
		}
	}
	if err = w.armBatch(ctx, c.ID); err != nil {
		return empty, err
	}
	defer w.stopFinishedBatch(c.ID)
	if err = log.save(w.statePath); err != nil {
		return empty, err
	}
	if err = w.publish(ctx, log, c, data, info, pid, result); err != nil {
		// A directory sync error may follow a successful rename. Re-read the
		// decision before compensating, never reverse a visible confirmation.
		recoverCtx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		return empty, errors.Join(err, w.recoverBatch(recoverCtx, c.ID, nil))
	}
	return result, nil
}

func (w reservationWriter) publish(ctx context.Context, log reservationLog, c ReservationCommit, data []byte, info os.FileInfo, pid string, out ReservationOutcome) error {
	path := w.stagePath(c.ID)
	if err := writeReservationStage(path, data, info.Mode()); err != nil {
		return err
	}
	if err := w.testReservations(ctx, c.ID, data); err != nil {
		return err
	}
	_, _, err := w.candidate(ctx, c)
	if err != nil {
		return err
	}
	current, now, err := w.checkedHosts()
	if err != nil || !os.SameFile(info, now) || now.Mode() != info.Mode() || !bytes.Equal(current, log.Pending.Before) {
		return ErrReservationChanged
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	log.Pending.Switching = true
	if err = log.save(w.statePath); err != nil {
		return err
	}
	if err = os.Rename(path, w.reservationPath()); err != nil {
		return err
	}
	if err = syncTransactionDirectory(filepath.Dir(path)); err != nil {
		return err
	}
	if err = w.reloadReservations(ctx, false); err != nil {
		return err
	}
	if err = w.checkGeneration(ctx, data, info.Mode(), out.Revision, pid, true); err != nil {
		return err
	}
	return log.finish(w.statePath, reservationReceipt{out, log.Pending.RequestHash})
}

func (w reservationWriter) checkGeneration(ctx context.Context, data []byte, mode os.FileMode, revision, pid string, checkLeases bool) error {
	actual, info, err := w.checkedHosts()
	if err != nil || !bytes.Equal(actual, data) || info.Mode() != mode {
		return ErrReservationChanged
	}
	batch := ReservationBatch{Items: []ReservationItem{}}
	base, err := w.sample(ctx, batch)
	if err != nil {
		return err
	}
	if base.revision() != revision {
		return ErrReservationChanged
	}
	if checkLeases {
		p, err := base.resolve(batch)
		if err != nil || !p.Valid {
			return ErrReservationConflict
		}
	}
	running, err := w.reservationService(ctx, base.lan)
	if err != nil || pid != "" && running != pid {
		return ErrReservationsUnavailable
	}
	return nil
}
