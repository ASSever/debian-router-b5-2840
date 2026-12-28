package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/database"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/devices"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

var errCoordinatorPending = errors.New("configuration recovery pending")

const restoreRoute = "/api/backup/restore"
const restoreJournalName = "restore-pending.json"
const restoreSubscription = "proxy-subscription.json"

type apiRestoreJournal struct {
	ID           string
	Subscription *privilegedagent.RestoreFile
}

func guardRestore(handler http.Handler) http.Handler {
	return guardRestoreWithLock(handler, new(sync.RWMutex))
}

type captureReleaseKey struct{}

// The immutable image owns its bytes. Neither encryption nor a slow
// download should hold the API write lock or the cross-process barrier.
func finishDownloadCapture(ctx context.Context) {
	if unlock, ok := ctx.Value(captureReleaseKey{}).(func()); ok {
		unlock()
	}
}

func guardRestoreWithLock(handler http.Handler, writes *sync.RWMutex) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet || r.Method == http.MethodHead:
		case r.Method == http.MethodPost && (r.URL.Path == previewRoute || r.URL.Path == restoreRoute || r.URL.Path == encryptedRoute || r.URL.Path == "/api/backup"):
			if !writes.TryLock() {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "restore_busy"})
				return
			}
			release := sync.OnceFunc(writes.Unlock)
			defer release()
			if r.URL.Path == encryptedRoute || r.URL.Path == "/api/backup" {
				r = r.WithContext(context.WithValue(r.Context(), captureReleaseKey{}, release))
			}
			if _, err := os.Lstat(filepath.Join(proxyStateDirectory(), restoreJournalName)); !errors.Is(err, os.ErrNotExist) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "restore_recovery_pending"})
				return
			}
		default:
			if !writes.TryRLock() {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "restore_busy"})
				return
			}
			defer writes.RUnlock()
			if _, err := os.Lstat(filepath.Join(proxyStateDirectory(), restoreJournalName)); !errors.Is(err, os.ErrNotExist) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "restore_recovery_pending"})
				return
			}
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !coordinatedWrite(r) {
			var unlock func()
			var err error
			// Session entry and exit never grant permission to edit configuration.
			if r.Method == http.MethodPost && r.URL.Path == "/api/auth/login" || r.Method == http.MethodDelete && r.URL.Path == "/api/auth/session" {
				unlock, err = lockState(proxyStateDirectory(), false)
			} else {
				unlock, err = stateBarrier(r.URL.Path == previewRoute || r.URL.Path == encryptedRoute || r.URL.Path == "/api/backup" || r.URL.Path == restoreRoute)
			}
			if errors.Is(err, errCoordinatorPending) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "configuration_recovery_pending"})
				return
			}
			if err != nil {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "snapshot_busy"})
				return
			}
			release := sync.OnceFunc(unlock)
			defer release()
			if outer, ok := r.Context().Value(captureReleaseKey{}).(func()); ok {
				r = r.WithContext(context.WithValue(r.Context(), captureReleaseKey{}, func() { release(); outer() }))
			}
		}
		handler.ServeHTTP(w, r)
	})
}

func (a *api) restoreDownload(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !a.authorizeAdministrator(w, r) {
		return
	}
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin_rejected"})
		return
	}
	if r.Header.Get("Content-Type") != "application/zip" && !strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data;") {
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "zip_required"})
		return
	}
	if !a.consumeArchivePermit(w, r, "restore") {
		return
	}
	controller := http.NewResponseController(w)
	now := time.Now()
	_ = controller.SetReadDeadline(now.Add(45 * time.Second))
	// Allow upload, validation, and completion of the durable restore journal.
	_ = controller.SetWriteDeadline(now.Add(150 * time.Second))
	raw, err := readArchiveUpload(w, r)
	defer clear(raw)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_restore_archive"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	archive, err := parseRestoreArchive(ctx, raw, "")
	cancel()
	if err != nil || r.Context().Err() != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_restore_archive"})
		return
	}
	archive, apply := a.selectRestore(w, r, archive, raw)
	if !apply {
		return
	}
	// Once the durable journal exists, recovery must outlive the browser.
	ctx, cancel = context.WithTimeout(context.Background(), 80*time.Second)
	defer cancel()
	network, committed, err := applyRestore(ctx, a.db, proxyStateDirectory(), archive)
	if err != nil && !committed {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "restore_failed"})
		return
	}
	clearSessionCookie(w)
	if err != nil {
		log.Print("backup restore committed; finalization pending")
		writeJSON(w, http.StatusAccepted, map[string]bool{"network": network, "finalization_pending": true})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"network": network})
}

func agentRestore(ctx context.Context, operation string, req privilegedagent.RestoreRequest) (bool, error) {
	r, err := privilegedagent.SendRestore(ctx, agentSocketPath(), operation, req)
	if err != nil || r.Error != "" || r.Status != "ok" {
		return false, errors.New("agent restore operation failed")
	}
	return r.RestoreNetwork, nil
}

func recoverRestore(ctx context.Context, db *sql.DB, stateDir string) (bool, error) {
	path := filepath.Join(stateDir, restoreJournalName)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var journal apiRestoreJournal
	if json.Unmarshal(data, &journal) != nil || !privilegedagent.ValidRestoreID(journal.ID) {
		return false, errors.New("invalid local restore journal")
	}
	committed, err := database.RestoreWasCommitted(ctx, db, journal.ID)
	if err != nil {
		return false, err
	}
	op := "restore-finalize"
	var localErr error
	if !committed {
		op = "restore-rollback"
		if journal.Subscription != nil {
			localErr = privilegedagent.WriteRestoreFile(filepath.Join(stateDir, restoreSubscription), *journal.Subscription)
		}
	}
	_, err = agentRestore(ctx, op, privilegedagent.RestoreRequest{ID: journal.ID})
	if err := errors.Join(err, localErr); err != nil {
		return committed, err
	}
	if err = privilegedagent.WriteRestoreFile(path, privilegedagent.RestoreFile{}); err != nil {
		return committed, err
	}
	// An accepted but unfinished transaction is not a successful restore.
	if committed && storeRecord(stateDir, restoreTimeFile, restoreTime{time.Now().Unix()}) != nil {
		log.Print("restoration finalized, local timestamp unavailable")
	}
	return committed, nil
}

func applyRestore(ctx context.Context, db *sql.DB, stateDir string, archive restoreArchive) (bool, bool, error) {
	if _, err := recoverRestore(ctx, db, stateDir); err != nil {
		return false, false, err
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return false, false, err
	}
	journal := apiRestoreJournal{ID: hex.EncodeToString(id[:])}
	if err := privilegedagent.SaveRestoreJSON(filepath.Join(stateDir, restoreJournalName), journal); err != nil {
		return false, false, err
	}
	network, err := writeRestore(ctx, db, archive, journal.ID)
	committed, recoveryErr := recoverRestore(ctx, db, stateDir)
	return network, committed, errors.Join(err, recoveryErr)
}

func writeRestore(ctx context.Context, db *sql.DB, archive restoreArchive, id string) (bool, error) {
	network, err := agentRestore(ctx, "restore-apply", privilegedagent.RestoreRequest{ID: id, Configs: archive.configs, Expected: archive.expected, Plan: archive.plan})
	if err != nil {
		return false, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if err := devices.MergeProfiles(ctx, tx, archive.profiles); err != nil {
		return false, err
	}
	if err := database.CommitSelectiveRestore(ctx, tx, id); err != nil {
		return false, err
	}
	return network, tx.Commit()
}
