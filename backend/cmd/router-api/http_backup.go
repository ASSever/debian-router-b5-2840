package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"modernc.org/sqlite"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

const backupFilename = "router-backup.zip"

func (a *api) backupDownload() http.HandlerFunc {
	inProgress := make(chan struct{}, 1)
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.authorizeAdministrator(w, r) {
			return
		}
		if !sameOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin_rejected"})
			return
		}
		if !a.consumeArchivePermit(w, r, "backup") {
			return
		}
		select {
		case inProgress <- struct{}{}:
			defer func() { <-inProgress }()
		default:
			writeJSON(w, http.StatusConflict, map[string]string{"error": "backup_in_progress"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
		defer cancel()
		var body bytes.Buffer
		var input struct {
			Passphrase string `json:"passphrase"`
		}
		encrypted := r.URL.Path == encryptedRoute
		if encrypted && (decodeLimitedJSON(w, r, &input, 2048) != nil || !validPassphrase(input.Passphrase)) {
			writeJSON(w, 400, map[string]string{"error": "invalid_passphrase"})
			return
		}
		err := captureSnapshot(ctx, a.db, &body, a.now(), encrypted, loadBackupConfigs)
		finishDownloadCapture(r.Context())
		if errors.Is(err, errBackupNeedsEncryption) {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "encrypted_backup_required"})
			return
		}
		if errors.Is(err, errSnapshotBusy) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "snapshot_busy"})
			return
		}
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "backup_unavailable"})
			return
		}
		data := body.Bytes()
		defer clear(body.Bytes())
		if encrypted {
			data, err = sealPassword(data, input.Passphrase)
			if err != nil {
				writeJSON(w, 503, map[string]string{"error": "backup_unavailable"})
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", `attachment; filename="router-backup.zip.age"`)
		} else {
			w.Header().Set("Content-Type", "application/zip")
			w.Header().Set("Content-Disposition", `attachment; filename="router-backup.zip"`)
		}
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(90 * time.Second))
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		_, _ = w.Write(data)
	}
}

func loadBackupConfigs(ctx context.Context) ([]privilegedagent.BackupConfig, error) {
	response, err := privilegedagent.SendRequest(ctx, agentSocketPath(), "backup-configs")
	if response.Error == "snapshot_busy" {
		return nil, errSnapshotBusy
	}
	if err != nil || response.Status != "ok" || response.Error != "" || response.BackupConfigs == nil {
		return nil, errors.New("router configs unavailable")
	}
	root, err := os.OpenRoot(proxyStateDirectory())
	if err != nil {
		return nil, err
	}
	defer root.Close()
	refs, err := apiReferences(root, proxyStateDirectory())
	if err != nil {
		return nil, err
	}
	files := append(*response.BackupConfigs, refs...)
	const subscription = "proxy-subscription.json"
	data, err := privilegedagent.ReadBackupFile(root, subscription, privilegedagent.MaxBackupConfigBytes)
	if errors.Is(err, os.ErrNotExist) {
		return files, nil
	}
	if err != nil {
		return nil, err
	}
	return append(files, privilegedagent.BackupConfig{
		Name: "api/" + subscription, Data: data,
	}), nil
}

func snapshotBackupDB(ctx context.Context, db *sql.Conn, dst *bytes.Buffer) error {
	uri := "file:backup-" + rand.Text() + "?mode=memory&cache=shared"
	snapshot, err := sql.Open("sqlite", uri)
	if err != nil {
		return err
	}
	defer snapshot.Close()
	snapshot.SetMaxOpenConns(1)
	if err = snapshot.PingContext(ctx); err != nil {
		return err
	}
	if err = db.Raw(func(raw any) error {
		b, e := raw.(interface {
			NewBackup(string) (*sqlite.Backup, error)
		}).NewBackup(uri)
		if e != nil {
			return e
		}
		more, e := b.Step(-1)
		if e = errors.Join(e, b.Finish()); e != nil {
			return e
		}
		if more {
			return errSnapshotBusy
		}
		return nil
	}); err != nil {
		return err
	}
	if _, err = snapshot.ExecContext(ctx, "PRAGMA temp_store=MEMORY; PRAGMA secure_delete=ON"); err != nil {
		return err
	}
	if _, err := snapshot.ExecContext(ctx, "DELETE FROM sessions; DELETE FROM settings WHERE key GLOB 'admin.session.*' OR key GLOB 'restore.*' OR key IN ('admin.password_hash','admin.must_change')"); err != nil {
		return err
	}
	if _, err := snapshot.ExecContext(ctx, `DROP TABLE IF EXISTS config_audit;
		DROP TABLE IF EXISTS desired_revisions;
		INSERT OR REPLACE INTO settings(key,value)
 SELECT 'snapshot.devices',json_group_array(json_object('zone',zone,'mac',mac,'name',name,'comment',comment,'offline_after_minutes',offline_after_minutes))
 FROM (SELECT * FROM device_profiles WHERE name!='' OR comment!='' OR offline_after_minutes!=15 ORDER BY zone,mac);
 DROP TABLE IF EXISTS device_profiles;
		DELETE FROM schema_migrations WHERE version > 2; VACUUM`); err != nil {
		return err
	}
	var integrity string
	if err := snapshot.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&integrity); err != nil {
		return err
	}
	if integrity != "ok" {
		return errors.New("SQLite snapshot failed integrity check")
	}
	conn, err := snapshot.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	return conn.Raw(func(raw any) error {
		data, e := raw.(interface{ Serialize() ([]byte, error) }).Serialize()
		if e != nil {
			return e
		}
		_, e = dst.Write(data)
		return e
	})
}

func createBackup(ctx context.Context, db *sql.DB, dir string, now time.Time, configs []privilegedagent.BackupConfig) error {
	var body bytes.Buffer
	if err := captureSnapshot(ctx, db, &body, now, false, func(context.Context) ([]privilegedagent.BackupConfig, error) { return configs, nil }); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, backupFilename), body.Bytes(), 0600)
}
func writeSnapshot(ctx context.Context, out io.Writer, dbFile io.Reader, now time.Time, configs []privilegedagent.BackupConfig, format snapshotFormat) error {
	archive := zip.NewWriter(out)
	var manifest strings.Builder
	seen := map[string]bool{}
	add := func(name string, source io.Reader) error {
		if !fs.ValidPath(name) || strings.ContainsAny(name, "\\\r\n") || seen[name] {
			return errors.New("invalid or duplicate archive path")
		}
		seen[name] = true
		header := &zip.FileHeader{Name: name, Method: zip.Deflate, Modified: now.UTC()}
		header.SetMode(0600)
		entry, err := archive.CreateHeader(header)
		if err != nil {
			return err
		}
		hash := sha256.New()
		if _, err := io.Copy(io.MultiWriter(entry, hash), source); err != nil {
			return err
		}
		fmt.Fprintf(&manifest, "%x  %s\n", hash.Sum(nil), name)
		return ctx.Err()
	}
	version, err := json.Marshal(format)
	if err != nil {
		return err
	}
	if err := add("format.json", strings.NewReader(string(version))); err != nil {
		return err
	}
	if err := add("database/router.db", dbFile); err != nil {
		return err
	}
	for _, config := range configs {
		if err := add("configs/"+config.Name, bytes.NewReader(config.Data)); err != nil {
			return err
		}
	}
	entry, err := archive.Create("SHA256SUMS")
	if err != nil {
		return err
	}
	if _, err := io.WriteString(entry, manifest.String()); err != nil {
		return err
	}
	return archive.Close()
}
