package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"filippo.io/age"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/admin"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/ddns"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/mqtt"
	agent "github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/proxy"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/vpn"
)

const transferDir = "/var/lib/debian-router-transfer"
const transferState = "/var/lib/private/debian-router-b5-2840"

// Use only systemd credentials. Never accept passwords or identities through
// argv, environment values, arbitrary paths or the contents of the archive.
func transferCredential(name string) (string, error) {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if !filepath.IsAbs(dir) {
		return "", errInvalidArchive
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", errInvalidArchive
	}
	defer root.Close()
	info, err := root.Lstat(name)
	if err != nil || (info.Mode() != 0400 && info.Mode() != 0600) || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return "", errInvalidArchive
	}
	data, err := agent.ReadBackupFile(root, name, 4096)
	if err != nil || len(data) == 0 {
		return "", errInvalidArchive
	}
	defer clear(data)
	return strings.TrimSuffix(string(data), "\n"), nil
}

func serviceFiles(dir string) func(string) ([]byte, error) {
	return func(name string) ([]byte, error) {
		root, err := os.OpenRoot("/var/lib/private")
		if err != nil {
			return nil, err
		}
		defer root.Close()
		st, err := root.Lstat(dir)
		if err != nil || st.Mode() != os.ModeDir|0700 || filepath.Base(name) != name {
			return nil, errInvalidArchive
		}
		path := dir + "/" + name
		info, err := root.Lstat(path)
		if err != nil || !privateFile(info, st.Sys().(*syscall.Stat_t).Uid) {
			return nil, errInvalidArchive
		}
		return agent.ReadBackupFile(root, path, 128<<10)
	}
}

func loadTransfer(ctx context.Context) ([]agent.BackupConfig, ownerMaterial, error) {
	cfg, err := loadBackupConfigs(ctx)
	if err != nil {
		return nil, ownerMaterial{}, err
	}
	return collectMaterial(cfg)
}
func collectMaterial(cfg []agent.BackupConfig) ([]agent.BackupConfig, ownerMaterial, error) {
	var err error
	var m ownerMaterial
	files := map[string][]byte{}
	for _, file := range cfg {
		files[file.Name] = file.Data
	}
	policy := referencePolicy(files)
	for _, file := range cfg {
		switch file.Name {
		case pppOptions:
			m.PPPoE = file.Data
		case agent.APIBackupSubscription:
			s, err := proxy.TransferCatalog(file.Data)
			if err != nil {
				return nil, ownerMaterial{}, err
			}
			m.Catalog = &s
		case "reference/mqtt.json":
			if policy["mqtt"] != "separate" {
				continue
			}
			x, err := mqtt.CaptureTransfer(serviceFiles("debian-router-mqtt"))
			if err != nil {
				return nil, ownerMaterial{}, err
			}
			m.MQTT = &x
		case "reference/ddns.json":
			if policy["ddns"] != "separate" {
				continue
			}
			x, err := ddns.CaptureTransfer(serviceFiles("debian-router-ddns"))
			if err != nil {
				return nil, ownerMaterial{}, err
			}
			m.DDNS = &x
		case "reference/wireguard.json":
			m.WireGuard, err = vpn.CaptureTransfer(file.Data)
			if err != nil {
				return nil, ownerMaterial{}, err
			}
		}
	}
	return cfg, m, nil
}

func transferAuthorized(ctx context.Context, db *sql.DB, password string) error {
	mustChange, err := admin.Authenticate(ctx, db, password)
	if err != nil || mustChange {
		return errInvalidArchive
	}
	return nil
}

func runTransfer(args []string, src io.Reader) error {
	if len(args) != 2 || args[1] != "--confirm" || os.Geteuid() != 0 || proxyStateDirectory() != transferState || os.Getenv("ROUTER_AGENT_SOCKET") != "" {
		return errInvalidArchive
	}
	mode := args[0]
	// The independent timer and boot recovery run as root:root. Never
	// create a ledger they would reject because of its group.
	if mode == "restore" && os.Getegid() != 0 {
		return errInvalidArchive
	}
	switch mode {
	case "export", "receive", "verify", "check", "rollback", "revoke", "plan", "plan-selected", "ports", "prepare-restore", "restore":
	default:
		return errInvalidArchive
	}
	st, err := os.Lstat(transferState)
	if err != nil || st.Mode() != os.ModeDir|0700 {
		return errInvalidArchive
	}
	if file, err := os.Lstat(transferState + "/router.db"); err != nil || !privateFile(file, st.Sys().(*syscall.Stat_t).Uid) {
		return errInvalidArchive
	}
	if _, err := os.Lstat(transferState + "/" + restoreJournalName); !errors.Is(err, os.ErrNotExist) {
		return errSnapshotBusy
	}
	var input []byte
	if mode == "receive" || mode == "check" || mode == "plan" || mode == "plan-selected" || mode == "prepare-restore" || mode == "restore" {
		var err error
		input, err = io.ReadAll(io.LimitReader(src, maxSealedBytes+1))
		if err != nil || len(input) == 0 || len(input) > maxSealedBytes {
			return errInvalidArchive
		}
	}
	var release func()
	if mode == "restore" {
		// A retry can read its own receipt through the pending gate. Admission
		// of a new request still requires that no coordinator is active.
		release, err = lockState(transferState, true)
	} else {
		release, err = stateBarrier(true)
	}
	if err != nil {
		return err
	}
	defer release()
	if _, err = os.Lstat(transferState + "/" + restoreJournalName); !errors.Is(err, os.ErrNotExist) {
		return errSnapshotBusy
	}
	db, err := sql.Open("sqlite", "file:"+transferState+"/router.db?mode=ro")
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	pass, err := transferCredential("transfer.admin")
	if err != nil || transferAuthorized(ctx, db, pass) != nil {
		return errInvalidArchive
	}
	if mode == "ports" {
		return cleanPortOptions()
	}
	store, err := openStore(transferDir)
	if err != nil {
		return err
	}
	defer store.close()
	if mode == "export" {
		source, err := transferCredential("transfer.recipient")
		if err != nil {
			return err
		}
		pin, err := transferCredential("transfer.pin")
		if err != nil {
			return err
		}
		recipient, err := transferRecipient(source, pin)
		if err != nil {
			return err
		}
		data, err := captureTransfer(ctx, db, time.Now(), recipient, loadTransfer)
		if err != nil {
			return err
		}
		var digest string
		digest, err = store.saveCiphertext(data)
		if err == nil {
			fmt.Println(digest)
		}
		return err
	}
	approved, err := transferCredential("transfer.sha256")
	if err != nil {
		return err
	}
	key, err := transferCredential("transfer.identity")
	if err != nil {
		return err
	}
	if mode == "plan" || mode == "plan-selected" || mode == "prepare-restore" || mode == "restore" {
		return inspectCleanTarget(ctx, db, store, input, key, approved, mode)
	}
	id, err := age.ParseX25519Identity(key)
	if err != nil {
		return errInvalidArchive
	}
	owners, err := store.admit(ctx, mode, input, id, approved)
	if err == nil && mode != "revoke" {
		fmt.Printf("pppoe=%t subscription=%t ddns=%d mqtt=%t wg_server=%t wg_client=%t active=false\n", owners.PPPoE != nil, owners.Catalog != nil, len(owners.DDNS), owners.MQTT != nil, owners.WireGuard.ServerKey != "", owners.WireGuard.ClientConfig != "")
	}
	return err
}
