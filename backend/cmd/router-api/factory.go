package main

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/admin"
	"golang.org/x/term"
)

const factoryState = "/var/lib/debian-router-b5-2840"

var errFactory = errors.New("reset unavailable or state changed")

func factoryCommand(worker bool) error {
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return errFactory
	}
	if !worker {
		return launchFactory()
	}
	if os.Geteuid() == 0 || os.Getenv("STATE_DIRECTORY") != factoryState {
		return errFactory
	}
	path := filepath.Join(factoryState, "router.db")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return errFactory
	}
	db, err := sql.Open("sqlite", "file:"+path+"?mode=rw")
	if err != nil {
		return err
	}
	defer db.Close()
	fmt.Println("LOCAL RESET: delete all SQLite settings, draft revisions, device profiles and web sessions. Replace the administrator password.")
	fmt.Println("Keep network profiles, SSH, Wi-Fi, TLS, integration files, metrics, audit history, archives and external data.")
	fmt.Println("A private database backup is mandatory. Store it separately after reset.")
	password, err := readPassword("Current administrator password: ")
	if err != nil {
		return err
	}
	account, err := admin.Verify(context.Background(), db, password)
	if err != nil {
		return errFactory
	}
	fmt.Print("Type RESET APPLICATION SETTINGS to confirm: ")
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil || line != "RESET APPLICATION SETTINGS\n" {
		return errors.New("reset cancelled")
	}
	release, err := stateBarrier(true)
	if err != nil {
		return err
	}
	defer release()
	if _, err := os.Lstat(filepath.Join(factoryState, restoreJournalName)); !os.IsNotExist(err) {
		return errFactory
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	return resetWithBackup(ctx, db, factoryState, account, func(secret string) error {
		_, err := fmt.Fprintf(os.Stdout, "Initial password for admin: %s\nSave it now. Use only after confirmation of commit.\n", secret)
		return err
	})
}

func resetWithBackup(ctx context.Context, db *sql.DB, state string, account admin.VerifiedAccount, present func(string) error) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	var version int64
	if err := conn.QueryRowContext(ctx, "PRAGMA data_version").Scan(&version); err != nil {
		return err
	}
	dir, err := os.MkdirTemp(state, "pre-reset-")
	if err != nil {
		return err
	}
	backup := filepath.Join(dir, "router.db")
	if _, err := conn.ExecContext(ctx, "VACUUM INTO ?", backup); err != nil {
		return err
	}
	if err := os.Chmod(backup, 0600); err != nil {
		return err
	}
	saved, err := sql.Open("sqlite", "file:"+backup+"?mode=ro&immutable=1")
	if err != nil {
		return err
	}
	defer saved.Close()
	var result string
	if err := saved.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&result); err != nil || result != "ok" {
		return errFactory
	}
	var schema int
	if err := saved.QueryRowContext(ctx, "SELECT max(version) FROM schema_migrations").Scan(&schema); err != nil || schema != 4 {
		return errFactory
	}
	for _, name := range []string{backup, dir, state} {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		err = f.Sync()
		f.Close()
		if err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintln(os.Stdout, "Verified backup:", backup); err != nil {
		return err
	}
	if err := admin.ResetSettings(ctx, conn, version, account, present); err != nil {
		return err
	}
	fmt.Println("Reset committed. Change the password at first login.")
	return nil
}
