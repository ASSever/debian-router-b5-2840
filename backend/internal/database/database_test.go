package database

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

func TestMigrationPreservesSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "router.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO settings(key, value) VALUES (?, ?)", "test.marker", "preserved"); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var value string
	if err := db.QueryRow("SELECT value FROM settings WHERE key = ?", "test.marker").Scan(&value); err != nil {
		t.Fatal(err)
	}
	if value != "preserved" {
		t.Fatalf("setting = %q, want preserved", value)
	}
	var migrations int
	if err := db.QueryRow("SELECT COUNT(*) FROM schema_migrations").Scan(&migrations); err != nil {
		t.Fatal(err)
	}
	if migrations != schemaVersion {
		t.Fatalf("migrations = %d, want %d", migrations, schemaVersion)
	}
}

func TestUpgradeCreatesSessionsTable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "router.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var version int
	if err := db.QueryRow("SELECT MAX(version) FROM schema_migrations").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != schemaVersion {
		t.Fatalf("schema version = %d, want %d", version, schemaVersion)
	}
	if _, err := db.Exec("INSERT INTO sessions(token_hash, expires_at) VALUES (?, ?)", []byte("hash"), 1); err != nil {
		t.Fatalf("sessions table unavailable: %v", err)
	}
}

func TestUpgradeFromVersionOnePreservesSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "router.db")
	legacy, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.ExecContext(context.Background(), `CREATE TABLE schema_migrations (
		version INTEGER PRIMARY KEY,
		applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`); err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Exec("INSERT INTO schema_migrations(version) VALUES (1)"); err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Exec("CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)"); err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Exec("INSERT INTO settings(key, value) VALUES (?, ?)", "preserve.me", "yes"); err != nil {
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var value string
	if err := db.QueryRow("SELECT value FROM settings WHERE key = ?", "preserve.me").Scan(&value); err != nil {
		t.Fatal(err)
	}
	if value != "yes" {
		t.Fatalf("setting after upgrade = %q, want yes", value)
	}
	var version int
	if err := db.QueryRow("SELECT MAX(version) FROM schema_migrations").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != schemaVersion {
		t.Fatalf("schema after upgrade = %d, want %d", version, schemaVersion)
	}
}

func TestRejectsNewerSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "router.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO schema_migrations(version) VALUES (?)", schemaVersion+1); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil {
		t.Fatal("expected newer schema to be rejected")
	}
}

func TestDeviceMigrationFromVersionThree(t *testing.T) {
	path := filepath.Join(t.TempDir(), "router.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DROP TABLE device_profiles; DELETE FROM schema_migrations WHERE version=4;
		INSERT INTO settings(key,value) VALUES ('v3.marker','saved');
		INSERT INTO sessions(token_hash,expires_at) VALUES (X'0102', 1900000000)`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var version, sessions int
	var marker string
	if err := db.QueryRow(`SELECT max(version), (SELECT count(*) FROM sessions),
		(SELECT value FROM settings WHERE key='v3.marker') FROM schema_migrations`).Scan(&version, &sessions, &marker); err != nil || version != 4 || sessions != 1 || marker != "saved" {
		t.Fatalf("migration result version=%d sessions=%d marker=%q: %v", version, sessions, marker, err)
	}
}

func TestDeviceMigrationFailureKeepsVersionThree(t *testing.T) {
	path := filepath.Join(t.TempDir(), "router.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("DELETE FROM schema_migrations WHERE version=4"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if db, err := Open(path); err == nil {
		db.Close()
		t.Fatal("expected conflicting table to fail migration")
	}
	db, err = sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var version int
	if err := db.QueryRow("SELECT max(version) FROM schema_migrations").Scan(&version); err != nil || version != 3 {
		t.Fatalf("migration partially recorded version=%d: %v", version, err)
	}
}

func TestIncompleteMigrationHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "router.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("DELETE FROM schema_migrations WHERE version=2"); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if reopened, err := Open(path); err == nil {
		reopened.Close()
		t.Fatal("accepted a gap in migration history")
	}
}
