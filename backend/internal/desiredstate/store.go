// Package desiredstate stores drafts for the configuration core. Drafts have
// no effect on the existing network and service managers.
package desiredstate

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/database"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
)

const Version = 1

type WANMode string
type SecretRef string

const (
	WANUnknown WANMode = "unknown"
	WANDHCP    WANMode = "dhcp"
	WANStatic  WANMode = "static"
	WANPPPoE   WANMode = "pppoe"

	PPPoECredentials  SecretRef = "pppoe-credentials"
	ProxySubscription SecretRef = "proxy-subscription"
)

type WAN struct {
	Mode        WANMode                  `json:"mode"`
	Static      *network.StaticWANConfig `json:"static,omitempty"`
	Credentials SecretRef                `json:"credentials_ref,omitempty"`
}

type LAN struct {
	Settings network.LANConfig `json:"settings"`
	Uplink   string            `json:"uplink_ref"`
}

type Document struct {
	Version int       `json:"version"`
	WAN     WAN       `json:"wan"`
	LAN     *LAN      `json:"lan,omitempty"`
	Proxy   SecretRef `json:"proxy_subscription_ref,omitempty"`
}

type Snapshot struct {
	Revision int64 `json:"revision"`
	Document
}

var (
	ErrVersion  = errors.New("unsupported_config_version")
	ErrInvalid  = errors.New("invalid_desired_config")
	ErrConflict = errors.New("revision_conflict")
)

func Empty() Document {
	return Document{Version: Version, WAN: WAN{Mode: WANUnknown}}
}

func (doc Document) Validate() error {
	if doc.Version != Version {
		return ErrVersion
	}
	switch doc.WAN.Mode {
	case WANStatic:
		if doc.WAN.Static == nil || doc.WAN.Credentials != "" || network.ValidateStaticWAN(*doc.WAN.Static) != nil {
			return ErrInvalid
		}
	case WANPPPoE:
		if doc.WAN.Credentials != PPPoECredentials || doc.WAN.Static != nil {
			return ErrInvalid
		}
	case WANUnknown, WANDHCP:
		if doc.WAN.Credentials != "" || doc.WAN.Static != nil {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	if doc.LAN != nil && (doc.LAN.Uplink != "wan" || network.ValidateLAN(doc.LAN.Settings) != nil) {
		return ErrInvalid
	}
	if doc.Proxy != "" && doc.Proxy != ProxySubscription {
		return ErrInvalid
	}
	return nil
}

type queryRower interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func load(ctx context.Context, db queryRower) (Snapshot, string, error) {
	var raw string
	err := db.QueryRowContext(ctx, "SELECT value FROM settings WHERE key = ?", database.DesiredSettingKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return Snapshot{Document: Empty()}, "", nil
	}
	if err != nil {
		return Snapshot{}, "", err
	}
	var saved Snapshot
	if err := json.Unmarshal([]byte(raw), &saved); err != nil || saved.Revision <= 0 {
		return Snapshot{}, "", ErrInvalid
	}
	return saved, raw, saved.Document.Validate()
}

func Read(ctx context.Context, db *sql.DB) (Snapshot, error) {
	snapshot, _, err := load(ctx, db)
	return snapshot, err
}

// Save atomically replaces exactly the revision the caller read. Each INSERT
// or UPDATE is a SQLite transaction. Preview performs the same validations
// and revision comparison without executing a write statement.
func Save(ctx context.Context, db *sql.DB, expected int64, doc Document, preview bool) (Snapshot, error) {
	if err := doc.Validate(); err != nil {
		return Snapshot{}, err
	}
	current, raw, err := load(ctx, db)
	if err != nil {
		return Snapshot{}, err
	}
	if current.Revision != expected || expected == math.MaxInt64 {
		return Snapshot{}, ErrConflict
	}
	if preview {
		return Snapshot{Revision: current.Revision, Document: doc}, nil
	}
	saved := Snapshot{Revision: expected + 1, Document: doc}
	value, err := json.Marshal(saved)
	if err != nil {
		return Snapshot{}, err
	}
	var result sql.Result
	if expected == 0 {
		result, err = db.ExecContext(ctx, "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO NOTHING", database.DesiredSettingKey, string(value))
	} else {
		result, err = db.ExecContext(ctx, "UPDATE settings SET value = ? WHERE key = ? AND value = ?", string(value), database.DesiredSettingKey, raw)
	}
	if err != nil {
		return Snapshot{}, err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return Snapshot{}, err
	}
	if rows != 1 {
		return Snapshot{}, ErrConflict
	}
	return saved, nil
}
