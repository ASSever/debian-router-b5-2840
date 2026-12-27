package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"slices"
	"strings"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/database"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/desiredstate"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/devices"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

const maxRestoreBytes = 32 << 20
const maxSnapshotEntries = 96

var errUnsupportedFormat = errors.New("unsupported backup format")

type restoreArchive struct {
	format         snapshotFormat
	resources      map[string][]byte
	entries        int
	profiles       []devices.ArchivedProfile
	expected, plan string
	settings       map[string]string
	configs        []privilegedagent.BackupConfig
}

func parseRestoreArchive(ctx context.Context, raw []byte, _ string) (restoreArchive, error) {
	var result restoreArchive
	if len(raw) > maxRestoreBytes {
		return restoreArchive{}, errors.New("oversized backup ZIP")
	}
	archive, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil || len(archive.File) > maxSnapshotEntries {
		return restoreArchive{}, errors.New("invalid backup ZIP")
	}
	members := make(map[string][]byte, len(archive.File))
	remaining := int64(maxRestoreBytes)
	for _, file := range archive.File {
		name := file.Name
		if _, duplicate := members[name]; duplicate || !file.Mode().IsRegular() ||
			!allowedRestoreMember(name) || file.UncompressedSize64 > uint64(remaining) {
			return restoreArchive{}, errors.New("invalid backup member")
		}
		reader, err := file.Open()
		if err != nil {
			return result, err
		}
		data, err := io.ReadAll(io.LimitReader(reader, remaining+1))
		_ = reader.Close()
		if err != nil || int64(len(data)) > remaining || uint64(len(data)) != file.UncompressedSize64 {
			return restoreArchive{}, errors.New("invalid or oversized backup member")
		}
		members[name] = data
		remaining -= int64(len(data))
	}
	return validateMembers(ctx, members)
}

// Both an unpacked tree and an in-memory archive must pass exactly the same
// manifest, SQLite, configuration and source revision checks.
func validateMembers(ctx context.Context, members map[string][]byte) (restoreArchive, error) {
	var result restoreArchive
	if err := verifyRestoreManifest(members); err != nil {
		return result, err
	}
	var format snapshotFormat
	if !validFormatObject(members["format.json"]) || json.Unmarshal(members["format.json"], &format) != nil || (format.Version < 1 || format.Version > 5) || format.CreatedAt.IsZero() {
		return restoreArchive{}, errUnsupportedFormat
	}
	if format.Version < 3 && len(members) > 64 {
		return restoreArchive{}, errUnsupportedFormat
	}
	result.format = format
	result.entries = len(members)
	var configSize int
	var captured []privilegedagent.BackupConfig
	var names []string
	for name := range members {
		if !allowedRestoreMember(name) {
			return restoreArchive{}, errors.New("unexpected backup member")
		}
		names = append(names, name)
	}
	slices.Sort(names)
	result.resources = make(map[string][]byte)
	for _, name := range names {
		relative, isConfig := strings.CutPrefix(name, "configs/")
		if !isConfig {
			continue
		}
		data := members[name]
		logical := relative
		if relative == privilegedagent.APIBackupSubscription {
			logical = desiredstate.ProxySource
		}
		if _, exists := result.resources[logical]; exists {
			return restoreArchive{}, errors.New("conflicting logical resources")
		}
		result.resources[logical] = data
		captured = append(captured, privilegedagent.BackupConfig{Name: relative, Data: data})
		if privilegedagent.IsSnapshotReference(relative) {
			if format.Version < 2 || !json.Valid(data) || format.Version < 4 && privilegedagent.IsServiceReference(relative) || format.Version < 5 && privilegedagent.IsTransferReference(relative) {
				return restoreArchive{}, errors.New("invalid reference")
			}
			continue
		}
		if relative == privilegedagent.APIBackupSubscription {
			var state map[string]json.RawMessage
			if len(data) > privilegedagent.MaxBackupConfigBytes || json.Unmarshal(data, &state) != nil || state == nil {
				return restoreArchive{}, errors.New("invalid proxy subscription")
			}
			continue
		}
		if format.Version < 3 && !privilegedagent.IsBackupConfig(relative) {
			return restoreArchive{}, errUnsupportedFormat
		}
		configSize += len(data)
		if configSize > privilegedagent.MaxBackupConfigBytes {
			return restoreArchive{}, errors.New("backup configs exceed size limit")
		}
		result.configs = append(result.configs, privilegedagent.BackupConfig{Name: logical, Data: result.resources[logical]})
	}
	data := members["database/router.db"]
	if len(data) == 0 {
		return restoreArchive{}, errors.New("missing SQLite snapshot")
	}
	var err error
	if format.Version >= 3 {
		if err := privilegedagent.ValidateNetworkBackup(captured); err != nil {
			return restoreArchive{}, err
		}
	}
	// The cleaner and SQLite image did not change with the network envelope.
	result.settings, err = database.ReadRestoreSettings(ctx, data, min(format.Version, 2))
	if err == nil && format.Version >= 2 {
		expected := describeSnapshot(format.CreatedAt, result.settings, captured)
		expected.Version = format.Version
		if format.Version == 5 {
			expected.excludePrivate()
		}
		if format.Version >= 4 {
			if err := expected.inventory(result.settings, len(data), captured); err != nil {
				return restoreArchive{}, err
			}
			// A single canonical representation also rejects duplicate or
			// unknown keys inside the nested inventory and generation data.
			encoded, err := json.Marshal(expected)
			if err != nil || !bytes.Equal(encoded, members["format.json"]) {
				return restoreArchive{}, errInvalidArchive
			}
		}
		if !reflect.DeepEqual(format, expected) {
			return restoreArchive{}, errors.New("inconsistent configuration revision")
		}
		result.profiles, err = devices.ReadProfiles(result.settings["snapshot.devices"])
	}
	if err != nil {
		return restoreArchive{}, err
	}
	return result, nil
}

// Reject duplicate top-level keys and case-folded aliases before decoding.
// V4 also requires a byte-exact canonical inventory, including nested fields.
func validFormatObject(data []byte) bool {
	if len(data) > 32768 {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	for decoder.More() {
		token, err = decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return false
		}
		switch key {
		case "version", "created_at", "source_schema", "archive_schema", "revision", "included", "excluded", "coverage", "agent_generation", "api_generation":
		default:
			return false
		}
		seen[key] = true
		var item json.RawMessage
		if decoder.Decode(&item) != nil {
			return false
		}
	}
	var header struct{ Version int }
	if json.Unmarshal(data, &header) != nil || header.Version < 4 && (seen["coverage"] || seen["agent_generation"] || seen["api_generation"]) {
		return false
	}
	return seen["version"] && seen["created_at"]
}

func allowedRestoreMember(name string) bool {
	if name == "format.json" || name == "SHA256SUMS" || name == "database/router.db" {
		return true
	}
	relative, ok := strings.CutPrefix(name, "configs/")
	return ok && (privilegedagent.IsBackupConfig(relative) || privilegedagent.IsNetworkBackup(relative) || privilegedagent.IsSnapshotReference(relative))
}

func verifyRestoreManifest(members map[string][]byte) error {
	manifest, ok := members["SHA256SUMS"]
	if !ok || len(manifest) > 16384 || !bytes.HasSuffix(manifest, []byte("\n")) {
		return errors.New("invalid backup manifest")
	}
	seen := make(map[string]bool, len(members))
	for _, line := range strings.Split(strings.TrimSuffix(string(manifest), "\n"), "\n") {
		sum, name, ok := strings.Cut(line, "  ")
		body, exists := members[name]
		if !ok || !exists || seen[name] || name == "SHA256SUMS" {
			return errors.New("invalid backup manifest entry")
		}
		digest := sha256.Sum256(body)
		if hex.EncodeToString(digest[:]) != sum {
			return errors.New("backup checksum mismatch")
		}
		seen[name] = true
	}
	if len(seen) != len(members)-1 {
		return errors.New("incomplete backup manifest")
	}
	return nil
}
