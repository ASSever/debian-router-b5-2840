package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/desiredstate"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

// Never encode the resource map. It can contain credentials and subscriber data.
type inputPreview struct {
	Source         string          `json:"source"`
	Version        int             `json:"archive_version"`
	Presence       profilePresence `json:"presence"`
	NetworkActions []string        `json:"network_actions,omitempty"`
	desiredstate.ImportReport
}

type profilePresence struct {
	WAN          bool `json:"wan"`
	LAN          bool `json:"lan"`
	PPPoE        bool `json:"pppoe"`
	Subscription bool `json:"subscription"`
	Proxy        bool `json:"proxy"`
}

var errMixedRoot = errors.New("mixed or incomplete snapshot root")
var errUnsafeSource = errors.New("unsafe or unreadable snapshot source")

func desiredImportPreview(args []string, output io.Writer) error {
	inventory := len(args) == 2 && args[0] == "--inventory"
	if inventory {
		args = args[1:]
	}
	if len(args) != 1 || !filepath.IsAbs(args[0]) {
		return errors.New("usage: router-api desired-import-preview [--inventory] ABSOLUTE_PATH")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	preview, err := inspectInput(ctx, args[0])
	if err != nil {
		// Do not echo archive-controlled paths, decoder errors or private data.
		if errors.Is(err, errMixedRoot) || errors.Is(err, errUnsafeSource) || errors.Is(err, errUnsupportedFormat) {
			return err
		}
		return errInvalidArchive
	}
	if inventory {
		return json.NewEncoder(output).Encode(struct {
			Source   string          `json:"source"`
			Version  int             `json:"archive_version"`
			Presence profilePresence `json:"presence"`
		}{preview.Source, preview.Version, preview.Presence})
	}
	return json.NewEncoder(output).Encode(preview)
}

func inspectInput(ctx context.Context, path string) (inputPreview, error) {
	var empty inputPreview
	clean := filepath.Clean(path)
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved != clean {
		return empty, errUnsafeSource
	}
	info, err := os.Lstat(clean)
	if err != nil {
		return empty, errUnsafeSource
	}
	if info.IsDir() {
		root, err := os.OpenRoot(clean)
		if err != nil {
			return empty, errUnsafeSource
		}
		defer root.Close()
		return inspectDirectory(ctx, root)
	}
	if !info.Mode().IsRegular() || info.Size() > maxSealedBytes {
		return empty, errUnsafeSource
	}
	file, err := os.Open(clean)
	if err != nil {
		return empty, errUnsafeSource
	}
	defer file.Close()
	if opened, err := file.Stat(); err != nil || !os.SameFile(info, opened) {
		return empty, errUnsafeSource
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxSealedBytes+1))
	if err != nil || len(raw) > maxSealedBytes {
		return empty, errUnsafeSource
	}
	defer clear(raw)
	source := "zip"
	if bytes.HasPrefix(raw, []byte("age-encryption.org/v1\n")) {
		source = "age"
		key, err := localPassphrase()
		if err != nil {
			return empty, errInvalidArchive
		}
		raw, err = openArchive(raw, key)
		if err != nil {
			return empty, errInvalidArchive
		}
		defer clear(raw)
	} else if !bytes.HasPrefix(raw, []byte("PK\x03\x04")) {
		return empty, errInvalidArchive
	}
	archive, err := parseRestoreArchive(ctx, raw, "")
	if err != nil {
		return empty, err
	}
	return previewInput(source, archive.format.Version, archive.resources), nil
}

func previewInput(source string, version int, files map[string][]byte) inputPreview {
	has := func(name string) bool { _, found := files[name]; return found }
	result := inputPreview{Source: source, Version: version, ImportReport: desiredstate.InspectVerified(files),
		Presence: profilePresence{
			WAN:          has("etc/systemd/network/10-wan.network"),
			LAN:          has("etc/systemd/network/20-lan.network"),
			PPPoE:        has("var/lib/debian-router-agent/pppoe-active/options") || has("reference/pppoe.json"),
			Subscription: has(desiredstate.ProxySource) || has("reference/subscription.json"),
			Proxy:        has("var/lib/debian-router-agent/proxy-routing/active/config.json") || has("reference/proxy.json"),
		}}
	if version == 1 || version == 2 {
		// Old writers omitted even untagged WAN overrides. Absence of
		// children cannot prove that the base profile was the active one.
		result.NetworkActions = []string{"verify_wan_parent_on_source", "verify_bridge_members_and_vlans_on_source"}
		if has("etc/systemd/network/09-router-wan-vlan.network") || has("etc/systemd/network/09-router-wan-vlan.netdev") {
			result.NetworkActions = append(result.NetworkActions, "recover_wan_parent_from_source")
			result.Conflicts = append(result.Conflicts, desiredstate.Conflict{Object: "wan", Reason: "missing_wan_parent"})
			result.Document.WAN = desiredstate.Empty().WAN
		}
	}
	return result
}

func inspectDirectory(ctx context.Context, root *os.Root) (inputPreview, error) {
	var empty inputPreview
	markers := 0
	for _, name := range []string{"format.json", "SHA256SUMS", "database", "configs"} {
		_, err := root.Lstat(name)
		if err == nil {
			markers++
		} else if !errors.Is(err, fs.ErrNotExist) {
			return empty, errUnsafeSource
		}
	}
	if markers == 0 {
		if _, err := root.Lstat(privilegedagent.APIBackupSubscription); !errors.Is(err, fs.ErrNotExist) {
			return empty, errMixedRoot
		}
		files, err := desiredstate.LegacyFiles(root)
		if err != nil {
			return empty, errUnsafeSource
		}
		return previewInput("legacy", 0, files), nil
	}
	if markers < 3 {
		return empty, errMixedRoot
	}
	for _, name := range []string{"etc", "var", "run", "usr", "api"} {
		if _, err := root.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
			return empty, errMixedRoot
		}
	}
	members, err := readUnpacked(ctx, root)
	if err != nil {
		return empty, err
	}
	archive, err := validateMembers(ctx, members)
	if err != nil {
		return empty, err
	}
	return previewInput("unpacked", archive.format.Version, archive.resources), nil
}

// Traverse only an explicit archive root. The node budget includes directories.
// Reading a legacy directory never walks the filesystem.
func readUnpacked(ctx context.Context, root *os.Root) (map[string][]byte, error) {
	files := map[string][]byte{}
	remaining := int64(maxRestoreBytes)
	nodes := 128
	var walk func(string, int) error
	walk = func(dir string, depth int) error {
		if depth > 12 || ctx.Err() != nil {
			return errUnsafeSource
		}
		handle, err := root.Open(dir)
		if err != nil {
			return errUnsafeSource
		}
		entries, err := handle.ReadDir(nodes + 1)
		handle.Close()
		if (err != nil && !errors.Is(err, io.EOF)) || len(entries) == 0 || len(entries) > nodes {
			return errUnsafeSource
		}
		nodes -= len(entries)
		for _, entry := range entries {
			name := entry.Name()
			if dir != "." {
				name = dir + "/" + name
			}
			if entry.IsDir() {
				if name != "configs" && name != "database" && !strings.HasPrefix(name, "configs/") {
					return errMixedRoot
				}
				if err := walk(name, depth+1); err != nil {
					return err
				}
				continue
			}
			if !entry.Type().IsRegular() || !allowedRestoreMember(name) || len(files) >= maxSnapshotEntries {
				return errUnsafeSource
			}
			data, err := privilegedagent.ReadBackupFile(root, name, remaining)
			if err != nil {
				return errUnsafeSource
			}
			files[name] = data
			remaining -= int64(len(data))
		}
		return nil
	}
	if err := walk(".", 0); err != nil {
		return nil, err
	}
	return files, nil
}
