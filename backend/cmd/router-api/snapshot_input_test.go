package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/desiredstate"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	agent "github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

func putInput(t *testing.T, dir, path string, body []byte) string {
	t.Helper()
	full := filepath.Join(dir, path)
	if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, body, 0600); err != nil {
		t.Fatal(err)
	}
	return full
}

func inputPair(t *testing.T) (string, []agent.BackupConfig) {
	t.Helper()
	dir := t.TempDir()
	lan, err := network.PreviewLAN(network.LANConfig{Address: "192.0.2.1/24", PoolStart: "192.0.2.100", PoolEnd: "192.0.2.200"})
	if err != nil {
		t.Fatal(err)
	}
	configs := []agent.BackupConfig{
		{Name: "etc/systemd/network/10-wan.network", Data: []byte("[Match]\nName=enp1s0\n\n[Network]\nDHCP=ipv4\n")},
		{Name: "etc/systemd/network/20-lan.network", Data: lan},
		{Name: agent.APIBackupSubscription, Data: []byte(`{"fixture":"private-marker"}`)},
		{Name: "var/lib/debian-router-agent/pppoe-active/options", Data: []byte("private-marker")},
	}
	for _, cfg := range configs {
		name := cfg.Name
		if name == agent.APIBackupSubscription {
			name = desiredstate.ProxySource
		}
		putInput(t, dir, name, cfg.Data)
	}
	return dir, configs
}

// Version 1 kept the initialized administrator in the schema-2 image.
// Use the project's ZIP writer with an isolated, synthetic database.
func v1Fixture(t *testing.T, configs []agent.BackupConfig) []byte {
	t.Helper()
	db, _ := newAdministratorDB(t)
	_, err := db.Exec(`DROP TABLE config_audit; DROP TABLE desired_revisions; DROP TABLE device_profiles;
 DELETE FROM schema_migrations WHERE version > 2; DELETE FROM sessions;`)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "router.db")
	if _, err = db.Exec("VACUUM INTO ?", path); err != nil {
		t.Fatal(err)
	}
	image, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer image.Close()
	var raw bytes.Buffer
	now := time.Unix(1700000000, 0).UTC()
	if err = writeSnapshot(t.Context(), &raw, image, now, configs, snapshotFormat{Version: 1, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	return raw.Bytes()
}

func unpackInput(t *testing.T, raw []byte) string {
	t.Helper()
	archive, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, f := range archive.File {
		if !allowedRestoreMember(f.Name) {
			t.Fatal("unexpected fixture path")
		}
		data, err := fs.ReadFile(archive, f.Name)
		if err != nil {
			t.Fatal(err)
		}
		putInput(t, dir, f.Name, data)
	}
	return dir
}

func inputEvidence(t *testing.T, root string) map[string]string {
	t.Helper()
	result := map[string]string{}
	err := filepath.WalkDir(root, func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		var data []byte
		if info.Mode().IsRegular() {
			data, err = os.ReadFile(name)
			if err != nil {
				return err
			}
		}
		result[name] = fmt.Sprintf("%s %d %x", info.Mode(), info.ModTime().UnixNano(), sha256.Sum256(data))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestSnapshotInputParity(t *testing.T) {
	tree, configs := inputPair(t)
	raw := v1Fixture(t, configs)
	dir := t.TempDir()
	key := "synthetic-only-passphrase"
	putInput(t, dir, "archive.pass", []byte(key))
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	sealed, err := sealPassword(raw, key)
	if err != nil {
		t.Fatal(err)
	}
	zipPath := putInput(t, dir, "opaque", raw)
	agePath := putInput(t, dir, "sealed", sealed)
	saved, err := parseRestoreArchive(t.Context(), raw, "")
	if err != nil || len(saved.configs) != 3 || len(saved.resources) != 4 {
		t.Fatal("unexpected restore view", err)
	}
	for _, cfg := range saved.configs {
		if cfg.Name == agent.APIBackupSubscription || !bytes.Equal(cfg.Data, saved.resources[cfg.Name]) {
			t.Fatal("different restoration resources")
		}
	}
	expected := previewInput("zip", 1, saved.resources)
	if expected.Document.WAN.Mode != desiredstate.WANDHCP || expected.Document.LAN == nil || expected.Document.Proxy != desiredstate.ProxySubscription || len(expected.Conflicts) != 0 {
		t.Fatal("missing expected profiles")
	}
	for kind, path := range map[string]string{"legacy": tree, "zip": zipPath, "unpacked": unpackInput(t, raw), "age": agePath} {
		t.Run(kind, func(t *testing.T) {
			before := inputEvidence(t, path)
			var buf bytes.Buffer
			if err := desiredImportPreview([]string{path}, &buf); err != nil {
				t.Fatal(err)
			}
			var got inputPreview
			if bytes.Contains(buf.Bytes(), []byte("private-marker")) || json.Unmarshal(buf.Bytes(), &got) != nil || got.Source != kind || got.Presence != expected.Presence || !reflect.DeepEqual(got.ImportReport, expected.ImportReport) {
				t.Fatal("inconsistent or unsafe report")
			}
			if (kind == "legacy" && got.Version != 0) || (kind != "legacy" && got.Version != 1) {
				t.Fatal("wrong input version")
			}
			buf.Reset()
			if err := desiredImportPreview([]string{"--inventory", path}, &buf); err != nil || strings.Contains(buf.String(), "192.0.2.") || strings.Contains(buf.String(), "document") || strings.Contains(buf.String(), "private-marker") {
				t.Fatal("unsafe inventory")
			}
			if !reflect.DeepEqual(before, inputEvidence(t, path)) {
				t.Fatal("changed input")
			}
		})
	}
	if err := checkEncryptedSnapshot(bytes.NewReader(sealed)); err != nil {
		t.Fatal(err)
	}
	rejectInput(t, putInput(t, dir, "truncated", sealed[:len(sealed)-1]))
}

func rejectInput(t *testing.T, path string) {
	t.Helper()
	before := inputEvidence(t, path)
	var out bytes.Buffer
	err := desiredImportPreview([]string{path}, &out)
	if err == nil || out.Len() != 0 || strings.Contains(err.Error(), "private-marker") {
		t.Fatal("accepted or leaked an invalid input")
	}
	if !reflect.DeepEqual(before, inputEvidence(t, path)) {
		t.Fatal("changed invalid input")
	}
}

func TestSnapshotInputRejections(t *testing.T) {
	legacy, configs := inputPair(t)
	raw := v1Fixture(t, configs)
	root := unpackInput(t, raw)
	putInput(t, root, configs[0].Name, []byte("contradiction"))
	rejectInput(t, root)
	root = unpackInput(t, raw)
	putInput(t, root, desiredstate.ProxySource, []byte("private-marker"))
	rejectInput(t, root)
	root = unpackInput(t, raw)
	if err := os.Remove(filepath.Join(root, "database/router.db")); err != nil {
		t.Fatal(err)
	}
	rejectInput(t, root)
	root = unpackInput(t, raw)
	putInput(t, root, "configs/"+configs[0].Name, []byte("wrong checksum"))
	rejectInput(t, root)
	root = unpackInput(t, raw)
	if err := os.Symlink(legacy, filepath.Join(root, "configs", "private-marker")); err != nil {
		t.Fatal(err)
	}
	rejectInput(t, root)
	if err := os.Remove(filepath.Join(legacy, desiredstate.ProxySource)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "format.json"), filepath.Join(legacy, desiredstate.ProxySource)); err != nil {
		t.Fatal(err)
	}
	rejectInput(t, legacy)
	dir := t.TempDir()
	if err := os.Symlink(root, filepath.Join(dir, "etc")); err != nil {
		t.Fatal(err)
	}
	rejectInput(t, dir)
	var dup bytes.Buffer
	w := zip.NewWriter(&dup)
	for range 2 {
		if _, err := w.Create("format.json"); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	rejectInput(t, putInput(t, t.TempDir(), "dupe", dup.Bytes()))
	if validFormatObject([]byte(`{"version":1,"version":2,"created_at":""}`)) {
		t.Fatal("duplicate format field")
	}
	if _, err := parseRestoreArchive(t.Context(), rewriteBackupMember(t, raw, "configs/"+configs[0].Name), ""); err == nil {
		t.Fatal("restore accepted a bad checksum")
	}
}

func TestSnapshotInputV3AndDistinctPaths(t *testing.T) {
	db, _ := newAdministratorDB(t)
	ctx := t.Context()
	configs := []agent.BackupConfig{{Name: "etc/debian-router-b5-2840/monitor.json", Data: []byte(`{"type":"manual"}`)}, {Name: "reference/monitor.json", Data: []byte(`{"type":"reference"}`)}}
	var raw bytes.Buffer
	if err := captureSnapshot(ctx, db, &raw, time.Now(), func(context.Context) ([]agent.BackupConfig, error) { return configs, nil }); err != nil {
		t.Fatal(err)
	}
	a, err := parseRestoreArchive(ctx, raw.Bytes(), "")
	if err != nil || len(a.resources) != 2 || len(a.configs) != 1 || bytes.Equal(a.resources[configs[0].Name], a.resources[configs[1].Name]) {
		t.Fatal("same basename lost a resource", err)
	}
	p, err := inspectInput(ctx, unpackInput(t, raw.Bytes()))
	if err != nil || p.Version != 3 || p.Presence.WAN || p.Presence.Subscription || len(p.Conflicts) != 2 {
		t.Fatal("missing profiles not reported", err)
	}
}

func TestSnapshotInputOnlyKnownGenerationLinks(t *testing.T) {
	dir, _ := inputPair(t)
	const base = "var/lib/debian-router-agent/proxy-routing/"
	putInput(t, dir, base+"generation-23/config.json", []byte("private-marker"))
	link := filepath.Join(dir, base, "active")
	if err := os.Symlink("generation-23", link); err != nil {
		t.Fatal(err)
	}
	report, err := inspectInput(t.Context(), dir)
	if err != nil || !report.Presence.Proxy || !report.Presence.Subscription {
		t.Fatal("valid proxy generation rejected", err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../generation-23", link); err != nil {
		t.Fatal(err)
	}
	rejectInput(t, dir)
}

func TestSnapshotInputConflictingRoles(t *testing.T) {
	dir, _ := inputPair(t)
	putInput(t, dir, "etc/debian-router-roles.json", []byte(`{"wan":"eth2","lan":"eth3","management":"mgmt0"}`))
	p, err := inspectInput(t.Context(), dir)
	if err != nil || len(p.Conflicts) != 1 || p.Conflicts[0].Reason != "source_roles_incompatible" || p.Document.LAN != nil || p.Document.WAN.Mode != desiredstate.WANUnknown {
		t.Fatal("ignored different port roles")
	}
}

func TestSnapshotInputRejectsUnsupportedRootAndFormat(t *testing.T) {
	tree, _ := inputPair(t)
	putInput(t, tree, "api/proxy-subscription.json", []byte("{}"))
	rejectInput(t, tree)
	dir := t.TempDir()
	putInput(t, dir, "format.json", []byte(`{"version":99}`))
	rejectInput(t, dir)
	raw := v1Fixture(t, nil)
	root := unpackInput(t, raw)
	data := []byte(`{"version":999,"created_at":"2020-01-01T00:00:00Z"}`)
	putInput(t, root, "format.json", data)
	manifest, err := os.ReadFile(filepath.Join(root, "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := bytes.Cut(manifest, []byte("\n"))
	putInput(t, root, "SHA256SUMS", append(fmt.Appendf(nil, "%x  format.json\n", sha256.Sum256(data)), rest...))
	if _, err := inspectInput(t.Context(), root); err != errUnsupportedFormat {
		t.Fatal("format error not distinguished", err)
	}
	rejectInput(t, root)
}
