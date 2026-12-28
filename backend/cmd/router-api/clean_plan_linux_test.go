package main

import (
	"bytes"
	"context"
	"encoding/json"
	"filippo.io/age"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	agent "github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
	"slices"
	"syscall"
	"testing"
	"time"
)

func TestCleanLegacyAndSpace(t *testing.T) {
	v, _ := testStore(t)
	id, _ := age.GenerateX25519Identity()
	old, err := sealArchive(v1Fixture(t, nil), id.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	input, reason := v.cleanInput(t.Context(), old, id.String(), fingerprint(old))
	if reason != "" || input.archive.format.Version != 1 {
		t.Fatal(reason)
	}
	fs := syscall.Statfs_t{Bsize: 4096, Bavail: 16384, Ffree: 128}
	if targetSpace(fs, 1) || !targetSpace(fs, 0) {
		t.Fatal("byte budget")
	}
	fs.Ffree = 127
	if targetSpace(fs, 0) {
		t.Fatal("inode budget")
	}
}

func TestCleanProtectedInput(t *testing.T) {
	ctx := t.Context()
	db, _ := newAdministratorDB(t)
	files, material := transferFixture(t)
	store, _ := testStore(t)
	id, _ := age.GenerateX25519Identity()
	wrong, _ := age.GenerateX25519Identity()
	envelope := transferSample(t, db, id, files, material)
	check := func(body []byte, who *age.X25519Identity) (cleanSource, string) {
		return store.cleanInput(ctx, body, who.String(), fingerprint(body))
	}
	from, reason := check(envelope, id)
	if reason != "" || len(from.private) != 6 {
		t.Fatal(reason)
	}
	checkOwners(t, from.owners, material)
	policy, _ := from.dependencies()
	for _, k := range material.classes() {
		if policy[k] != "checked-in-memory" {
			t.Fatal("unresolved class")
		}
	}
	if store.decision.Current != "" {
		t.Fatal("preview selected generation")
	}
	if _, code := check(envelope, wrong); code == "" {
		t.Fatal("recipient")
	}
	if _, code := check(envelope[:len(envelope)-1], id); code == "" {
		t.Fatal("final chunk")
	}
	if _, code := store.cleanInput(ctx, envelope, id.String(), fingerprint(nil)); code != "source_digest" {
		t.Fatal("approval")
	}
	store.decision.Revoked = []string{fingerprint(envelope)}
	if _, code := check(envelope, id); code != "protected_material" {
		t.Fatal("revocation")
	}
	var b bytes.Buffer
	if err := captureSnapshot(ctx, db, &b, time.Now(), true, func(context.Context) ([]agent.BackupConfig, error) { return files, nil }); err != nil {
		t.Fatal(err)
	}
	public, err := sealArchive(b.Bytes(), id.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	without, reason := check(public, id)
	if reason != "" {
		t.Fatal(reason)
	}
	_, missing := without.dependencies()
	for _, k := range material.classes() {
		if !slices.Contains(missing, "secret."+k) {
			t.Fatal("missing class")
		}
	}
}

func TestCleanPortSelection(t *testing.T) {
	ctx := t.Context()
	db, _ := newAdministratorDB(t)
	_, net := inputPair(t)
	files := snapshotFixture(net[:2:2])
	files = append(files, agent.BackupConfig{Name: "etc/systemd/network/20-router-dhcp.hosts", Data: []byte{}})
	for i := range files {
		switch files[i].Name {
		case "reference/tls.json":
			files[i].Data = []byte(`{"tls":{"source":"local-reissue"},"tls-lan":{"source":"absent"}}`)
		case "reference/system.json":
			files[i].Data = []byte(`{"release":"lab","hostname":"test-node","clock":"NTP=yes\nTimezone=Etc/UTC\n"}`)
		}
	}
	var b bytes.Buffer
	if err := captureSnapshot(ctx, db, &b, time.Now(), true, func(context.Context) ([]agent.BackupConfig, error) { return files, nil }); err != nil {
		t.Fatal(err)
	}
	a, err := parseRestoreArchive(ctx, b.Bytes(), "")
	if err != nil {
		t.Fatal(err)
	}
	input := cleanSource{archive: a}
	for _, target := range []roles.Resolver{roles.LegacyB5(), {WAN: "enp2s0", LAN: "enp1s0", Management: "eth9"}} {
		ports := network.RoleBinding{WAN: target.WAN, LAN: target.LAN, WANDeviceID: "device-a", LANDeviceID: "device-b"}
		base, _, err := input.project(target)
		if err != nil {
			t.Fatal(err)
		}
		plan := func(choice *network.RoleBinding) readiness {
			r := readiness{Status: "full"}
			r.plan(input, base, target, ports, choice)
			if raw, err := json.Marshal(r); err != nil || bytes.Contains(raw, []byte("test-node")) || bytes.Contains(raw, []byte("device-a")) || bytes.Contains(raw, []byte(target.WAN)) {
				t.Fatal("private report")
			}
			return r
		}
		if r := plan(nil); r.Status != "partial" || !slices.Contains(r.Obstacles, "role_confirmation") {
			t.Fatal(r.Status, r.Obstacles)
		}
		if r := plan(&ports); r.Status != "full" || len(r.Obstacles) != 0 || !r.Candidate || len(r.Coverage) != 36 || len(r.Changes) != 0 {
			t.Fatal(r.Status, r.Obstacles)
		}
		other := ports
		other.WANDeviceID = ports.LANDeviceID
		if r := plan(&other); r.Status != "impossible" {
			t.Fatal("ambiguous device")
		}
		input.archive.format.Version = 6
		if r := plan(&ports); r.Status != "impossible" {
			t.Fatal("future format")
		}
		input.archive.format.Version = 3
		if r := plan(&ports); r.Status != "partial" || r.Candidate {
			t.Fatal("legacy")
		}
		input.archive.format.Version = 5
		input.archive.settings["unmapped"] = "private"
		if r := plan(&ports); r.Status != "partial" {
			t.Fatal("unmapped setting")
		}
		delete(input.archive.settings, "unmapped")
	}
}
