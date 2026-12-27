package main

import (
	"bytes"
	"context"
	"testing"
	"time"

	agent "github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

func TestNetworkBackupEnvelope(t *testing.T) {
	db, _ := newAdministratorDB(t)
	_, configs := inputPair(t)
	configs = configs[:2]
	var raw bytes.Buffer
	write := func() error {
		raw.Reset()
		return captureSnapshot(t.Context(), db, &raw, time.Now(), false, func(context.Context) ([]agent.BackupConfig, error) { return snapshotFixture(configs), nil })
	}
	if err := write(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		a, err := parseRestoreArchive(t.Context(), raw.Bytes(), "")
		if err != nil || a.format.Version != 4 || a.format.ArchiveSchema != 2 || len(a.configs) != 2 {
			t.Fatal("network envelope", err)
		}
	}
	configs = append(configs, agent.BackupConfig{Name: "etc/systemd/network/09-router-wan-vlan.network", Data: []byte("orphan")})
	if err := write(); err == nil || raw.Len() != 0 {
		t.Fatal("partial output")
	}
	legacy := v1Fixture(t, configs)
	a, err := parseRestoreArchive(t.Context(), legacy, "")
	if err != nil {
		t.Fatal(err)
	}
	preview := previewInput("zip", 1, a.resources)
	if len(preview.NetworkActions) != 3 || len(preview.Conflicts) == 0 {
		t.Fatal("legacy recovery actions missing")
	}
	configs = append(configs, agent.BackupConfig{Name: "etc/systemd/network/09-router-wan.network", Data: []byte("fake")})
	if _, err := parseRestoreArchive(t.Context(), v1Fixture(t, configs), ""); err == nil {
		t.Fatal("new member accepted under legacy format")
	}
}
