package mqtt

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPanelTransport(t *testing.T) {
	for _, tc := range []struct {
		uri, ca      string
		plain, valid bool
	}{
		{"mqtt://172.22.1.1:1883", "", false, false},
		{"mqtt://172.22.1.1:1883", "", true, true},
		{"mqtt://broker.example.test:1883", "", true, false},
		{"mqtt://127.0.0.1:1883", "", true, false},
		{"mqtt://192.0.2.1:1883", "", true, false},
		{"mqtts://broker.example.test:8883", "", false, true},
		{"mqtts://broker.example.test:8883", "malformed", false, false},
		{"mqtts://broker.example.test:8883", "", true, false},
		{"mqtts://broker.example.test:443", "", false, false},
	} {
		s := Empty().Settings
		s.Broker, s.CA, s.PlainLAN = tc.uri, tc.ca, tc.plain
		if _, ok := s.transport(); ok != tc.valid {
			t.Errorf("unexpected transport policy for %v", tc)
		}
	}
}

func TestPanelPrivateSettings(t *testing.T) {
	m := manager{dir: t.TempDir()}
	if err := m.load(); err != nil {
		t.Fatal(err)
	}
	c := Change{Revision: m.panel().Revision, Settings: Empty().Settings, Credentials: &Secret{Username: "synthetic-account", Password: "synthetic-only"}}
	c.Settings.Broker = "mqtts://broker.example.test:8883"
	ctx := context.Background()
	p := m.apply(ctx, c)
	if p.Error != "" || !p.Configured || p.State != "disabled" {
		t.Fatalf("save failed: %s", p.Error)
	}
	if m.apply(ctx, c).Error != "settings_changed" {
		t.Fatal("stale revision accepted")
	}
	fresh := manager{dir: m.dir}
	if fresh.load() != nil || fresh.panel().Revision != p.Revision {
		t.Fatal("reload failed")
	}
	disk, err := os.ReadFile(filepath.Join(m.dir, "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(fresh.panel())
	if err != nil || strings.Contains(string(body)+string(disk), "synthetic-") {
		t.Fatal("exposed credentials")
	}
	c.Revision = p.Revision
	c.Credentials = nil
	c.Settings.Broker = "mqtts://other.example.test:8883"
	if fresh.apply(ctx, c).Error != "credentials_required" {
		t.Fatal("credential reuse across hosts")
	}
	c.Credentials = &Secret{Username: "replacement", Password: "another-synthetic"}
	if fresh.apply(ctx, c).Error != "" {
		t.Fatal("rotation failed")
	}
	if _, err := os.Stat(filepath.Join(m.dir, "secret-"+m.cfg.Key)); !os.IsNotExist(err) {
		t.Fatal("old credential remains")
	}
}

func TestFailedProfileRenameKeepsPublisher(t *testing.T) {
	m := manager{dir: t.TempDir()}
	if err := m.load(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	c := Change{Revision: m.cfg.Revision, Settings: Empty().Settings, Credentials: &Secret{Username: "test", Password: "sample"}}
	c.Settings.Broker = "mqtts://test.example.test:8883"
	if result := m.apply(ctx, c); result.Error != "" {
		t.Fatal(result.Error)
	}
	before, auth := m.cfg, m.auth
	c.Revision = before.Revision
	c.Credentials = &Secret{Username: "other", Password: "replacement"}
	// A directory at the destination forces Rename to fail even under root.
	path := filepath.Join(m.dir, "settings.json")
	if err := os.Rename(path, path+".before"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	stopped := false
	m.done = make(chan struct{})
	m.cancel = func() { stopped = true; close(m.done) }
	result := m.apply(ctx, c)
	if result.Error != "save_failed" || stopped || m.cfg != before || m.auth != auth {
		t.Fatal("failed write disturbed the previous publisher")
	}
	files, err := filepath.Glob(filepath.Join(m.dir, "secret-*"))
	if err != nil || len(files) != 1 || filepath.Base(files[0]) != "secret-"+before.Key {
		t.Fatal("unexpected credential files after failed rename")
	}
}
