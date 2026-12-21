package monitor

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func TestManagedTargets(t *testing.T) {
	for _, test := range []struct {
		path, kind, address string
		valid               bool
	}{
		{"local", "tcp", "127.0.0.1:11080", true}, {"local", "tcp", "127.0.0.1:22", false},
		{"wan", "tcp", "169.254.169.254:80", false}, {"wan", "https", "[::ffff:127.0.0.1]:443", false},
		{"wan", "https", "[fd00::1]:443", false}, {"wan", "tcp", "[2001:db8::1]:443", true},
		{"wan", "https", "a@b.test:443", false}, {"wan", "https", "https://example.test:443", false},
		{"wan", "tcp", "example.test:22", false}, {"lan", "icmp", "172.24.0.1", true},
		{"lan", "tcp", "172.24.0.1:80", false}, {"system", "tcp", "example.test:80", false},
	} {
		cfg := Config{IntervalSeconds: 5, TimeoutSeconds: 1, Targets: []Target{{Name: "item", Path: test.path, Kind: test.kind, Address: test.address}}}
		if (cfg.validateManaged() == nil) != test.valid {
			t.Error(test)
		}
	}
	cfg := Config{IntervalSeconds: 5, TimeoutSeconds: 1, Targets: []Target{{Name: "item", Path: "wan", Kind: "https", Address: "example.test:443"}}}
	if err := cfg.validateManaged(); err != nil {
		t.Fatal(err)
	}
	probe := NewProber(cfg)
	probe.resolve = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("172.24.1.1")}, nil
	}
	if row := probe.check(context.Background(), cfg.Targets[0]); row.Result != "path_denied" {
		t.Fatal(row)
	}
}

func TestManagedReadbackAndStaleWrite(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{IntervalSeconds: 5, TimeoutSeconds: 1, Targets: []Target{{Name: "target", Address: "example.test:443", Path: "wan", Kind: "tcp"}}}
	s := NewScheduler(cfg)
	s.current.Store(&cfg)
	s.file = filepath.Join(dir, "ui.json")
	c := Change{Revision: cfg.Revision(), Config: cfg}
	c.Config.TimeoutSeconds = 2
	if s.save(c) != "" || s.save(c) != "" || s.current.Load().TimeoutSeconds != 2 {
		t.Fatal("save or retry failed")
	}
	c.Config.TimeoutSeconds = 3
	if s.save(c) != "revision_conflict" {
		t.Fatal("lost update")
	}
	var read Config
	if readConfig(s.file, &read) != nil || read.TimeoutSeconds != 2 {
		t.Fatal("failed readback")
	}
}

func TestIncidentSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	h, err := OpenHistory(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	row := Sample{Target: "wan", Result: DNSFailed, CheckedAt: time.Now(), Details: Details{Revision: "rev"}}
	if err = h.Save(ctx, []Sample{row, row}, time.Now()); err != nil {
		t.Fatal(err)
	}
	h.Close()
	h, err = OpenHistory(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	row.Result = OK
	if err = h.Save(ctx, []Sample{row}, time.Now()); err != nil {
		t.Fatal(err)
	}
	events, err := h.events(ctx)
	if err != nil || len(events) != 2 || events[0].ID != events[1].ID || events[1].Kind != "recovered" {
		t.Fatal(events, err)
	}
}
