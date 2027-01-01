package network

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestNormalizeStaticWANMask(t *testing.T) {
	for _, test := range []struct {
		address string
		mask    string
		wantErr error
	}{
		{address: " 198.51.100.10 ", mask: " 255.255.255.0 "},
		{address: "198.51.100.10/24"},
		{address: "198.51.100.10/24", mask: "255.255.255.0", wantErr: ErrStaticWANAddress},
		{address: "198.51.100.10", mask: "255.0.255.0", wantErr: ErrStaticWANAddress},
		{address: "198.51.100.10", mask: "0.0.0.0", wantErr: ErrStaticWANAddress},
		{address: "198.51.100.10", mask: "255.255.255.252", wantErr: ErrStaticWANGateway},
	} {
		config, err := NormalizeStaticWAN(StaticWANConfig{
			Address: test.address, Gateway: "198.51.100.1", DNS: []string{"198.51.100.1"},
		}, test.mask)
		if !errors.Is(err, test.wantErr) || (err == nil && config.Address != "198.51.100.10/24") {
			t.Errorf("NormalizeStaticWAN(%q, %q) = %q, %v", test.address, test.mask, config.Address, err)
		}
	}
}

func TestDHCPModeChangeRequiresExplicitSelect(t *testing.T) {
	revision := uint64(0)
	if err := ValidateWANDHCPAction("select", WANDHCPAction{Revision: &revision, SwitchMode: true}); err != nil {
		t.Fatal(err)
	}
	for _, operation := range []string{"renew", "release"} {
		if err := ValidateWANDHCPAction(operation, WANDHCPAction{
			Revision: &revision, SwitchMode: true, Confirmed: operation == "release",
		}); !errors.Is(err, ErrDHCPWANAction) {
			t.Errorf("switch_mode on %s returned %v", operation, err)
		}
	}
}

func TestBaseDHCPImportsAsDHCP(t *testing.T) {
	const device = "enp1s0"
	if mode, _ := importBaseWANProfile(renderBaseDHCP(device), device); mode != "dhcp" {
		t.Fatalf("generated base DHCP profile imports as %q", mode)
	}
}

func TestPendingWANModeChangeAllowsForwardingRefresh(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "wan-static")
	m := newStaticWANManagerForTest(filepath.Join(root, "10-wan.network"), state, nil, nil)
	if err := m.ensureStateDirectory(); err != nil {
		t.Fatal(err)
	}
	config := StaticWANConfig{Address: "198.51.100.10/24", Gateway: "198.51.100.1", DNS: []string{"198.51.100.1"}}
	for _, modeChange := range []bool{false, true} {
		id, err := newStaticWANTransactionID()
		if err != nil {
			t.Fatal(err)
		}
		record := staticWANRecord{Config: config, VerifyWANMode: modeChange}
		if err := m.prepareSnapshot(filepath.Join(state, id), record, m.configPath); err != nil {
			t.Fatal(err)
		}
		journal := transactionJournal{ID: id, Kind: "static-wan", Stage: pending, Deadline: m.now().Add(time.Minute)}
		if allowed, err := m.pendingWANModeChange(&journal); err != nil || allowed != modeChange {
			t.Fatalf("mode change %t: forwarding refresh allowed = %t, %v", modeChange, allowed, err)
		}
		journal.Deadline = m.now().Add(-time.Minute)
		if allowed, err := m.pendingWANModeChange(&journal); err != nil || allowed {
			t.Fatalf("expired transaction: forwarding refresh allowed = %t, %v", allowed, err)
		}
	}
}

func TestPendingWANLineAllowsForwardingRefresh(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "wan-static")
	manager := newStaticWANManagerForTest(filepath.Join(root, "10-wan.network"), state, nil, nil)
	if err := manager.ensureStateDirectory(); err != nil {
		t.Fatal(err)
	}
	id, err := newStaticWANTransactionID()
	if err != nil {
		t.Fatal(err)
	}
	line := wanLineProfile{Config: WANLineConfig{VLANID: 73}, Baseline: wanLinkSettings{MAC: "02:22:73:00:00:15", MTU: 1500}}
	record := staticWANRecord{Line: &line}
	if err := manager.prepareSnapshot(filepath.Join(state, id), record, manager.configPath); err != nil {
		t.Fatal(err)
	}
	journal := transactionJournal{ID: id, Kind: record.kind(), Stage: pending, Deadline: manager.now().Add(time.Minute)}
	allowed, err := manager.pendingWANModeChange(&journal)
	if err != nil || !allowed {
		t.Fatalf("pending line change must refresh forwarding: %t, %v", allowed, err)
	}
}

func TestWANConfirmationRequiresObservedMode(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "wan-static")
	m := newStaticWANManagerForTest(filepath.Join(root, "10-wan.network"), state, nil, nil)
	if err := m.ensureStateDirectory(); err != nil {
		t.Fatal(err)
	}
	config := StaticWANConfig{Address: "198.51.100.10/24", Gateway: "198.51.100.1", DNS: []string{"198.51.100.1"}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Live settings cannot be observed. Never enable confirmation for a mode change.
	for _, tc := range []struct {
		name   string
		record staticWANRecord
		ready  bool
	}{
		{"dhcp without lease", staticWANRecord{DHCP: true, VerifyWANMode: true}, false},
		{"unverified static", staticWANRecord{Config: config, VerifyWANMode: true}, false},
		{"legacy static", staticWANRecord{Config: config}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, err := newStaticWANTransactionID()
			if err != nil {
				t.Fatal(err)
			}
			if err := m.prepareSnapshot(filepath.Join(state, id), tc.record, m.configPath); err != nil {
				t.Fatal(err)
			}
			if got := m.ProviderCandidateReady(ctx, id); got != tc.ready {
				t.Fatalf("can confirm = %v, want %v", got, tc.ready)
			}
		})
	}
}
