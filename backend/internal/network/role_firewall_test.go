package network

import (
	"errors"
	"os"
	"testing"
)

func TestRoleChangeKeepsFirewallPolicyAcrossWorkers(t *testing.T) {
	legacy, zoned := 0, firewallZonesRevision
	for _, tc := range []struct {
		name    string
		saved   *int
		runtime *int
		want    int
	}{
		{"zoned swap and expiry", &zoned, &legacy, zoned},
		{"legacy swap and expiry", &legacy, &zoned, legacy},
		{"old record before teardown", nil, &zoned, zoned},
		{"old record after teardown", nil, nil, legacy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, j, plan := roleGuardFixture(t)
			record := roleChangeRecord{Plan: plan, Firewall: true, FirewallZoneRevision: tc.saved}
			if err := writeJSONFile(m.roleChangePath(j.ID), record); err != nil {
				t.Fatal(err)
			}
			if tc.runtime != nil {
				state := firewallState{Boot: "old-boot", Interfaces: map[string]forwardingSnapshot{"old-port": {}}, ZoneRevision: *tc.runtime}
				if err := writeJSONFile(m.firewallPath(), state); err != nil {
					t.Fatal(err)
				}
			}
			for _, worker := range []string{"apply", "rollback"} {
				record, err := m.readRoleChange(j.ID)
				if err != nil {
					t.Fatal(err)
				}
				if err := m.preserveRoleFirewall(j.ID, record); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(m.firewallPath()); err != nil && !os.IsNotExist(err) {
					t.Fatal(err)
				}
				// The refresh worker starts from disk with no original firewall.json.
				refreshed, err := m.readRoleChange(j.ID)
				if err != nil {
					t.Fatal(err)
				}
				if err := m.resetRoleFirewall(refreshed); err != nil {
					t.Fatal(err)
				}
				state, err := m.readFirewall()
				if err != nil || state == nil || state.ZoneRevision != tc.want || state.Boot == "old-boot" || len(state.Interfaces) != 0 {
					t.Fatalf("%s: wrong firewall state: %+v, %v", worker, state, err)
				}
			}
		})
	}
}

func TestRoleChangeValidatesFirewallBeforeRefresh(t *testing.T) {
	m, j, plan := roleGuardFixture(t)
	for _, revision := range []int{-1, firewallZonesRevision + 1, firewallZonesRevision} {
		record := roleChangeRecord{Plan: plan, Firewall: revision != firewallZonesRevision, FirewallZoneRevision: &revision}
		if err := writeJSONFile(m.roleChangePath(j.ID), record); err != nil {
			t.Fatal(err)
		}
		if _, err := m.readRoleChange(j.ID); !errors.Is(err, ErrStaticWANTransaction) {
			t.Fatalf("invalid role record accepted: %v", err)
		}
	}
	if err := m.resetRoleFirewall(roleChangeRecord{Plan: plan}); err != nil {
		t.Fatal(err)
	}
	if state, err := m.readFirewall(); err != nil || state != nil {
		t.Fatal("enabled a disabled firewall")
	}
}
