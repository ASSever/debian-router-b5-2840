package network

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

func testLANVLAN() LANConfig {
	lan := defaultLAN
	lan.Bridge = &LANBridge{
		Members: []string{roles.LegacyLAN, "enp3s0"},
		VLAN: &LANVLANPlan{
			Segments: []LANVLANSegment{
				{VID: 20, Role: "iot", Address: "198.18.20.1/24", PoolStart: "198.18.20.100", PoolEnd: "198.18.20.199"},
				{VID: 10, Role: "guest", Address: "198.18.10.1/24", PoolStart: "198.18.10.100", PoolEnd: "198.18.10.199"},
			},
			Ports: []LANVLANPort{
				{Name: roles.LegacyLAN, PVID: 1, Tagged: []int{20, 10}},
				{Name: "enp3s0", PVID: 20},
			},
		},
	}
	return lan
}

func TestLANVLANRejectsConflicts(t *testing.T) {
	tests := []struct {
		name string
		edit func(*LANVLANPlan)
		want error
	}{
		{"duplicate VLAN", func(v *LANVLANPlan) { v.Segments[0].VID = 10 }, ErrLANVLAN},
		{"multiple memberships for PVID", func(v *LANVLANPlan) { v.Ports[1].Tagged = []int{20} }, ErrLANVLAN},
		{"management trunk", func(v *LANVLANPlan) { v.Ports[0].Name = "wlp3s0" }, ErrLANVLAN},
		{"all ports tagged only", func(v *LANVLANPlan) { v.Ports[0].PVID = 0 }, ErrLANVLAN},
		{"unassigned VLAN", func(v *LANVLANPlan) { v.Ports[0].Tagged = []int{20} }, ErrLANVLAN},
		{"overlap with legacy", func(v *LANVLANPlan) {
			v.Segments[0].Address, v.Segments[0].PoolStart, v.Segments[0].PoolEnd = "192.168.10.5/24", "192.168.10.100", "192.168.10.199"
		}, ErrLANSegmentOverlap},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lan := testLANVLAN()
			tt.edit(lan.Bridge.VLAN)
			if got := ValidateLAN(lan); !errors.Is(got, tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestLANVLANOwnsExplicitMembershipAndWANPolicy(t *testing.T) {
	lan, err := NormalizeLAN(testLANVLAN())
	if err != nil {
		t.Fatal(err)
	}
	profile := renderLANNetwork(lan)
	recovered, err := ParseManagedLAN(profile)
	if err != nil || recovered == nil || !bytes.Equal(profile, renderLANNetwork(*recovered)) {
		t.Fatalf("managed profile failed round trip: %v", err)
	}
	files := bridgeFiles(lan.Bridge)
	access := string(files["19-router-lan-member-enp3s0.network"])
	if !strings.Contains(access, "VLAN=20\nPVID=20\nEgressUntagged=20") || strings.Contains(access, "VLAN=10") {
		t.Fatalf("access port accepted another VID:\n%s", access)
	}
	rules := string(renderFirewall(lan, FirewallRules{}, firewallIngress{}, nil, true))
	for _, rule := range []string{
		"iifname @vlan_devices ip daddr @vlan_protected counter drop",
		`iifname "router-lan.10" oifname @wan_devices ip saddr 198.18.10.0/24 counter masquerade`,
		"oifname @vlan_devices counter drop",
	} {
		if !strings.Contains(rules, rule) {
			t.Errorf("missing %s", rule)
		}
	}
}

func TestTaggedOnlyDropsAccessPVIDAndRecognizesLegacyMember(t *testing.T) {
	lan := testLANVLAN()
	p := &lan.Bridge.VLAN.Ports[1]
	p.Tagged = []int{20}
	p.PVID = 0
	lan, err := NormalizeLAN(lan)
	if err != nil {
		t.Fatal(err)
	}
	const name = "19-router-lan-member-enp3s0.network"
	want := bridgeFiles(lan.Bridge)[name]
	if !bytes.HasSuffix(want, []byte("[BridgeVLAN]\nVLAN=20\nPVID=no\n")) || bytes.Contains(want, []byte("EgressUntagged=")) {
		t.Fatalf("unexpected tagged-only member: %s", want)
	}
	legacy := bytes.TrimSuffix(want, []byte("PVID=no\n"))
	files := profileFixture(lan, nil)
	foreign := bytes.ReplaceAll(legacy, []byte("VLAN=20\n"), []byte("VLAN=10\n"))
	for _, item := range []struct {
		raw   []byte
		valid bool
	}{
		{want, true}, {legacy, true}, {foreign, false}, {bytes.TrimSuffix(legacy, []byte("\n")), false},
		{append(bytes.Clone(legacy), []byte("PVID=20\n")...), false},
		{append(bytes.Clone(want), []byte("# extra\n")...), false},
	} {
		files[ProfileDirectory+name] = item.raw
		for _, live := range []bool{false, true} {
			if (ValidateProfileSet(files, live) == nil) != item.valid {
				t.Fatalf("profile membership with live=%t: %q", live, item.raw)
			}
		}
	}
	dir := t.TempDir()
	m := StaticWANManager{configPath: filepath.Join(dir, wanBase)}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, legacy, 0644); err != nil {
		t.Fatal(err)
	}
	if err := m.writeBridgeFiles(lan.Bridge, lan.Bridge); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("upgrade %q, %v", got, err)
	}
	if err := os.WriteFile(path, foreign, 0644); err != nil {
		t.Fatal(err)
	}
	if err := m.writeBridgeFiles(lan.Bridge, nil); !errors.Is(err, ErrLANBridgeConflict) {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, foreign) {
		t.Fatal("foreign member lost")
	}
}
