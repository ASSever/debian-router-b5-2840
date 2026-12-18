package network

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestBackupWANEligibility(t *testing.T) {
	b := BackupWAN{"enp9s0", "port-" + strings.Repeat("a", 32), "192.0.2.2/24", "192.0.2.1"}
	c := RoutingConfig{Backup: &b}
	if c.ValidRequest() {
		t.Fatal("missing revision")
	}
	c.Revision = strings.Repeat("a", 64)
	if !c.ValidRequest() {
		t.Fatal(c)
	}
	link := Interface{Name: b.Device, Hardware: &InterfaceHardware{Kind: "ethernet", Presence: "present", PhysicalWAN: true, Driver: "r8152", DeviceID: b.DeviceID}}
	if !sparePort(link) {
		t.Fatal("USB Ethernet")
	}
	link.Hardware.Driver = "qmi_wwan"
	if sparePort(link) {
		t.Fatal("modem")
	}
	for _, dev := range []string{"lo", "wlp3s0", "enp1s0", "enp2s0", "ppp0", "all", "default", "../bad", "vlan.10"} {
		if backupDevice(dev) {
			t.Fatal(dev)
		}
	}
	for _, change := range []func(*BackupWAN){
		func(b *BackupWAN) { b.Gateway = "192.0.2.2" },
		func(b *BackupWAN) { b.Address = "192.0.2.0/24" },
		func(b *BackupWAN) { b.Gateway = "192.0.2.255" },
		func(b *BackupWAN) { b.Gateway = "198.51.100.1" },
		func(b *BackupWAN) { b.DeviceID = "port-" + strings.Repeat("x", 32) },
	} {
		bad := b
		change(&bad)
		c.Backup = &bad
		if c.ValidRequest() {
			t.Fatal(bad)
		}
	}
	c.Backup = &b
	c.IPv6Auto = true
	if c.ValidRequest() {
		t.Fatal("mixed mode")
	}
	rules := string(renderFirewall(defaultLAN, FirewallRules{}, firewallIngress{Backup: b.Device}, nil, true))
	if !strings.Contains(rules, "\"enp9s0\"") || !strings.Contains(rules, "iifname @wan_devices counter drop") || !strings.Contains(rules, "counter masquerade") {
		t.Fatal(rules)
	}
}

func TestBackupWANConsecutiveChecks(t *testing.T) {
	s := nextBackup(BackupStatus{}, "ok", "ok")
	if s.Active != "primary" {
		t.Fatal(s)
	}
	for _, reason := range []string{"link", "dhcp", "dns"} {
		s = nextBackup(s, reason, "ok")
		if s.Active != "backup" || s.Recovery != 0 {
			t.Fatal(s)
		}
		for i := 1; i <= 2; i++ {
			s = nextBackup(s, "ok", "ok")
			if s.Active != "backup" || s.Recovery != i {
				t.Fatal(s)
			}
		}
	}
	s = nextBackup(s, "ok", "ok")
	if s.Active != "primary" || s.Recovery != 3 {
		t.Fatal(s)
	}
	if s = nextBackup(s, "link", "dns"); s.Active != "offline" || s.Recovery != 0 {
		t.Fatal(s)
	}
}

func TestBackupWANDNSWithoutPrimary(t *testing.T) {
	m := &StaticWANManager{statePath: filepath.Join(t.TempDir(), "wan-static")}
	b := BackupWAN{"enp9s0", "port-" + strings.Repeat("a", 32), "192.0.2.2/24", "192.0.2.1"}
	if err := writeJSONFile(m.routingPath(), RoutingConfig{Backup: &b}); err != nil {
		t.Fatal(err)
	}
	input, err := m.clientDNSInput(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := string(m.clientForwarders(input, LANDNSConfig{})); got != wanForwarderMarker+"no-resolv\n" {
		t.Fatal(got)
	}
}
