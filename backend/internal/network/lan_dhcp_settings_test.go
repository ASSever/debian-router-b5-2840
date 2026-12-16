package network

import (
	"bytes"
	"strings"
	"testing"
)

func TestLANDHCPSettings(t *testing.T) {
	active := true
	settings := LANDHCPSettings{
		Enabled: &active, LeaseSeconds: 900, Gateway: "192.168.10.2",
		DNS: []string{"192.168.10.1", "192.168.10.3"}, Domain: "lab.example",
		NTP: []string{"192.168.10.4"},
	}
	config := defaultLAN
	for name, edit := range map[string]func(*LANDHCPSettings){
		"missing state": func(s *LANDHCPSettings) { s.Enabled = nil },
		"short lease":   func(s *LANDHCPSettings) { s.LeaseSeconds = 119 },
		"long lease":    func(s *LANDHCPSettings) { s.LeaseSeconds = 604801 },
		"pool gateway":  func(s *LANDHCPSettings) { s.Gateway = "192.168.10.100" },
		"wrong network": func(s *LANDHCPSettings) { s.Gateway = "192.168.11.2" },
		"broadcast DNS": func(s *LANDHCPSettings) { s.DNS = []string{"255.255.255.255"} },
		"duplicate DNS": func(s *LANDHCPSettings) { s.DNS = []string{"192.168.10.1", "192.168.10.1"} },
		"IPv6 NTP":      func(s *LANDHCPSettings) { s.NTP = []string{"2001:db8::1"} },
		"injection":     func(s *LANDHCPSettings) { s.Domain = "lab.example\ndhcp-option=6,192.0.2.1" },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := settings
			edit(&invalid)
			candidate := defaultLAN
			candidate.DHCP = &invalid
			if err := ValidateLAN(candidate); err != errInvalidLANDHCP {
				t.Fatalf("invalid DHCP settings returned %v", err)
			}
		})
	}
	config.DHCP = &settings
	rendered := renderLANNetwork(config)
	got, err := ParseManagedLAN(rendered)
	if err != nil || got == nil || !bytes.Equal(renderLANNetwork(*got), rendered) {
		t.Fatalf("DHCP settings round trip = %+v, %v", got, err)
	}
	dhcp := string(appendLANDHCP(nil, config, "enp2s0", "192.168.10.1", "/run/hosts"))
	for _, line := range []string{
		"dhcp-range=192.168.10.100,192.168.10.200,900s\n",
		"dhcp-option=option:router,192.168.10.2\n",
		"dhcp-option=option:dns-server,192.168.10.1,192.168.10.3\n",
		"dhcp-option=option:domain-name,lab.example\n",
		"dhcp-option=option:ntp-server,192.168.10.4\n",
	} {
		if !strings.Contains(dhcp, line) {
			t.Errorf("missing %q in %s", line, dhcp)
		}
	}
	active = false
	if got := string(appendLANDHCP(nil, config, "enp2s0", "192.168.10.1", "/run/hosts")); got != "no-dhcp-interface=enp2s0\n" {
		t.Errorf("disabled DHCP config = %q", got)
	}
	legacy := appendLANDHCP(nil, defaultLAN, "enp2s0", "192.168.10.1", "/run/hosts")
	active = true
	config.DHCP = &LANDHCPSettings{Enabled: &active, LeaseSeconds: lanDefaultLeaseSeconds}
	if got := appendLANDHCP(nil, config, "enp2s0", "192.168.10.1", "/run/hosts"); !bytes.Equal(got, legacy) || !bytes.Contains(got, []byte(",12h\n")) {
		t.Errorf("legacy DHCP defaults changed: %s", got)
	}
}
