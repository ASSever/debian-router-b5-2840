package network

import (
	"bytes"
	"strings"
	"testing"
)

func TestIPv6SubnetPlan(t *testing.T) {
	var p subnetPlan
	if err := p.allocate([]LANVLANSegment{{VID: 20}, {VID: 4094}}, true); err != nil {
		t.Fatal(err)
	}
	local := p.Local
	if !strings.HasPrefix(local, "fd") || p.IDs[20] != 1 || p.IDs[4094] != 2 {
		t.Fatal(p)
	}
	if err := p.allocate([]LANVLANSegment{{VID: 10}, {VID: 20}, {VID: 4094}}, false); err != nil || p.Local != local || p.IDs[20] != 1 || p.IDs[10] != 3 || p.IDs[4094] != 2 {
		t.Fatal(p, err)
	}
	for _, test := range []struct {
		pool string
		id   int
		want string
	}{
		{"2001:db8:40:ab00::/56", 1, "2001:db8:40:ab01::/64"},
		{"2001:db8:40:ab00::/56", 255, "2001:db8:40:abff::/64"},
		{"2001:db8:40:ab00::/56", 256, ""},
		{"2001:db8:40:f0::/63", 1, "2001:db8:40:f1::/64"},
		{"2001:db8:40::/64", 1, ""},
		{"2001:db8:40::/65", 0, ""},
		{"192.0.2.0/24", 0, ""},
	} {
		if got := segmentPrefix(test.pool, test.id); got != test.want {
			t.Fatal(test, got)
		}
	}
	p.Local = "2001:db8::/48"
	if p.allocate(nil, true) == nil {
		t.Fatal("non-local prefix")
	}
}

func TestIPv6SegmentAnnouncements(t *testing.T) {
	p := subnetPlan{IDs: map[int]int{20: 2, 10: 1}, Local: "fd01:2:3::/48"}
	state := ipv6Runtime{DefaultRoute: true}
	large := &IPv6Lease{Prefix: "2001:db8::/56"}
	small := &IPv6Lease{Prefix: "2001:db8:1::/64"}
	if !state.updateSegments(p, large, true, 1) || state.updateSegments(p, large, true, 2) {
		t.Fatal("unstable allocation")
	}
	if len(state.Segments) != 3 || state.Segments[1].Prefix != "2001:db8:0:1::/64" || state.Segments[2].Local != "fd01:2:3:2::/64" {
		t.Fatal(state)
	}
	profile := segmentProfile(&state, state.Segments[2], false)
	for _, line := range []string{"SubnetId=2", "DNS=_link_local", "DNSLifetimeSec=1800", "RouterLifetimeSec=180", "Address=fd01:2:3:2::1/64"} {
		if !bytes.Contains(profile, []byte(line)) {
			t.Fatal(line, string(profile))
		}
	}
	state.updateSegments(p, small, true, 3)
	if state.Segments[0].Prefix != small.Prefix || state.Segments[1].Prefix != "" || state.Segments[2].Prefix != "" {
		t.Fatal(state)
	}
	profile = segmentProfile(&state, state.Segments[1], false)
	if bytes.Contains(profile, []byte("DHCPPrefixDelegation=yes")) || !bytes.Contains(profile, []byte("RouterLifetimeSec=0")) || !bytes.Contains(profile, []byte("Prefix=2001:db8:0:1::/64\nPreferredLifetimeSec=0")) {
		t.Fatal(string(profile))
	}
	state.updateSegments(p, nil, false, 34)
	if state.Segments[1].Old != "" || state.Segments[1].OldLocal != "fd01:2:3:1::/64" {
		t.Fatal(state)
	}
}

func TestRoutingULA(t *testing.T) {
	c := RoutingConfig{IPv6ULA: true, Revision: strings.Repeat("a", 64)}
	if _, err := normalizeRouting(defaultLAN, c); c.ValidRequest() || err == nil {
		t.Fatal("ULA without PD mode")
	}
	c.IPv6Auto = true
	normalized, err := normalizeRouting(defaultLAN, c)
	if err != nil || !c.ValidRequest() || !normalized.IPv6ULA {
		t.Fatal(normalized, err)
	}
	rev := c.revision()
	c.IPv6ULA = false
	if c.revision() == rev {
		t.Fatal("unchanged revision")
	}
}
func TestIPv6SegmentFirewall(t *testing.T) {
	lan := defaultLAN
	lan.Bridge = &LANBridge{Members: []string{"enp2s0", "enp3s0"}, VLAN: &LANVLANPlan{Segments: []LANVLANSegment{{VID: 10, Address: "198.18.10.1/24"}, {VID: 20, Address: "198.18.20.1/24"}}}}
	c := &RoutedIPv6{LANPrefix: "2001:db8::/64", segments: []IPv6SegmentStatus{
		{Device: "br-router-lan", Ready: true, Prefix: "2001:db8::/64"},
		{Device: "router-lan.10", Ready: true, Prefix: "2001:db8:0:1::/64"},
		{Device: "router-lan.20", Prefix: "2001:db8:0:2::/64"},
	}}
	rules := string(renderFirewall(lan, FirewallRules{}, firewallIngress{AutoIPv6: true}, c, true))
	chain := strings.Index(rules, "chain forward {")
	guard := strings.Index(rules, "ip6 saddr fc00::/7 counter drop")
	allow := strings.Index(rules, "ip6 saddr 2001:db8:0:1::/64 ct state")
	if chain < 0 || guard < chain || allow < guard || strings.Contains(rules, "ip6 saddr 2001:db8:0:2::/64") || !strings.Contains(rules, "ip6 daddr 2001:db8:0:2::/64 counter drop") {
		t.Fatal(rules)
	}
	for _, line := range strings.Split(rules, "\n") {
		if strings.Contains(line, "masquerade") && !strings.Contains(line, "ip saddr") {
			t.Fatal(line)
		}
	}
}
