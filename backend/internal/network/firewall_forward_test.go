package network

import (
	"strings"
	"testing"
)

func TestForwardRangeValidation(t *testing.T) {
	f := PortForward{Name: " Lab ", Protocol: "tcp+udp", WANPort: 6000, WANEnd: 6002, LANPort: 65533, LANAddress: "192.168.10.177", Sources: []string{"192.0.2.7/24"}}
	rules := FirewallRules{Forwards: []PortForward{f}}
	if ValidateFirewallPolicyRequest(rules) == nil {
		t.Fatal("missing revision")
	}
	rules.Revision = strings.Repeat("a", 64)
	if err := ValidateFirewallPolicyRequest(rules); err != nil {
		t.Fatal(err)
	}
	normalized, err := normalizeFirewallRules(defaultLAN, rules)
	if err != nil || normalized.Forwards[0].Name != "Lab" || normalized.Forwards[0].Sources[0] != "192.0.2.0/24" {
		t.Fatalf("normalization: %+v %v", normalized, err)
	}
	for _, proto := range []string{"tcp", "udp", "tcp+udp"} {
		other := PortForward{Protocol: proto, WANPort: 6002, LANPort: 80, LANAddress: f.LANAddress}
		if _, err := normalizeForwards([]PortForward{f, other}); err == nil {
			t.Fatal("overlap", proto)
		}
		other.WANPort++
		if _, err := normalizeForwards([]PortForward{f, other}); err != nil {
			t.Fatal(err)
		}
	}
	for _, change := range []func(*PortForward){
		func(x *PortForward) { x.WANEnd = 5999 },
		func(x *PortForward) { x.LANPort++ },
		func(x *PortForward) { x.Name = "bad\nname" },
		func(x *PortForward) { x.Sources = []string{"::1"} },
		func(x *PortForward) { x.LANPort = 1; x.WANEnd = 6064 },
	} {
		bad := f
		change(&bad)
		rules.Forwards = []PortForward{bad}
		if ValidateFirewallPolicyRequest(rules) == nil {
			t.Fatalf("API accepted %+v", bad)
		}
		if _, err := normalizeFirewallRules(defaultLAN, rules); err == nil {
			t.Fatalf("agent accepted %+v", bad)
		}
	}
}

func TestHairpinOnlyOnMainLAN(t *testing.T) {
	f := PortForward{Name: "not_in_nft", Protocol: "tcp+udp", WANPort: 65534, WANEnd: 65535, LANPort: 81, LANAddress: "192.168.10.177", Sources: []string{"192.0.2.1/32"}}
	render := func() string {
		return string(renderFirewall(defaultLAN, FirewallRules{Forwards: []PortForward{f}}, firewallIngress{Device: "enp1s0", IPv4: []string{"192.0.2.10"}}, nil, true))
	}
	if strings.Count(render(), "dnat ip to") != 4 {
		t.Fatal("unexpected reflection by default")
	}
	f.Hairpin = true
	text := render()
	for _, match := range []string{
		`iifname "enp2s0" ip saddr 192.168.10.0/24 ip daddr @forward_wan_ipv4 udp dport 65535 dnat ip to 192.168.10.177:82`,
		`iifname "enp2s0" oifname "enp2s0" ip saddr 192.168.10.0/24 ip daddr 192.168.10.0/24 ct status dnat ct original ip daddr @forward_wan_ipv4 counter masquerade`,
		"tcp dport 65534-65535 ip saddr != @sources_forward_tcp_udp_65534",
	} {
		if !strings.Contains(text, match) {
			t.Errorf("missing %s", match)
		}
	}
	if strings.Count(text, "ip saddr != @sources_forward_tcp_udp_65534") != 4 || strings.Count(text, "dnat ip to") != 8 || strings.Contains(text, f.Name) || strings.Contains(text, "dnat ip6") {
		t.Fatal("unexpected DNAT")
	}
	f.Enabled = new(bool)
	if strings.Contains(render(), "dnat ip to") || strings.Contains(render(), "forward_tcp_udp_65534") {
		t.Fatal("disabled forward installed")
	}
}

func TestWANAddressHints(t *testing.T) {
	for ip, want := range map[string]string{"100.64.0.0": "shared_ipv4", "100.127.255.255": "shared_ipv4", "100.128.0.1": "", "10.0.0.1": "private_ipv4", "172.31.0.2": "private_ipv4", "192.168.0.2": "private_ipv4", "2001:db8::1": "", "192.0.2.1": ""} {
		if got := natWarning([]string{ip}); got != want {
			t.Errorf("%s: %s", ip, got)
		}
	}
}
