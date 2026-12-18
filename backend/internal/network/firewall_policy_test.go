package network

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestFirewallPoliciesValidateAndDiagnose(t *testing.T) {
	first := PolicyRule{
		Source: "lan", Destination: "wan", Family: "ipv4", SourceCIDR: "192.0.2.7/24",
		Protocol: "tcp", FirstPort: 100, LastPort: 200, Action: "drop", Enabled: true,
	}
	overlap := first
	overlap.SourceCIDR, overlap.LastPort, overlap.Action = "192.0.2.0/25", 300, "allow"
	shadowed := overlap
	shadowed.LastPort = 150
	disabled := shadowed
	disabled.Enabled = false
	rules, err := normalizeFirewallPolicies(defaultLAN, []PolicyRule{first, overlap, shadowed, disabled})
	if err != nil || rules[0].SourceCIDR != "192.0.2.0/24" {
		t.Fatalf("canonical rules = %#v, %v", rules, err)
	}
	want := []PolicyWarning{{2, 1, "conflict"}, {3, 1, "shadowed"}}
	if got := policyWarnings(rules); !slices.Equal(got, want) {
		t.Fatalf("policyWarnings = %#v, want %#v", got, want)
	}
	for name, change := range map[string]func(*PolicyRule){
		"open management": func(rule *PolicyRule) { rule.Destination = "management" },
		"wan ingress":     func(rule *PolicyRule) { rule.Source, rule.Destination = "wan", "lan" },
		"unknown vlan":    func(rule *PolicyRule) { rule.Destination = "vlan-20" },
		"missing port":    func(rule *PolicyRule) { rule.FirstPort = 0 },
		"bad cidr":        func(rule *PolicyRule) { rule.SourceCIDR = "192.0.2.2/33" },
		"family mismatch": func(rule *PolicyRule) { rule.SourceCIDR = "2001:db8::/32" },
		"unsafe comment":  func(rule *PolicyRule) { rule.Comment = "example\ncomment" },
		"non-unicast mac": func(rule *PolicyRule) { rule.SourceMAC = "01:00:5e:00:00:00" },
	} {
		t.Run(name, func(t *testing.T) {
			rule := first
			change(&rule)
			if _, err := normalizeFirewallPolicies(defaultLAN, []PolicyRule{rule}); err != ErrInvalidFirewallRules {
				t.Fatalf("invalid policy accepted: %v", err)
			}
		})
	}
}

func TestFirewallPoliciesRenderInManagedForwardPath(t *testing.T) {
	rules := FirewallRules{Policy: []PolicyRule{
		{Source: "lan", Destination: "wan", Family: "ipv4", SourceCIDR: "192.0.2.2/32",
			SourceMAC: "02:00:00:00:00:01", Protocol: "tcp", FirstPort: 123, LastPort: 125, Action: "drop", Enabled: true, Comment: "NO_RAW_COMMENT"},
		{Source: "lan", Destination: "wan", Family: "ipv4", Protocol: "any", Action: "allow", Enabled: true},
		{Source: "lan", Destination: "wan", Family: "ipv4", Protocol: "any", Action: "allow"},
		{Source: "lan", Destination: "wan", Family: "ipv6", TargetCIDR: "2001:db8::/64", Protocol: "icmp", Action: "drop", Enabled: true},
	}}
	ipv6 := &RoutedIPv6{LANPrefix: "2001:db8:1::/64"}
	rendered := string(renderFirewall(defaultLAN, rules, firewallIngress{}, ipv6, true))
	for _, expected := range []string{
		"set policy_1_src { type ipv4_addr", "set policy_1_ports { type inet_service",
		"ether saddr 02:00:00:00:00:01 tcp dport @policy_1_ports", "counter name policy_1 drop",
		"counter name policy_2 accept", "ct status dnat return", "jump zone_policy",
		"ip6 daddr @policy_4_dst meta l4proto ipv6-icmp",
	} {
		if !strings.Contains(rendered, expected) {
			t.Errorf("missing %q", expected)
		}
	}
	if strings.Contains(rendered, "policy_3") || strings.Contains(rendered, "NO_RAW_COMMENT") ||
		strings.Index(rendered, "counter name policy_1 drop") > strings.Index(rendered, "counter name policy_2 accept") {
		t.Fatal("disabled rule, comment or unexpected rule order")
	}
	guard := strings.Index(rendered, "ip daddr "+netip.MustParsePrefix(defaultLAN.Address).Masked().String()+" counter drop")
	if guard < 0 || guard > strings.Index(rendered, "jump zone_policy") {
		t.Fatal("local LAN destination needs a WAN guard before the policy jump")
	}
	if legacy := string(renderFirewall(defaultLAN, rules, firewallIngress{}, ipv6, false)); strings.Contains(legacy, "zone_policy") {
		t.Fatal("zone policy installed into legacy firewall")
	}
}
