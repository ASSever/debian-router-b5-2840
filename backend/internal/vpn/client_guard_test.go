package vpn

import (
	"net/netip"
	"strings"
	"testing"
)

func TestStrictGuardOwnership(t *testing.T) {
	_, s, _ := clientFixture(t)
	s.IPv6 = netip.MustParseAddr("2001:db8:64:1::100")
	g := clientGuard{nonce: strings.Repeat("a", 32)}
	rules := s.guardRules("lan0", g, "")
	got, err := s.inspectGuard("lan0", rules)
	if err != nil || got != g || !got.present() {
		t.Fatal("owner not recognized")
	}
	for _, bad := range []string{
		strings.Replace(rules, "priority -20", "priority 10", 1),
		strings.Replace(rules, "counter drop", "counter accept", 1),
		strings.Replace(rules, s.MAC, "02:00:00:00:01:03", 1),
		strings.Replace(rules, "jump inbound", "return", 1),
		strings.Replace(rules, "owner_", "foreign_", 1),
		strings.Replace(rules, "owner_", "owner_0", 1),
		rules + " chain other { }",
	} {
		if _, err := s.inspectGuard("lan0", bad); err == nil {
			t.Fatal("accepted altered guard")
		}
	}
	if _, err := s.inspectGuard("lan1", rules); err == nil {
		t.Fatal("wrong role")
	}
	if (clientGuard{}).present() || (clientGuard{}).deleteRules() != "" {
		t.Fatal("empty owner authorizes deletion")
	}
	if !strings.HasPrefix(g.deleteRules(), "delete chain inet "+guardTable+" "+g.owner()+"\n") {
		t.Fatal("missing transaction precondition")
	}
	g.legacy = true
	old := s.guardRules("lan0", g, "")
	if _, err := s.inspectGuard("lan0", old); err == nil {
		t.Fatal("old guard must migrate before use")
	}
	if got, err := s.inspectGuardLayout("lan0", old, true); err != nil || got != g {
		t.Fatal("legacy guard not recognized")
	}
	if _, err := s.inspectGuardLayout("lan0", strings.Replace(old, "counter drop", "counter accept", 1), true); err == nil {
		t.Fatal("migrated altered guard")
	}
	s.Mode = "fallback"
	if _, err := s.inspectGuard("lan0", rules); err == nil {
		t.Fatal("unauthorized policy")
	}
}

func TestStrictGuardScope(t *testing.T) {
	_, sel, _ := clientFixture(t)
	g := clientGuard{nonce: strings.Repeat("b", 32)}
	deny := sel.guardRules("lan0", g, "")
	for _, want := range []string{"hook forward priority -20", "hook input priority -20", `icmp type 8 fib saddr oifname != "lan0" counter drop`, `icmpv6 type 128 fib saddr oifname != "lan0" counter drop`, `oifname != "lan0" ip daddr ` + sel.IPv4.String() + " counter drop", "ether saddr " + sel.MAC + " jump outbound", "ip saddr " + sel.IPv4.String() + " jump outbound", "ip daddr " + sel.IPv4.String() + " jump inbound", "udp sport 68 udp dport 67 return", "icmpv6 type { 128, 133, 135, 136 } return"} {
		if !strings.Contains(deny, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, bad := range []string{"ct state", "hook output", "oifname \"b5wgc\"", "iifname \"b5wgc\"", "invalid IP"} {
		if strings.Contains(deny, bad) {
			t.Errorf("unexpected bypass or address %q", bad)
		}
	}
	g.index = 48
	allow := sel.guardRules("lan0", g, "48")
	if !strings.Contains(allow, `oif 48 oifname "b5wgc" meta oifkind "wireguard" return`) ||
		!strings.Contains(allow, `iif 48 iifname "b5wgc" meta iifkind "wireguard" return`) || strings.Contains(deny, "oif 48") {
		t.Fatal("wrong exception")
	}
}
