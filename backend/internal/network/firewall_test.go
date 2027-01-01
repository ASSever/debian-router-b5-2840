package network

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFirewallSelectsUsableWANInsteadOfWiFiDefault(t *testing.T) {
	routes := []firewallRoute{
		{Destination: "default", Device: "wlp3s0", Gateway: "192.168.1.1", Metric: 3004},
		{Destination: "default", Device: "enp1s0", Gateway: "192.168.1.1", Metric: 5000},
		{Destination: "default", Device: "ppp0", Flags: []string{"linkdown"}},
	}
	if got := selectWANRoute(routes); got.Device != "enp1s0" {
		t.Fatalf("selected %#v", got)
	}
	routes[2].Flags = nil
	if got := selectWANRoute(routes); got.Device != "ppp0" {
		t.Fatalf("selected %#v", got)
	}
}

func TestFirewallChecksRuleSelectorAndTable(t *testing.T) {
	manager := &StaticWANManager{run: func(context.Context, string, ...string) (string, error) {
		return `[{"priority":24224,"src":"all","iif":"enp2s0","table":"24224"},{"priority":24224,"src":"all","iif":"wlp3s0","table":"main"}]`, nil
	}}
	own, foreign, err := manager.policyRuleStatus(context.Background())
	if err != nil || !own || !foreign {
		t.Fatalf("rule state %t %t %v", own, foreign, err)
	}
}

func TestFirewallTracksOnlySelectedWANLinkRoutes(t *testing.T) {
	var mutations []string
	manager := &StaticWANManager{run: func(_ context.Context, path string, arguments ...string) (string, error) {
		if path == "/usr/sbin/ip" {
			if got := strings.Join(arguments, " "); got != "-4 -json route show table main dev enp1s0 scope link" {
				t.Fatalf("unexpected link route query: %s", got)
			}
			return `[{"dst":"198.51.100.0/24"},{"dst":"192.0.2.50"},{"dst":"203.0.113.0/24","flags":["linkdown"]}]`, nil
		}
		for index, arg := range arguments {
			if arg == "--" {
				mutations = append(mutations, strings.Join(arguments[index+1:], " "))
				break
			}
		}
		return "", nil
	}}
	previous := []firewallRoute{
		{Device: "enp1s0", Metric: wanLinkMetric, Destination: "192.0.2.50"},
		{Device: "ppp0", Metric: wanLinkMetric, Destination: "203.0.113.98"},
	}
	if err := manager.syncPolicyWANLinks(context.Background(), "enp1s0", previous); err != nil {
		t.Fatal(err)
	}
	want := "/usr/sbin/ip -4 route del 203.0.113.98/32 dev ppp0 table 24224 metric 11\n" +
		"/usr/sbin/ip -4 route replace 198.51.100.0/24 dev enp1s0 scope link table 24224 metric 11"
	if got := strings.Join(mutations, "\n"); got != want {
		t.Errorf("WAN link route changes:\n%s", got)
	}
}

func TestFirewallScopesNATAndWANInput(t *testing.T) {
	rules := string(renderFirewall(defaultLAN, FirewallRules{}, firewallIngress{}, nil, false))
	for _, want := range []string{
		"destroy table inet debian_router_edge",
		`iifname "enp2s0" oifname @wan_devices ip saddr 192.168.10.0/24 counter masquerade`,
		"iifname @wan_devices tcp dport { 22, 80, 443, 8080, 8081, 8443 } counter drop",
		"ct state established,related counter accept",
		"udp sport 67 udp dport 68 accept",
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(rules, "flush ruleset") || strings.Contains(rules, "wlp3s0") {
		t.Fatal("unexpected global or Wi-Fi rule")
	}
}

func TestFirewallZonesProtectManagedPathsWithoutGlobalIPv6Deny(t *testing.T) {
	lan := defaultLAN
	lan.Bridge = &LANBridge{Members: []string{"enp2s0", "enp3s0"}}
	ipv6 := &RoutedIPv6{LANPrefix: "2001:db8:20::/64"}
	legacy := string(renderFirewall(lan, FirewallRules{}, firewallIngress{}, ipv6, false))
	zoned := string(renderFirewall(lan, FirewallRules{}, firewallIngress{}, ipv6, true))
	for _, want := range []string{
		`elements = { "br-router-lan", "wlp3s0", "lo" }`,
		"iifname != @zoned_ingress ip daddr 192.168.10.1 counter drop",
		"iifname != @zoned_ingress ip6 daddr 2001:db8:20::/64 counter drop",
		`oifname "br-router-lan" counter drop`,
		"iifname @wan_devices counter drop",
		"udp sport 547 udp dport 546 accept",
		"meta l4proto ipv6-icmp accept",
		`iifname "wlp3s0" counter drop`,
		`oifname "wlp3s0" counter drop`,
	} {
		if !strings.Contains(zoned, want) {
			t.Errorf("missing %q", want)
		}
	}
	globalDrop := "\n  meta nfproto ipv6 counter drop"
	if !strings.Contains(legacy, globalDrop) || strings.Contains(zoned, globalDrop) || strings.Contains(legacy, "zoned_ingress") {
		t.Fatal("legacy IPv6 drop must be preserved only in the legacy policy")
	}
}

func TestFirewallValidatesForwardDestinationsAndSources(t *testing.T) {
	forward := PortForward{Protocol: "tcp", WANPort: 18025, LANAddress: "192.168.10.177", LANPort: 18250}
	normalized, err := normalizeFirewallRules(defaultLAN, FirewallRules{
		Forwards: []PortForward{forward},
		Allow:    []string{"192.0.2.4", "192.0.2.29/24"},
	})
	if err != nil || strings.Join(normalized.Allow, ",") != "192.0.2.4/32,192.0.2.0/24" {
		t.Fatalf("normalizeFirewallRules() = %+v, %v", normalized, err)
	}
	invalid := []FirewallRules{
		{Forwards: []PortForward{forward, forward}},
		{Forwards: []PortForward{{Protocol: "udp", WANPort: 18025, LANAddress: "192.168.10.1", LANPort: 18250}}},
		{Forwards: []PortForward{{Protocol: "udp", WANPort: 18025, LANAddress: "192.168.1.77", LANPort: 18250}}},
		{Allow: []string{"192.0.2.4", "192.0.2.4/32"}},
		{Block: []string{"2001:db8::/32"}},
	}
	for _, rules := range invalid {
		if _, err := normalizeFirewallRules(defaultLAN, rules); err != ErrInvalidFirewallRules {
			t.Errorf("accepted invalid rules %+v: %v", rules, err)
		}
	}
}

func TestFirewallForwardVerdictsPrecedeGenericWANAcceptance(t *testing.T) {
	rules := FirewallRules{
		Forwards: []PortForward{{Protocol: "udp", WANPort: 18026, LANAddress: "192.168.10.177", LANPort: 18251}},
		Allow:    []string{"192.0.2.0/24"},
		Block:    []string{"192.0.2.9/32"},
	}
	content := string(renderFirewall(defaultLAN, rules, firewallIngress{Device: "enp1s0", IPv4: []string{"192.0.2.104"}}, nil, false))
	offset := -1
	for _, rule := range []string{
		"elements = { 192.0.2.104 }",
		"ip saddr @forward_block counter name source_blocked drop",
		"ip saddr != @forward_allow counter name source_not_allowed drop",
		"ip saddr @forward_allow counter name source_allowed",
		`iifname "enp1s0" ip daddr @forward_wan_ipv4 udp dport 18026 dnat ip to 192.168.10.177:18251`,
		"ct original proto-dst 18026 counter name forward_udp_18026 accept",
		"ct status dnat counter drop",
		"ct state established,related counter accept",
	} {
		position := strings.Index(content[offset+1:], rule)
		if position < 0 {
			t.Fatalf("missing or out-of-order rule %q", rule)
		}
		offset += position + 1
	}
	offline := string(renderFirewall(defaultLAN, rules, firewallIngress{}, nil, false))
	if strings.Contains(offline, "dnat ip to") || !strings.Contains(offline, "ct status dnat counter drop") {
		t.Fatal("WAN disappearance did not disable DNAT")
	}
}

func TestPendingFirewallRepairsMissingPolicyRuleOnlyForActivation(t *testing.T) {
	now := time.Now()
	deadline := now.Add(time.Minute)
	record := staticWANRecord{FirewallExpiry: &deadline}
	interrupted := errors.New("stop at rule add")
	m := &StaticWANManager{statePath: filepath.Join(t.TempDir(), "transactions"), now: func() time.Time { return now }}
	var rule, mutation string
	m.run = func(_ context.Context, path string, args ...string) (string, error) {
		cmd := strings.Join(args, " ")
		if path == "/usr/bin/systemd-run" {
			_, cmd, _ = strings.Cut(cmd, " -- ")
			switch cmd {
			case "/usr/sbin/nft list set inet debian_router_edge zoned_ingress":
				return "", nil
			case "/usr/sbin/ip -4 rule add priority 24224 iif enp2s0 lookup 24224":
				mutation = cmd
				return "", interrupted
			}
		} else if path == "/usr/sbin/ip" {
			switch cmd {
			case "-4 -json route show default":
				return `[{"dst":"default","dev":"enp1s0","gateway":"192.0.2.1"}]`, nil
			case "-4 -json route show table all":
				return `[{"table":24224,"dst":"default","dev":"enp1s0","gateway":"192.0.2.1","metric":10},{"table":24224,"dst":"default","type":"unreachable","metric":32767}]`, nil
			case "-4 -json route show table main dev enp1s0 scope link":
				return "[]", nil
			case "-4 -json rule show":
				return rule, nil
			}
		}
		t.Fatalf("unexpected command %s %s", path, cmd)
		return "", nil
	}
	ctx := context.Background()
	if err := m.refreshFirewallActivation(ctx, record); !errors.Is(err, ErrFirewallUnavailable) {
		t.Fatalf("missing state: %v", err)
	}
	if err := writeJSONFile(m.firewallPath(), &firewallState{Boot: "test", Interfaces: map[string]forwardingSnapshot{}, ZoneRevision: firewallZonesRevision}); err != nil {
		t.Fatal(err)
	}
	migration := record
	migration.FirewallZones = true
	if err := m.refreshFirewallActivation(ctx, migration); err != nil {
		t.Fatalf("migration: %v", err)
	}
	rule = `[{"priority":24224,"src":"all","iif":"wlp3s0","table":"main"}]`
	if err := m.refreshFirewallActivation(ctx, record); err == nil || mutation != "" {
		t.Fatalf("foreign priority: %v %s", err, mutation)
	}
	rule = "[]"
	if err := m.refreshFirewallActivation(ctx, record); !errors.Is(err, interrupted) || mutation == "" {
		t.Fatalf("missing rule: %v %s", err, mutation)
	}
	mutation = ""
	now = deadline
	if err := m.refreshFirewallActivation(ctx, record); !errors.Is(err, ErrStaticWANTransaction) || mutation != "" {
		t.Fatalf("expired: %v %s", err, mutation)
	}
}
