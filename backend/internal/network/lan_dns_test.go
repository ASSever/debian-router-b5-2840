package network

import (
	"github.com/ASSever/debian-router-b5-2840/backend/internal/resolver"
	"strings"
	"testing"
)

func TestLANDNSValidationAndRendering(t *testing.T) {
	config, err := normalizeLANDNS(LANDNSConfig{
		Primary: "192.0.2.53", Backup: "2001:db8::53", RouterOnly: true,
		Records: []DNSRecord{{Name: "Nas.Home.Arpa.", Address: "192.168.10.20"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	rendered := string(appendLANDNS(nil, config, nil))
	for _, want := range []string{"no-resolv\nstrict-order\n", "server=192.0.2.53\nserver=2001:db8::53\n", "host-record=nas.home.arpa,192.168.10.20\n"} {
		if !strings.Contains(rendered, want) {
			t.Errorf("missing %q in %q", want, rendered)
		}
	}
	for _, invalid := range []LANDNSConfig{
		{Backup: "192.0.2.53"}, {Primary: "127.0.0.1"},
		{Primary: "192.0.2.53", Backup: "192.0.2.53"},
		{Records: []DNSRecord{{Name: LANHostname, Address: "192.0.2.2"}}},
		{Records: []DNSRecord{{Name: "test.home.arpa\nserver=192.0.2.1", Address: "192.0.2.2"}}},
	} {
		if _, err := normalizeLANDNS(invalid); err == nil {
			t.Errorf("accepted %+v", invalid)
		}
	}
}

func TestSystemDNSRetryLeavesExplicitPoliciesAlone(t *testing.T) {
	const retry = "fast-dns-retry=750,2000\n"
	local := LANDNSConfig{RouterOnly: true, Records: []DNSRecord{{Name: "nas.home.arpa", Address: "192.0.2.2"}}}
	if got := string(appendLANDNS(nil, local, nil)); got != retry+"host-record=nas.home.arpa,192.0.2.2\n" {
		t.Fatalf("unexpected system DNS configuration %q", got)
	}
	for _, tail := range []string{"no-resolv\n", "no-resolv\nserver=192.0.2.53@ppp0\n"} {
		want := wanForwarderMarker + tail
		if got := string(appendLANDNS(nil, LANDNSConfig{}, []byte(want))); got != want {
			t.Fatalf("changed WAN policy %q", got)
		}
	}
	explicit := LANDNSConfig{Primary: "192.0.2.53"}
	if got := string(appendLANDNS(nil, explicit, nil)); got != "no-resolv\nstrict-order\nfast-dns-retry=500,4000\nserver=192.0.2.53\n" {
		t.Fatalf("changed explicit retry %q", got)
	}
	explicit.Resolver = &resolver.Profile{Transport: "udp", Fallback: "closed"}
	got := string(appendLANDNS(nil, explicit, nil))
	if strings.Contains(got, "fast-dns-retry") || !strings.Contains(got, "no-resolv\n") || !strings.HasSuffix(got, "server=127.0.0.1#15353\n") {
		t.Fatalf("changed worker policy %q", got)
	}
}

func TestDNSFirewallOnlyBlocksRoutedLANPort53(t *testing.T) {
	locked := string(renderLANFirewall(defaultLAN, true))
	open := string(renderLANFirewall(defaultLAN, false))
	if !strings.Contains(locked, `iifname "enp2s0" meta l4proto { tcp, udp } th dport 53 counter drop`) ||
		strings.Contains(open, "hook forward") {
		t.Fatal("unexpected forward policy")
	}
}

func TestDNSSECLoopbackProbe(t *testing.T) {
	if strings.Contains(string(renderLANAccess(defaultLAN, LANDNSConfig{})), `iifname "lo"`) {
		t.Fatal("probe active by default")
	}
	active := string(renderLANAccess(defaultLAN, LANDNSConfig{Resolver: &resolver.Profile{DNSSEC: true}}))
	if strings.Count(active, `iifname "lo"`) != 1 || !strings.Contains(active, `iifname "lo" ip saddr 192.168.10.1 ip daddr 192.168.10.1 tcp dport 53 counter accept`) {
		t.Fatal(active)
	}
}
