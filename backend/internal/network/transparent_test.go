package network

import (
	"net/netip"
	"strings"
	"testing"
)

func TestTransparent(t *testing.T) {
	lan := []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}
	a := netip.MustParseAddr
	p := transparentPolicy{Client: a("192.0.2.2"), Proxy: a("198.51.100.1"), Block: a("198.51.100.2"), Group: "lab", Seconds: 20}
	if p.validate(lan, lan) != nil {
		t.Fatal("valid policy")
	}
	for _, key := range []string{"192.0.2.1", "192.0.2.255", "192.0.2.0", "203.0.113.1", "::1"} {
		q := p
		q.Client = a(key)
		if q.validate(lan, lan) == nil {
			t.Fatal(key)
		}
	}
	for _, key := range []string{"127.0.0.1", "169.254.0.1", "192.0.2.3", "10.0.0.2", "::1"} {
		q := p
		q.Block = a(key)
		if q.validate(lan, lan) == nil {
			t.Fatal(key)
		}
	}
	rules := (tunPlan{Policy: p, lan: "lan", position: "8"}).nft()
	if strings.Contains(rules, "output") || !strings.Contains(rules, "0x10000000") || !strings.Contains(rules, "198.51.100.2 counter drop") {
		t.Fatal(rules)
	}
}

func TestTransparentDNAT(t *testing.T) {
	if hasDNAT("iifname @wan_devices ct status dnat counter drop") || !hasDNAT("tcp dport 90 dnat to 192.0.2.2") {
		t.Fatal("distinguish standard guard and translation")
	}
}
