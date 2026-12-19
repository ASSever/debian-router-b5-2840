package resolver

import (
	"net/netip"
	"strings"
	"testing"
)

func TestResolverFilter(t *testing.T) {
	f := Filter{Block: []string{"ads.example"}, Allow: []string{"allowed.ads.example"}, Scopes: []string{"192.0.2.0/25", "2001:db8::/64"}}
	p, ok := f.compile()
	if !ok {
		t.Fatal("valid filter")
	}
	for _, ip := range []string{"192.0.2.3", "2001:db8::3"} {
		client := netip.MustParseAddr(ip)
		if !p.deny(client, "x.Ads.Example.") || p.deny(client, "notads.example") || p.deny(client, "x.allowed.ads.example") {
			t.Fatal(ip)
		}
	}
	if p.deny(netip.MustParseAddr("192.0.2.200"), "ads.example") {
		t.Fatal("wrong client")
	}
	for _, data := range []string{"", "x.test\nx.test", "bad name", "0.0.0.0 blocked.test", "*.test", "https://x.test", strings.Repeat("X", MaxListBytes+1)} {
		if _, ok := ParseList(data); ok {
			t.Fatal("invalid list accepted")
		}
	}
	if names, ok := ParseList("# comment\r\nADS.Example.\n"); !ok || names[0] != "ads.example" {
		t.Fatal("import")
	}
}
