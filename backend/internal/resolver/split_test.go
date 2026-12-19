package resolver

import (
	"net/netip"
	"testing"
)

func TestResolverSplit(t *testing.T) {
	p := Profile{Transport: "udp", Fallback: "closed", Rules: []Rule{
		{Suffix: "lab.internal", Server: "192.0.2.2"},
		{Suffix: "lab.internal", Server: "192.0.2.3", Segment: "192.0.2.0/24"},
		{Suffix: "other.lab.internal", Server: "192.0.2.4", Segment: "2001:db8::/32"},
	}}
	if !p.Valid("192.0.2.1", "") {
		t.Fatal("valid rule rejected")
	}
	client := netip.MustParseAddr("192.0.2.100")
	r, blocked := p.selectRule("ABC.Lab.Internal.", client)
	if blocked || r == nil || r.Server != "192.0.2.3" {
		t.Fatal("specific segment")
	}
	for _, name := range []string{"private.internal.", "x.home.arpa.", "x.local.", "other.lab.internal.", "notlab.internal."} {
		if _, blocked := p.selectRule(name, client); !blocked {
			t.Fatal(name)
		}
	}
	for _, bad := range []Rule{{Suffix: "home.arpa", Server: "192.0.2.3"}, {Suffix: "lab.example", Server: "::1"}, {Suffix: "lab.example", Server: "192.0.2.3", Segment: "192.0.2.1/24"}, p.Rules[0]} {
		p.Rules = append(p.Rules[:3], bad)
		if p.Valid("192.0.2.1", "") {
			t.Fatal(bad)
		}
	}
}
