package network

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestRoutingAutoRevision(t *testing.T) {
	c := RoutingConfig{Routes: []StaticRoute{}}
	if !c.ValidRequest() {
		t.Fatal("legacy static request")
	}
	rev := c.revision()
	c.IPv6Auto = true
	if c.ValidRequest() || c.revision() == rev {
		t.Fatal("unversioned auto")
	}
	c.Revision = rev
	normalized, err := normalizeRouting(defaultLAN, c)
	if err != nil || !c.ValidRequest() || !normalized.IPv6Auto || normalized.Revision != "" {
		t.Fatal(normalized, err)
	}
	c.IPv6 = &RoutedIPv6{}
	if c.ValidRequest() {
		t.Fatal("mixed mode")
	}
	if _, err := normalizeRouting(defaultLAN, c); err == nil {
		t.Fatal("conflicting static profile")
	}
	c.IPv6 = nil
	c.Routes = []StaticRoute{{Destination: "2001:db8:20::/64", Gateway: "fe80::1"}}
	if _, err := normalizeRouting(defaultLAN, c); err == nil {
		t.Fatal("static v6 route in auto")
	}
}

func TestIPv6Delegation(t *testing.T) {
	bytes := netip.MustParseAddr("2001:db8:20::").As16()
	raw := make([]int, 16)
	for i, b := range bytes {
		raw[i] = int(b)
	}
	now, valid, preferred, zero := uint64(100e6), uint64(130e6), uint64(110e6), uint64(0)
	p := networkdPrefix{raw, 56, &preferred, &valid}
	a := selectDelegation([]networkdPrefix{p}, now)
	if !a.preferred() || *a.Valid != 30 || *a.Preferred != 10 || a.subnet() != "2001:db8:20::/64" {
		t.Fatal(a)
	}
	if selectDelegation([]networkdPrefix{p}, valid) != nil || selectDelegation([]networkdPrefix{p}, preferred).preferred() {
		t.Fatal("expiry")
	}
	old := p
	old.PreferredLifetimeUSec = &zero
	if !selectDelegation([]networkdPrefix{old, p}, now).preferred() {
		t.Fatal("renumbering")
	}
	if selectDelegation([]networkdPrefix{old}, now).subnet() != "" {
		t.Fatal("deprecated")
	}
	if !selectDelegation([]networkdPrefix{{raw, 60, nil, nil}}, now).preferred() {
		t.Fatal("infinite")
	}
	for _, invalid := range []networkdPrefix{{raw, 65, nil, nil}, {raw, 2, nil, nil}, {raw, 60, &valid, &preferred}, {raw[:4], 64, nil, nil}, {make([]int, 16), 64, nil, nil}, {raw, 32, nil, nil}} {
		if selectDelegation([]networkdPrefix{invalid}, now) != nil {
			t.Fatal(invalid)
		}
	}
}

func TestIPv6AutoAnnouncements(t *testing.T) {
	s := &ipv6Runtime{}
	a := &IPv6Lease{Prefix: "2001:db8:20::/56"}
	b := &IPv6Lease{Prefix: "2001:db8:30::/60"}
	if s.updateAnnouncement(nil, true, 1) || !bytes.Contains(autoLANProfile(s), []byte("RouterLifetimeSec=0")) {
		t.Fatal("no delegation")
	}
	if !s.updateAnnouncement(a, true, 2) || s.updateAnnouncement(a, true, 3) || !s.DefaultRoute {
		t.Fatal("unstable lease")
	}
	if !s.updateAnnouncement(a, false, 4) || s.DefaultRoute || s.Withdrawn != "" {
		t.Fatal("missing route")
	}
	if !s.updateAnnouncement(b, true, 5) || s.Withdrawn != a.subnet() || !bytes.Contains(autoLANProfile(s), []byte("PreferredLifetimeSec=0")) {
		t.Fatal("renumber")
	}
	if !s.updateAnnouncement(nil, true, 6) || s.Withdrawn != b.subnet() || s.DefaultRoute {
		t.Fatal("withdraw")
	}
	if !s.updateAnnouncement(nil, true, 36) || s.Withdrawn != "" {
		t.Fatal("stale PIO")
	}
}

func TestIPv6AutoWANProtocol(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wan.network")
	for base, want := range map[string]string{"DHCP=no": "DHCP=ipv6", "DHCP=ipv4": "DHCP=yes"} {
		if err := os.WriteFile(path, []byte("[Network]\n"+base+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		content, err := autoWANProfile(path)
		if err != nil || !bytes.Contains(content, []byte(want)) || !bytes.Contains(content, []byte("RouteTable=24226")) {
			t.Fatal(err, string(content))
		}
	}
}
