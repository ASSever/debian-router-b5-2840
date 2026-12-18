package network

import (
	"net/netip"
	"strings"
	"testing"
)

func TestPBRPriorityAndScope(t *testing.T) {
	a := PathPolicy{Segment: "lan", Priority: 20, Path: "alternate", Destination: "0.0.0.0/0", Protocol: "any", Gateway: "192.0.2.1", Fallback: "block"}
	b := PathPolicy{Segment: "lan", Priority: 10, IP: "192.168.10.100", Path: "direct", Destination: "203.0.113.0/24", Protocol: "tcp"}
	c := RoutingConfig{Paths: []PathPolicy{a, b}}
	if c.ValidRequest() {
		t.Fatal("missing revision")
	}
	c.Revision = strings.Repeat("a", 64)
	got, err := normalizeRouting(defaultLAN, c)
	if err != nil || !c.ValidRequest() || got.Paths[0] != b || c.Paths[0] != a {
		t.Fatal(got, err)
	}
	for _, change := range []func(*PathPolicy){
		func(p *PathPolicy) { p.MAC = "02:00:00:00:00:01" },
		func(p *PathPolicy) { p.Protocol = "all" },
		func(p *PathPolicy) { p.Priority = 20 },
		func(p *PathPolicy) { p.Segment = "vlan-4095" },
		func(p *PathPolicy) { p.Destination = "203.0.113.1/24" },
		func(p *PathPolicy) { p.IP = "::1" },
		func(p *PathPolicy) { p.Fallback = "direct" },
		func(p *PathPolicy) { p.Path = "unknown" },
	} {
		bad := b
		change(&bad)
		c.Paths[1] = bad
		if c.ValidRequest() {
			t.Fatal(bad)
		}
	}
	for _, source := range []string{"192.168.10.1", "192.168.10.255", "192.0.2.9"} {
		b.IP = source
		c.Paths[1] = b
		if _, err := normalizeRouting(defaultLAN, c); err == nil {
			t.Fatal(source)
		}
	}
	a.Priority = 30
	a.Gateway = "192.0.2.2"
	c.Paths[1] = a
	if c.ValidRequest() {
		t.Fatal("inconsistent next hop")
	}
	var out strings.Builder
	renderPaths(&out, defaultLAN, got.Paths, []string{"ip daddr 192.0.2.0/24"})
	rendered := out.String()
	for _, want := range []string{"ct direction reply return", "ct state new ct mark & 0x0c000000 == 0", "ip saddr 192.168.10.100 meta l4proto tcp", "meta mark & 0xf3ffffff", "ip daddr 192.0.2.0/24 return"} {
		if !strings.Contains(rendered, want) {
			t.Fatal(rendered)
		}
	}
	if strings.Index(rendered, "counter name pbr_10") >= strings.Index(rendered, "counter name pbr_20") {
		t.Fatal(rendered)
	}
}

func TestPBRForeignState(t *testing.T) {
	if !conflictingMarks("table inet custom {\n meta mark set 0x04000000\n}") || conflictingMarks("meta mark set meta mark | 0x02000000") {
		t.Fatal("mark overlap")
	}
	slot := pathSlots[0]
	s := pathSnapshot{live: map[pathSlot]*pathLive{slot: {}}}
	const rule = `[{"priority":24180,"src":"all","fwmark":"0x4000000","fwmask":"0xc000000","table":"24180","protocol":"242"}]`
	for _, raw := range []string{rule, `[{"priority":99,"fwmark":"0x4000000","table":"99"}]`, `[{"priority":99,"fwmark":"0x0","fwmask":"0x8000000","table":"99"}]`} {
		if s.inspectRules("-4", raw) != ErrRoutingResources {
			t.Fatal(raw)
		}
	}
	h := pathHop{"enp1s0", "192.0.2.1"}
	s.owner.Slots = map[string]pathHop{slot.key(): h}
	if s.inspectRules("-4", rule) != nil || s.inspectRules("-4", rule) != ErrRoutingResources {
		t.Fatal("duplicate rule")
	}
	r := firewallRoute{Destination: "default", Protocol: "static", Table: []byte("24180"), Device: h.Device, Gateway: "192.0.2.9", Metric: 94}
	if s.inspectRoutes("-4", []firewallRoute{r}) != ErrRoutingResources {
		t.Fatal("foreign route")
	}
	r.Gateway = h.Gateway
	if s.inspectRoutes("-4", []firewallRoute{r}) != nil {
		t.Fatal("owned route")
	}
	if pathGatewayUsable(h, []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}) {
		t.Fatal("self")
	}
}
