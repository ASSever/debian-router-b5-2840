package network

import (
	"context"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
)

func TestRoutingMetricAndRevision(t *testing.T) {
	old := StaticRoute{Destination: "203.0.113.8/24", Gateway: "192.0.2.1"}
	legacy := RoutingConfig{Routes: []StaticRoute{old}}
	normalized, err := normalizeRouting(defaultLAN, legacy)
	if !legacy.ValidRequest() || err != nil || normalized.Routes[0].Metric != 26 || normalized.Routes[0].Interface != "wan" {
		t.Fatal(err, normalized)
	}
	other := StaticRoute{Destination: "203.0.113.0/24", Gateway: "192.0.2.2", Metric: 10, Interface: "ethernet", Comment: " backup "}
	c := RoutingConfig{Routes: []StaticRoute{old, other}}
	if c.ValidRequest() {
		t.Fatal("unversioned change")
	}
	c.Revision = normalized.revision()
	got, err := normalizeRouting(defaultLAN, c)
	if err != nil || !c.ValidRequest() || got.Routes[1].Comment != "backup" {
		t.Fatal(err, got)
	}
	for _, change := range []func(*StaticRoute){
		func(r *StaticRoute) { r.Metric = 26 },
		func(r *StaticRoute) { r.Metric = 11 },
		func(r *StaticRoute) { r.Metric = 65536 },
		func(r *StaticRoute) { r.Comment = "line\n" },
		func(r *StaticRoute) { r.Interface = "wlp3s0" },
		func(r *StaticRoute) { r.Interface = "lo" },
	} {
		bad := other
		change(&bad)
		c.Routes[1] = bad
		if _, err := normalizeRouting(defaultLAN, c); err == nil {
			t.Fatal(bad)
		}
	}
	if usableWANRoute(StaticRoute{Destination: "203.0.113.0/24", Gateway: "203.0.113.1"}, []netip.Prefix{netip.MustParsePrefix("192.0.2.2/24")}) {
		t.Fatal("recursive next hop")
	}
}

func TestRoutingOwnershipAndConflict(t *testing.T) {
	var commands []string
	m := &StaticWANManager{statePath: filepath.Join(t.TempDir(), "state"), run: func(ctx context.Context, path string, args ...string) (string, error) {
		commands = append(commands, strings.Join(args, " "))
		return "", nil
	}}
	r := firewallRoute{Destination: "203.0.113.0/24", Gateway: "192.0.2.1", Device: "enp1s0", Metric: 26, Flags: []string{"onlink"}}
	other := r
	other.Destination = "198.51.100.0/24"
	if err := writeJSONFile(m.routingPath(), RoutingConfig{Routes: []StaticRoute{{Destination: r.Destination, Gateway: r.Gateway}}}); err != nil {
		t.Fatal(err)
	}
	err := m.syncStaticRoutes(context.Background(), RoutingConfig{}, "", "-4", wanRouteTable, []firewallRoute{r, other})
	if err != nil || len(commands) != 1 || !strings.Contains(commands[0], "route del 203.0.113.0/24 via 192.0.2.1 dev enp1s0 table 24224 proto boot metric 26") {
		t.Fatal(commands, err)
	}
	if err := m.syncStaticRoutes(context.Background(), RoutingConfig{}, "", "-4", wanRouteTable, []firewallRoute{r, other}); err != nil || len(commands) != 1 {
		t.Fatal("re-adopted external route", err, commands)
	}
}

func TestRoutingReadOnlyLookup(t *testing.T) {
	for _, q := range []RouteLookup{{"-V", "192.0.2.1"}, {"192.0.2.1", "::1"}, {"192.0.2.1", "203.0.113.1/32"}, {"2001:db8::1", "2001:db8::2%lo"}} {
		if q.Valid() {
			t.Fatal(q)
		}
	}
	m := &StaticWANManager{run: func(ctx context.Context, path string, args ...string) (string, error) {
		if strings.Join(args, " ") != "-4 -json route get fibmatch 203.0.113.1 from 192.0.2.100 iif "+LANDevice() {
			t.Fatal(args)
		}
		return `[{"dst":"203.0.113.0/24","dev":"enp1s0","table":24224,"metric":45,"protocol":"static"}]`, nil
	}}
	match := m.LookupRoute(context.Background(), RouteLookup{"192.0.2.100", "203.0.113.1"})
	if match == nil || match.Metric != 45 || match.Table != "24224" || match.Interface != "ethernet" || match.Scope != "global" {
		t.Fatal(match)
	}
}
