package configplan

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/desiredstate"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

func fixture() (desiredstate.Snapshot, Observed) {
	active := desiredstate.Empty()
	active.WAN.Mode = desiredstate.WANDHCP
	doc := desiredstate.Document{
		Version: 1,
		WAN: desiredstate.WAN{Mode: desiredstate.WANStatic, Static: &network.StaticWANConfig{
			Address: "198.51.100.2/24", Gateway: "198.51.100.1", DNS: []string{"198.51.100.3"}}},
		LAN: &desiredstate.LAN{Uplink: "wan", Settings: network.LANConfig{
			Address: "192.0.2.1/24", PoolStart: "192.0.2.10", PoolEnd: "192.0.2.100"}},
	}
	return desiredstate.Snapshot{Revision: 7, Document: doc}, Observed{
		Config:     desiredstate.ImportReport{Document: active},
		WANProfile: selectedProfile{File: "/etc/systemd/network/10-wan.network"},
		Links: []Link{
			{Name: roles.LegacyWAN, Index: 3},
			{Name: roles.LegacyLAN, Index: 4},
			{Name: "mgmt0", Index: 5, Prefixes: []string{"203.0.113.8/24"}},
		},
	}
}

func TestReadSelectedProfileFromNetworkdState(t *testing.T) {
	dir := t.TempDir()
	state := "ADMIN_STATE=configuring\nNETWORK_FILE=/etc/systemd/network/10-wan.network\n" +
		"NETWORK_FILE_DROPINS=/run/systemd/network/10-wan.network.d/override.conf\n"
	if err := os.WriteFile(filepath.Join(dir, "7"), []byte(state), 0644); err != nil {
		t.Fatal(err)
	}
	got, err := readSelectedProfile(dir, 7)
	if err != nil || got.File != "/etc/systemd/network/10-wan.network" || !got.DropIns {
		t.Fatalf("selected profile: %+v %v", got, err)
	}
	if got, err := readSelectedProfile(dir, 8); err != nil || got != (selectedProfile{}) {
		t.Fatalf("missing link state: %+v %v", got, err)
	}
}

func TestPlanStagesProfilesAndRejectsStale(t *testing.T) {
	saved, observed := fixture()
	planner := New(func(context.Context) (Observed, error) { return observed, nil })
	root := t.TempDir()
	t.Setenv("TMPDIR", root)
	t.Setenv("TMP", root)
	t.Setenv("TEMP", root)
	now := time.Unix(1000, 0)
	got, err := planner.Preview(t.Context(), saved, Options{}, "", now)
	if err != nil || len(got.Changes) != 2 || got.Changes[0].Applied.(desiredstate.WAN).Mode != desiredstate.WANDHCP ||
		got.Revision != 7 || !got.ExpiresAt.Equal(now.Add(Lifetime)) ||
		!slices.Contains(got.Checks, "static_wan_profile_staged") || !slices.Contains(got.Checks, "lan_profile_staged") {
		t.Fatalf("plan %+v: %v", got, err)
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
		t.Fatalf("staging leaked: %v %v", entries, err)
	}
	if rechecked, err := planner.Preview(t.Context(), saved, Options{}, got.ID, now.Add(time.Second)); err != nil || rechecked.ID != got.ID {
		t.Fatalf("unchanged plan recheck: %+v %v", rechecked, err)
	}
	if _, err := planner.Preview(t.Context(), saved, Options{}, got.ID, got.ExpiresAt); !errors.Is(err, ErrStale) {
		t.Fatalf("expired: %v", err)
	}
	updated := saved
	updated.Revision++
	if _, err := planner.Preview(t.Context(), updated, Options{}, got.ID, now); !errors.Is(err, ErrStale) {
		t.Fatalf("old revision: %v", err)
	}
	if _, err := planner.Preview(t.Context(), saved, Options{WANInterface: roles.LegacyWAN}, got.ID, now); !errors.Is(err, ErrStale) {
		t.Fatalf("changed request: %v", err)
	}
	observed.Routes = []route{{Destination: "default", Gateway: "203.0.113.1", Device: "mgmt0"}}
	if _, err := planner.Preview(t.Context(), saved, Options{}, got.ID, now); !errors.Is(err, ErrStale) {
		t.Fatalf("route changed: %v", err)
	}
}

func TestPlanRejectsInvalidInputs(t *testing.T) {
	for _, test := range []struct {
		name   string
		modify func(*desiredstate.Snapshot, *Observed, *Options)
		want   error
	}{
		{"wrong gateway", func(s *desiredstate.Snapshot, _ *Observed, _ *Options) {
			s.WAN.Static.Gateway = "203.0.113.1"
		}, desiredstate.ErrInvalid},
		{"unknown interface", func(_ *desiredstate.Snapshot, _ *Observed, o *Options) {
			o.WANInterface = "missing0"
		}, ErrInterface},
		{"connected subnet", func(_ *desiredstate.Snapshot, o *Observed, _ *Options) {
			o.Links[2].Prefixes = []string{"192.0.2.128/25"}
		}, ErrOverlap},
		{"routed IPv6 overlap", func(_ *desiredstate.Snapshot, _ *Observed, o *Options) {
			o.Routing = &network.RoutingConfig{IPv6: &network.RoutedIPv6{
				WANAddress: "2001:db8:1::2/64", WANGateway: "2001:db8:1::1", LANPrefix: "2001:db8:1::/64"}}
		}, network.ErrRoutingOverlap},
		{"port zero", func(_ *desiredstate.Snapshot, _ *Observed, o *Options) {
			o.Firewall = &network.FirewallRules{Forwards: []network.PortForward{
				{Protocol: "tcp", WANPort: 0, LANPort: 443, LANAddress: "192.0.2.3"}}}
		}, network.ErrInvalidFirewallRules},
		{"routes require on-link next hop", func(_ *desiredstate.Snapshot, _ *Observed, o *Options) {
			o.Routing = &network.RoutingConfig{Routes: []network.StaticRoute{
				{Destination: "203.0.113.0/24", Gateway: "203.0.113.1"}}}
		}, network.ErrRoutingGateway},
	} {
		t.Run(test.name, func(t *testing.T) {
			saved, observed := fixture()
			var options Options
			test.modify(&saved, &observed, &options)
			planner := New(func(context.Context) (Observed, error) { return observed, nil })
			if _, err := planner.Preview(t.Context(), saved, options, "", time.Now()); !errors.Is(err, test.want) {
				t.Fatalf("want %v, got %v", test.want, err)
			}
		})
	}
}
