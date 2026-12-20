package devices

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/database"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
)

func TestRegistryReusedAddressAndProfileRevision(t *testing.T) {
	ctx := context.Background()
	db, err := database.Open(filepath.Join(t.TempDir(), "registry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	registry := New(db)
	first, second := "02:00:00:00:00:01", "06:00:00:00:00:02"
	ipv4, ipv6 := "192.0.2.10", "2001:db8::10"
	start := time.Unix(1_800_000_000, 0)
	source := func(mac, state string, bytes uint64) Sources {
		return Sources{Zone: "enp2s0", Leases: &network.LANDHCPLeases{Entries: []network.LANDHCPLease{
			{MAC: mac, Address: ipv4, Hostname: "shared-hostname"},
		}}, Neighbors: &network.LANNeighbors{Interface: "enp2s0", Entries: []network.LANNeighbor{
			{MAC: mac, Address: ipv4, IFIndex: 2, State: state},
			{MAC: mac, Address: ipv6, IFIndex: 2, State: state},
		}}, Reservations: &network.DHCPReservations{},
			Traffic: &network.DeviceTraffic{IFIndex: 2, Since: start, Clients: []network.ClientTraffic{
				{Address: netip.MustParseAddr(ipv4), Upload: network.TrafficCount{Bytes: bytes}},
			}},
		}
	}
	ip := netip.MustParseAddr(ipv4)
	id := ObservedIDs(source(first, "REACHABLE", 1), start)[ip]
	if len(id) != 32 || ObservedIDs(source(second, "REACHABLE", 1), start)[ip] == id ||
		ObservedIDs(source(first, "STALE", 1), start)[ip] != "" {
		t.Fatal("device history ownership")
	}
	conflict := source(first, "REACHABLE", 1)
	conflict.Leases.Entries[0].MAC = second
	if ObservedIDs(conflict, start)[ip] != "" {
		t.Fatal("ambiguous device")
	}
	observe := func(s Sources, at time.Time) {
		t.Helper()
		if err := registry.Observe(ctx, s, at); err != nil {
			t.Fatal(err)
		}
	}
	list := func(at time.Time) []Device {
		t.Helper()
		result, err := registry.List(ctx, at)
		if err != nil {
			t.Fatal(err)
		}
		return result.Devices
	}
	observe(source(first, "REACHABLE", 100), start)
	if got := list(start); len(got) != 1 || got[0].FirstSeen != start.Unix() ||
		len(got[0].Addresses) != 2 || got[0].Addresses[0].Traffic != nil {
		t.Fatalf("first observation = %+v", got)
	}
	key := Key{"enp2s0", first}
	p, err := registry.Save(ctx, key, Settings{Name: "<b>literal</b>", Comment: "my device", OfflineAfterMinutes: 1}, 0)
	if err != nil || p.Revision != 1 || p.Name != "<b>literal</b>" {
		t.Fatalf("save = %+v %v", p, err)
	}
	if _, err := registry.Save(ctx, key, Settings{Name: "other"}, 0); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale edit = %v", err)
	}
	if _, err := registry.Save(ctx, key, Settings{Name: "a\x00b"}, 1); !errors.Is(err, ErrInvalid) {
		t.Fatalf("control in edit = %v", err)
	}
	observe(source(first, "REACHABLE", 160), start.Add(30*time.Second))
	if traffic := list(start.Add(30 * time.Second))[0].Addresses[0].Traffic; traffic == nil || traffic.Upload.Bytes != 60 {
		t.Fatalf("stable traffic delta = %+v", traffic)
	}
	reused := source(second, "STALE", 500)
	reused.Reservations.Entries = []network.DHCPReservation{{MAC: first, Address: ipv4}}
	at := start.Add(time.Minute)
	observe(reused, at)
	got := list(at)
	if len(got) != 2 || got[0].Name != p.Name || got[1].Name != "" || got[1].Presence != "unknown" ||
		got[1].Addresses[0].Traffic != nil || got[1].Addresses[0].Confidence != "conflict" {
		t.Fatalf("reused address result = %+v", got)
	}
	observe(source(second, "REACHABLE", 550), at.Add(30*time.Second))
	got = list(at.Add(30 * time.Second))
	if got[0].Presence != "offline" || got[1].Addresses[0].Traffic != nil {
		t.Fatalf("reused address inherited old counter or stale presence: %+v", got)
	}
	otherZone := source(first, "REACHABLE", 600)
	otherZone.Zone, otherZone.Neighbors.Interface = "lan-vlan", "lan-vlan"
	observe(otherZone, at.Add(time.Minute))
	got = list(at.Add(time.Minute))
	if len(got) != 3 || got[2].MAC != first || got[2].Name != "" {
		t.Fatalf("same MAC crossed a zone: %+v", got)
	}
}

func TestConcurrentReadAndDeviceObservation(t *testing.T) {
	db, err := database.Open(filepath.Join(t.TempDir(), "race.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	registry := New(db)
	now := time.Now()
	source := Sources{Zone: "enp2s0", Leases: &network.LANDHCPLeases{Entries: []network.LANDHCPLease{
		{MAC: "02:00:00:00:00:11", Address: "192.0.2.11"},
	}}}
	var reader sync.WaitGroup
	reader.Add(1)
	go func() {
		defer reader.Done()
		for range 20 {
			if _, err := registry.List(ctx, now); err != nil {
				t.Error(err)
			}
		}
	}()
	defer reader.Wait()
	for i := range 20 {
		if err := registry.Observe(ctx, source, now.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
}
