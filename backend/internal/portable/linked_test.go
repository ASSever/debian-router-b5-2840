package portable

import (
	"slices"
	"testing"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
)

func TestCoordinatorLinkedOrder(t *testing.T) {
	key := func(v string) string { return v }
	old := []string{"a", "b", "c", "d"}
	remove := []string{"b"}
	yes := true
	edit := Collection[string]{Mode: "merge", Items: []string{"d", "e", "a"}, Delete: &remove, Destructive: &yes}
	got, err := linkedItems(old, edit, key)
	if err != nil || !slices.Equal(got, []string{"d", "c", "e", "a"}) {
		t.Fatal(got, err)
	}
	remove[0] = "absent"
	if _, err = linkedItems(old, edit, key); err == nil {
		t.Fatal("unobserved deletion")
	}
	edit = Collection[string]{Mode: "replace", Items: []string{}}
	if _, err = linkedItems(old, edit, key); err == nil {
		t.Fatal("implicit replacement")
	}
	edit.Destructive = &yes
	if got, err = linkedItems(old, edit, key); err != nil || got == nil || len(got) != 0 {
		t.Fatal("explicit empty replacement")
	}
}

func TestCoordinatorLinkedFinalProjection(t *testing.T) {
	c := networkExample()
	c.LAN.DHCP = &network.LANDHCPSettings{Enabled: new(true), LeaseSeconds: 3600, Domain: "lab.example"}
	before, _, err := Applied(c)
	if err != nil {
		t.Fatal(err)
	}
	candidate := before.Canonical()
	n := candidate.Sections.Network
	n.Reservations.Items = []Reservation{}
	n.DNS.Records = []network.DNSRecord{}
	if _, err = candidate.ResolveLinked(before, false); err == nil {
		t.Fatal("unacknowledged clearing")
	}
	lan := *before.Sections.LAN
	lan.DHCP = nil
	candidate.Sections.LAN = &lan
	merged, err := candidate.ResolveLinked(before, true)
	if err != nil {
		t.Fatal(err)
	}
	projected, err := merged.LinkedOwners(c)
	if err != nil || len(projected.Reservations) != 1 || len(projected.DNS.Records) != 0 || projected.LAN.DHCP.Domain != "lab.example" {
		t.Fatal("empty merge changed retained fields", err)
	}
	lan.Address, lan.PoolStart, lan.PoolEnd = "198.51.100.1/24", "198.51.100.100", "198.51.100.101"
	if _, err = candidate.ResolveLinked(before, true); err == nil {
		t.Fatal("retained reservation outside final LAN")
	}
	n.Reservations.Items = []Reservation{{ID: "host-020000000009", MAC: c.Reservations[0].MAC, Address: "198.51.100.9"}}
	merged, err = candidate.ResolveLinked(before, true)
	if err != nil {
		t.Fatal(err)
	}
	projected, err = merged.LinkedOwners(c)
	if err != nil || projected.Reservations[0].Address != "198.51.100.9" || before.Sections.Network.Reservations.Items[0].Address != "192.0.2.9" {
		t.Fatal("move", err)
	}
}
