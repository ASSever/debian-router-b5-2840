package devices

import (
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"testing"
	"time"
)

func TestCardOrigin(t *testing.T) {
	key := Key{Zone: "main", MAC: "02:00:00:00:00:01"}
	ip := "192.0.2.11"
	other := "02:00:00:00:00:02"
	expected := key.ID() + " " + ip
	now := time.Unix(100, 0)
	expires := int64(101)
	s := Sources{Zone: key.Zone, Neighbors: &network.LANNeighbors{Interface: key.Zone}, Reservations: &network.DHCPReservations{Zone: key.Zone},
		Leases: &network.LANDHCPLeases{Entries: []network.LANDHCPLease{{MAC: key.MAC, Address: ip, ExpiresAt: &expires}}}}
	if !s.Confirms(expected, now) {
		t.Fatal("valid lease")
	}
	for _, bad := range []string{"", key.ID(), key.ID() + " ", expected + " " + ip, expected + " 2001:db8::1", Key{"other", key.MAC}.ID() + " " + ip} {
		if s.Confirms(bad, now) {
			t.Fatal("invalid binding accepted")
		}
	}
	if s.Confirms(expected, now.Add(time.Second)) {
		t.Fatal("expired")
	}
	s.Neighbors.Entries = []network.LANNeighbor{{MAC: other, Address: ip, State: "REACHABLE"}}
	if s.Confirms(expected, now) {
		t.Fatal("conflicting neighbor")
	}
	s.Leases.Entries[0].MAC = other
	if s.Confirms(expected, now) {
		t.Fatal("address reassigned")
	}
	s.Neighbors.Entries[0].MAC = key.MAC
	s.Leases.Entries = nil
	if !s.Confirms(expected, now) {
		t.Fatal("observed")
	}
	s.Neighbors.Truncated = true
	if s.Confirms(expected, now) {
		t.Fatal("incomplete")
	}
	s.Neighbors = nil
	if s.Confirms(expected, now) {
		t.Fatal("missing source")
	}
}
