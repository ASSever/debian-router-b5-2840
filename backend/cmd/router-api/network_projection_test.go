package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/desiredstate"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

func TestNetworkProjectionReadOnly(t *testing.T) {
	db, _ := newAdministratorDB(t)
	owner := network.ConfirmedNetwork{Mode: "dhcp", Roles: roles.Active(), Revision: "8", Generation: strings.Repeat("a", 64), Observed: network.NetworkObservation{WANAddress: true, LANAddress: true, Topology: true},
		LAN:          network.LANConfig{Address: "192.0.2.1/24", PoolStart: "192.0.2.20", PoolEnd: "192.0.2.60"},
		Reservations: []network.DHCPReservation{}, DNS: network.LANDNSConfig{Records: []network.DNSRecord{}}, Routing: network.RoutingConfig{Routes: []network.StaticRoute{}}}
	load := func(context.Context) (*network.ConfirmedNetwork, error) { return &owner, nil }
	first, code := collectNetwork(t.Context(), db, load)
	if code != "" || first.DraftRevision != "0" || first.Comparison[1].Draft != "absent" {
		t.Fatal("invented intent", code)
	}
	draft := desiredstate.Document{Version: 1,
		WAN: desiredstate.WAN{Mode: "static", Static: &network.StaticWANConfig{Address: "203.0.113.7/24", Gateway: "203.0.113.1", DNS: []string{"203.0.113.2"}}},
		LAN: &desiredstate.LAN{Uplink: "wan", Settings: network.LANConfig{Address: "198.51.100.1/24", PoolStart: "198.51.100.20", PoolEnd: "198.51.100.93"}}}
	if _, err := desiredstate.Save(t.Context(), db, 0, draft, false); err != nil {
		t.Fatal(err)
	}
	changes := func() int {
		var n int
		if err := db.QueryRow("select total_changes()").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := changes()
	read := func(query string, status int) []byte {
		req := httptest.NewRequest("GET", "https://router.test/api/config/network-projection"+query, nil)
		out := httptest.NewRecorder()
		serveNetworkProjection(out, req, db, load)
		if out.Code != status {
			t.Fatal("status", out.Code)
		}
		return out.Body.Bytes()
	}
	raw := read("", 200)
	var got appliedNetwork
	if !bytes.Equal(raw, read("", 200)) || json.Unmarshal(raw, &got) != nil || !got.Complete || got.DraftRevision != "1" || got.Revision != "8" || got.Document.Sections.WAN.Mode != "dhcp" || got.Document.Sections.WAN.Static != nil || got.Document.Sections.LAN.Address != "192.0.2.1/24" || len(got.Document.Sections.Network.Reservations.Items) != 0 || got.Comparison[1].Observation != "dynamic" || got.Comparison[1].Draft != "different" || got.Comparison[2].Draft != "different" || bytes.Contains(raw, []byte("203.0.113.")) {
		t.Fatal("mixed draft/runtime")
	}
	read("?apply=1", 400)
	owner.Reservations = nil
	read("", 409)
	load = func(context.Context) (*network.ConfirmedNetwork, error) { return nil, network.ErrStaticWANPending }
	if !bytes.Contains(read("", 409), []byte("network_pending")) {
		t.Fatal("pending")
	}
	partial := read("?diagnostic=1", 200)
	if !bytes.Contains(partial, []byte(`"complete":false`)) || bytes.Contains(partial, []byte("document")) || changes() != before {
		t.Fatal("invalid diagnostic or side effect")
	}
	load = func(ctx context.Context) (*network.ConfirmedNetwork, error) {
		owner.Reservations = []network.DHCPReservation{}
		if _, err := desiredstate.Save(ctx, db, 1, desiredstate.Empty(), false); err != nil {
			t.Fatal(err)
		}
		return &owner, nil
	}
	if !bytes.Contains(read("", 409), []byte("draft_changed")) {
		t.Fatal("stale draft")
	}
}
