package network

import (
	"testing"
)

func TestCoordinatorLinkedBatch(t *testing.T) {
	base := reservationBase{zone: "lan", lan: LANConfig{Address: "192.0.2.1/24"}, entries: []DHCPReservation{{MAC: "02:00:00:00:00:01", Address: "192.0.2.12"}}}
	next := LANConfig{Address: "198.51.100.1/24", DHCP: &LANDHCPSettings{Gateway: "198.51.100.2"}}
	wanted := []DHCPReservation{{MAC: "02:00:00:00:00:01", Address: "198.51.100.12"}}
	if err := base.checkLinkedReservations(next, wanted); err != nil {
		t.Fatal(err)
	}
	if err := base.checkLinkedReservations(next, base.entries); err == nil {
		t.Fatal("old subnet")
	}
	base.own = map[string]bool{"198.51.100.12": true}
	if err := base.checkLinkedReservations(next, wanted); err == nil {
		t.Fatal("local address")
	}
	base.own = nil
	base.leases = []LANDHCPLease{{MAC: "02:00:00:00:00:02", Address: wanted[0].Address}}
	if err := base.checkLinkedReservations(next, wanted); err == nil {
		t.Fatal("lease collision")
	}
	wanted[0].Address = "198.51.100.2"
	if err := base.checkLinkedReservations(next, wanted); err == nil {
		t.Fatal("reserved gateway")
	}
}

func TestCoordinatorLinkedOwnership(t *testing.T) {
	m := &StaticWANManager{}
	for _, name := range []string{"", "../lan", "network-transaction.json", "hosts", "/tmp/owner", "wan"} {
		if m.linkedPath(name) != "" {
			t.Fatal("unknown recovery owner", name)
		}
	}
	for _, owner := range []string{"routing", "firewall", "reservations", "dns"} {
		f := Foundation{Profiles: []linkedProfile{{Owner: owner}}}
		if f.restartLAN() != (owner == "reservations" || owner == "dns") {
			t.Fatal("unrelated restart", owner)
		}
	}
}

func TestCoordinatorLinkedPolicyReadback(t *testing.T) {
	lan := LANConfig{Address: "192.0.2.1/24"}
	rendered := renderLANAccess(lan, LANDNSConfig{RouterOnly: true})
	raw := []byte(`{"nftables":[{"chain":{"name":"input","hook":"input"}},{"rule":{"chain":"input"}},{"rule":{"chain":"input"}},{"rule":{"chain":"input"}},{"rule":{"chain":"input"}},{"chain":{"name":"forward","hook":"forward"}},{"rule":{"chain":"forward"}}]}`)
	if !observedPolicy(rendered, raw, false, true) {
		t.Fatal("expected chains")
	}
	if observedPolicy(renderLANAccess(lan, LANDNSConfig{}), raw, false, false) || observedPolicy(rendered, raw, true, false) {
		t.Fatal("foreign policy")
	}
}
