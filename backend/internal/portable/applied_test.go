package portable

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

func networkExample() network.ConfirmedNetwork {
	return network.ConfirmedNetwork{
		Roles: roles.Resolver{LAN: "inside0", WAN: "outside0", Management: "admin0"},
		Mode:  "dhcp", LAN: network.LANConfig{Address: "192.0.2.1/24", PoolStart: "192.0.2.100", PoolEnd: "192.0.2.200"},
		Reservations: []network.DHCPReservation{{MAC: "02:00:00:00:00:09", Address: "192.0.2.9"}},
		DNS:          network.LANDNSConfig{Records: []network.DNSRecord{{Name: "client.example", Address: "192.0.2.9"}}},
		Routing:      network.RoutingConfig{Routes: []network.StaticRoute{}},
	}
}

func TestProjectionLogicalPortsAndPolicies(t *testing.T) {
	c := networkExample()
	c.LAN.Bridge = &network.LANBridge{Members: []string{"inside0", "extra0"}, STP: true, VLAN: &network.LANVLANPlan{
		Segments: []network.LANVLANSegment{{VID: 22, Role: "guest", Address: "198.51.100.1/24", PoolStart: "198.51.100.10", PoolEnd: "198.51.100.80"}},
		Ports:    []network.LANVLANPort{{Name: "inside0", PVID: 1}, {Name: "extra0", PVID: 22}},
	}}
	c.Enabled, c.Zoned = true, true
	c.Rules.Policy = []network.PolicyRule{{Source: "vlan-22", Destination: "wan", Family: "ipv4", Protocol: "any", Action: "drop", Enabled: true}}
	c.Routing.Backup = &network.BackupWAN{Device: "other0", DeviceID: "hardware-name", Address: "203.0.113.4/24", Gateway: "203.0.113.1"}
	c.Mode = "pppoe"
	c.PPP = &network.PPPoEReference{Carrier: "outside0", Credentials: "pppoe-credentials", MTU: 1450}
	before, _ := json.Marshal(c)
	d, ports, err := Applied(c)
	if err != nil {
		t.Fatal(err)
	}
	if ports["lan-1"] != "extra0" || ports["lan"] != "inside0" || ports["backup"] != "other0" || d.Sections.Network.Bridge.VLAN.Ports[1].Name != "lan-1" || !d.Sections.Network.Edge.Zoned || d.Sections.Network.PPP.MTU != 1450 {
		t.Fatal("lost settings")
	}
	raw, err := Encode(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"inside0", "extra0", "outside0", "admin0", "other0", "hardware-name", "revision", "observed"} {
		if bytes.Contains(raw, []byte(key)) {
			t.Error("local data in file", key)
		}
	}
	round, err := Decode(raw)
	if err != nil || !reflect.DeepEqual(d, round) {
		t.Fatal("round trip", err)
	}
	after, _ := json.Marshal(c)
	if !bytes.Equal(before, after) {
		t.Fatal("owner mutated")
	}
	c.Rules.Policy[0].Comment = "changed"
	c.Rules.Policy[0].Enabled = false
	next, _, err := Applied(c)
	if err != nil || d.Sections.Rules.Items[0].ID != next.Sections.Rules.Items[0].ID {
		t.Fatal("unstable policy ID")
	}
	d.Sections.Network.Bridge.Members[0] = "outside0"
	if _, err := Encode(d); err == nil {
		t.Fatal("accepted physical name")
	}
}

func TestNetworkOptionValidation(t *testing.T) {
	for _, bad := range []func(*NetworkOptions){
		func(n *NetworkOptions) { n.Reservations.Items[0].Address = "198.51.100.33" },
		func(n *NetworkOptions) { n.DNS.Primary = "192.0.2.1" },
		func(n *NetworkOptions) { n.PPP = &PPPSizes{} },
		func(n *NetworkOptions) { n.Provider = &network.WANProviderConfig{DNSMode: "lease"} },
		func(n *NetworkOptions) { n.Line = &Line{VLAN: 4120} },
		func(n *NetworkOptions) { n.Edge.Zoned = true },
		func(n *NetworkOptions) { n.Routing.IPv6ULA = true },
		func(n *NetworkOptions) { n.Routing.Backup = &Backup{"outside0", "203.0.113.4/24", "203.0.113.1"} },
	} {
		d, _, err := Applied(networkExample())
		if err != nil {
			t.Fatal(err)
		}
		bad(d.Sections.Network)
		if _, err := Encode(d); err == nil {
			t.Fatal("accepted invalid option")
		}
	}
	for typ, spec := range ownerSpecs {
		if typ.NumField() != len(spec) {
			t.Fatal("review owner fields", typ)
		}
		for _, f := range fields(typ) {
			if f.spec == "" {
				t.Fatal("missing field contract", typ, f.name)
			}
		}
	}
}
