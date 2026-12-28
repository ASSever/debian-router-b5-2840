package network

import (
	"strings"
	"testing"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

func TestFoundationReturnGateway(t *testing.T) {
	p := WanProfile{EffectiveDevice: roles.Active().WAN, IPv4: wanIPProfile{Addresses: []string{"192.0.2.3/24"}, Gateways: []string{"192.0.2.1"}}}
	if !foundationOnLink(p) {
		t.Fatal("valid WAN")
	}
	for _, bad := range [][]string{nil, {"192.0.2.1", "192.0.2.2"}, {"192.0.2.3"}, {"198.51.100.1"}, {"192.0.2.255"}} {
		p.IPv4.Gateways = bad
		if foundationOnLink(p) {
			t.Fatal("unusable return gateway", bad)
		}
	}
}

func TestFoundationARPIdentity(t *testing.T) {
	const id = "c0000000000000000123456789abcdef"
	const wan = "enp1s0"
	empty := `table arp debian_router_move_c0000000000000000123456789abcdef {
  set valid {
   type ipv4_addr
  }
  chain outbound {
   type filter hook output priority -250; policy accept;
   oifname "enp1s0" arp saddr ip != 0.0.0.0 arp saddr ip != @valid drop comment "b5-c0000000000000000123456789abcdef"
  }
 }`
	populated := strings.Replace(empty, "type ipv4_addr", "type ipv4_addr\n elements = { 192.0.2.3 }", 1)
	if a, err := foundationARPState(empty, id, wan); err != nil || a.IsValid() {
		t.Fatal("empty set", err)
	}
	if a, err := foundationARPState(populated, id, wan); err != nil || a.String() != "192.0.2.3" {
		t.Fatal("single address", err)
	}
	for _, bad := range []string{
		strings.Replace(populated, "192.0.2.3", "192.0.2.3, 192.0.2.4", 1),
		strings.Replace(populated, "192.0.2.3", "::1", 1),
		strings.Replace(populated, "192.0.2.3", "0.0.0.0", 1),
		strings.Replace(empty, "b5-"+id, "foreign", 1),
		strings.Replace(empty, wan, "enp2s0", 1),
		strings.Replace(empty, "-250", "0", 1),
		strings.Replace(empty, "drop comment", "accept comment", 1),
		strings.Replace(empty, "chain outbound", "chain other { } chain outbound", 1),
		empty + " extra",
	} {
		if _, err := foundationARPState(bad, id, wan); err == nil {
			t.Fatal("unowned rule accepted")
		}
	}
}
