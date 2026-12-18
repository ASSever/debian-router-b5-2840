package network

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

func TestIPv6EffectiveWAN(t *testing.T) {
	dir := t.TempDir()
	m := &StaticWANManager{configPath: filepath.Join(dir, "10-wan.network"), statePath: filepath.Join(dir, "state")}
	if m.ipv6Device() != roles.Active().WAN || (ipv6Runtime{}).device() != roles.Active().WAN {
		t.Fatal("legacy physical WAN")
	}
	profile := wanLineProfile{Baseline: wanLinkSettings{MAC: "02:00:00:00:00:01", MTU: 1500}, Protocol: "dhcp", Config: WANLineConfig{VLANID: 42}}
	parent, _, _ := renderWANLine(profile)
	if err := os.WriteFile(wanLinePath(m.configPath), parent, 0644); err != nil {
		t.Fatal(err)
	}
	for _, dev := range []string{roles.WANVLAN, roles.WANPPP} {
		if dev == roles.WANPPP {
			path := filepath.Join(dir, "pppoe-active")
			if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(path, "options"), nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
		state := &ipv6Runtime{WAN: m.ipv6Device()}
		if state.device() != dev || !m.validIPv6Profile(dev, m.ipv6WANPath(state)) || m.validIPv6Profile(dev, m.configPath) || !bytes.Contains(autoLANProfile(state), []byte("UplinkInterface="+dev+"\n")) {
			t.Fatal(dev)
		}
		var out strings.Builder
		renderIPv6Forward(&out, &RoutedIPv6{device: dev, LANPrefix: "2001:db8::/64"}, firewallZones{lan: "lan0", wan: [3]string{"wan0", roles.WANVLAN, roles.WANPPP}}, true)
		if strings.Count(out.String(), dev) != 2 || strings.Contains(out.String(), "wan0") {
			t.Fatal(out.String())
		}
	}
	if err := os.WriteFile(m.pppNetwork(), []byte("external"), 0644); err != nil {
		t.Fatal(err)
	}
	if m.checkPPPBase() != ErrRoutingResources {
		t.Fatal("accepted foreign PPP profile")
	}
}

func TestIPv6PPPBoundaries(t *testing.T) {
	a := networkctlAddress{Family: 10, Address: []int{254, 128, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}}
	link := networkctlStatus{Addresses: []networkctlAddress{a}}
	if hasIPv6CP(link) {
		t.Fatal("local endpoint alone")
	}
	link.Addresses[0].Peer = append([]int(nil), a.Address...)
	link.Addresses[0].Peer[15] = 2
	if !hasIPv6CP(link) {
		t.Fatal("negotiated pair")
	}
	a.PrefixLength = 64
	a.ValidLifetimeUSec = 1000
	if pppSLAAC(roles.WANPPP, a) {
		t.Fatal("foreign address")
	}
	a.Flags = 256
	if !pppSLAAC(roles.WANPPP, a) || pppSLAAC(roles.WANVLAN, a) {
		t.Fatal("scope")
	}
	input := wanProfileInput{protocol: "pppoe", routedIPv6: true, peerDNS: []string{"192.0.2.1", "invalid", "127.0.0.1"}}
	if got := string(renderWANForwarders(input, LANDNSConfig{})); got != wanForwarderMarker+"no-resolv\nserver=192.0.2.1@ppp0\n" {
		t.Fatal(got)
	}
	if renderWANForwarders(input, LANDNSConfig{Primary: "192.0.2.2"}) != nil {
		t.Fatal("explicit DNS")
	}
}
