package network

import (
	"bytes"
	"errors"
	"testing"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

func TestWANLineRendersProtocolOnOneCarrier(t *testing.T) {
	static := StaticWANConfig{Address: "198.51.100.10/24", Gateway: "198.51.100.1", DNS: []string{"198.51.100.1"}}
	for _, mode := range []struct {
		protocol string
		static   *StaticWANConfig
		payload  string
	}{
		{protocol: "", payload: "DHCP=ipv4\n"},
		{protocol: "static", static: &static, payload: "Address=198.51.100.10/24\n"},
		{protocol: "pppoe", payload: "DHCP=no\n"},
	} {
		for _, vlan := range []int{0, 27} {
			config := WANLineConfig{VLANID: vlan, MTU: 1430, MAC: "02:00:00:00:00:73"}
			if vlan != 0 {
				config.Priority = 5
			}
			line := wanLineProfile{Config: config, Baseline: wanLinkSettings{MAC: "02:00:00:00:00:27", MTU: 1500}, Protocol: mode.protocol, Static: mode.static}
			if !line.valid() {
				t.Fatalf("invalid fixture for %s / VLAN %d", mode.protocol, vlan)
			}
			parent, child, netdev := renderWANLine(line)
			imported, err := decodeWANLine(parent)
			if err != nil || imported.mode() != line.mode() || imported.settings() != line.settings() {
				t.Fatalf("could not import %s / VLAN %d: %v", mode.protocol, vlan, err)
			}
			effective := parent
			if vlan != 0 {
				effective = child
				if !bytes.Contains(netdev, []byte("Id=27\nEgressQOSMaps=0-5\n")) ||
					!bytes.Contains(parent, []byte("MTUBytes=1500\n")) ||
					!bytes.Contains(parent, []byte("DHCP=no\nVLAN="+roles.WANVLAN+"\n")) {
					t.Fatal("tagged carrier or physical settings missing")
				}
			}
			for _, value := range []string{"Name=" + line.interfaceName() + "\n", "MTUBytes=1430\n", mode.payload, "MACAddress=02:00:00:00:00:73\n"} {
				if !bytes.Contains(effective, []byte(value)) {
					t.Errorf("%s / VLAN %d: missing %q", mode.protocol, vlan, value)
				}
			}
		}
	}
}

func TestPPPoEFramingOnWANLine(t *testing.T) {
	manager := PPPoEManager{}
	line := wanLineProfile{
		Config:   WANLineConfig{VLANID: 73, MTU: 1400},
		Baseline: wanLinkSettings{MAC: "02:00:00:00:00:73", MTU: 1500},
		Protocol: "pppoe",
	}
	account := PPPoEConfig{Username: "test-user", Password: "test-password", MRU: 1350}
	if err := manager.setPPPoELink(&account, wanProfileInput{}, &line); err != nil {
		t.Fatal(err)
	}
	saved := renderPPPoEOptions(account)
	parsed, err := parsePPPoEOptions([]byte(saved))
	if err != nil || parsed.MTU != 1392 || parsed.MRU != 1350 || parsed.carrier != roles.WANVLAN {
		t.Fatalf("link settings did not round-trip: %v", err)
	}
	account.MTU = 1393
	if err := manager.setPPPoELink(&account, wanProfileInput{}, &line); !errors.Is(err, ErrPPPoELineSize) {
		t.Fatal("accepted a payload exceeding Ethernet MTU minus PPPoE framing")
	}
}
