package network

import (
	"errors"
	"strings"
	"testing"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

func TestLANBridgeExcludesProtectedPorts(t *testing.T) {
	active := roles.LegacyB5()
	for _, invalid := range []string{active.WAN, active.Management, roles.WANVLAN, roles.WANPPP, "lo", "-port", "../net", active.LAN} {
		err := validateLANBridge(&LANBridge{Members: []string{active.LAN, invalid}, STP: true}, active)
		if !errors.Is(err, ErrLANBridge) {
			t.Errorf("member %q: %v", invalid, err)
		}
	}
}

func TestLANBridgeRendersSingleL3Owner(t *testing.T) {
	config := defaultLAN
	config.Bridge = &LANBridge{Members: []string{roles.Active().LAN, "lan-extra"}, STP: true}
	profile := renderLANNetwork(config)
	if !strings.Contains(string(profile), "\nName="+lanBridgeName+"\n") {
		t.Fatal("LAN address must target the bridge")
	}
	for name, data := range bridgeFiles(config.Bridge) {
		if strings.HasSuffix(name, ".network") && (strings.Contains(string(data), "\nAddress=") ||
			!strings.Contains(string(data), "\nBridge="+lanBridgeName+"\n")) {
			t.Fatalf("member file must only attach Layer 2: %s", name)
		}
	}
	if _, err := ParseManagedLAN(profile); err != nil {
		t.Fatal(err)
	}
}
