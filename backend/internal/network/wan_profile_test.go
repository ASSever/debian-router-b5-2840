package network

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

func TestImportBaseWANProfile(t *testing.T) {
	device := roles.Active().WAN
	base := "[Match]\nName=" + device + "\n\n[Network]\n"
	static, err := RenderStaticWAN(StaticWANConfig{"192.0.2.2/24", "192.0.2.1", []string{"192.0.2.53"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		label, content, want string
	}{
		{"DHCP", base + "DHCP=ipv4\n\n[DHCPv4]\nRouteMetric=5000\n", "dhcp"},
		{"DHCP aliases are not guessed", base + "DHCP=yes\n", ""},
		{"static", string(static), "static"},
		{"empty static", base + "DHCP=no\n", ""},
		{"mixed", string(static) + "\n[Network]\nDHCP=ipv4\n", ""},
		{"foreign bridge", base + "DHCP=ipv4\nBridge=not-owned\n", ""},
		{"wrong port", strings.Replace(string(static), "Name="+device, "Name=other0", 1), ""},
	} {
		t.Run(tt.label, func(t *testing.T) {
			got, _ := importBaseWANProfile([]byte(tt.content), device)
			if got != tt.want {
				t.Fatalf("protocol %q, want %q", got, tt.want)
			}
		})
	}
}

func TestWANProfileObservation(t *testing.T) {
	var lease networkctlStatus
	if err := json.Unmarshal([]byte(`{
		"DHCPv4Client":{"Lease":{"LeaseTimestampUSec":42}},
		"Addresses":[{"Family":2,"Address":[192,0,2,2],"PrefixLength":24,"ConfigSource":"DHCPv4"},
		             {"Family":10,"Address":[32,1,13,184,0,0,0,0,0,0,0,0,0,0,0,2],"PrefixLength":64}],
		"Routes":[{"Family":2,"Table":254,"Type":1,"Gateway":[192,0,2,1]},
		          {"Family":2,"Table":100,"Type":1,"Gateway":[192,0,2,9]},
		          {"Family":2,"Table":254,"Type":1,"DestinationPrefixLength":24,"Gateway":[192,0,2,9]},
		          {"Family":10,"Table":254,"Type":1,"Gateway":[32,1,13,184,0,0,0,0,0,0,0,0,0,0,0,1]}],
		"DNS":[{"Family":2,"Address":[192,0,2,53]}]
	}`), &lease); err != nil {
		t.Fatal(err)
	}
	up, down := true, false
	cfg := StaticWANConfig{Address: "192.0.2.2/24", Gateway: "192.0.2.1"}
	static := lease
	static.Addresses = slices.Clone(lease.Addresses)
	static.Addresses[0].ConfigSource = "static"
	vlan := &wanVLANProfile{ID: 42, Priority: 3}
	for _, tt := range []struct {
		label                      string
		input                      wanProfileInput
		protocol, state, effective string
	}{
		{"DHCP", wanProfileInput{protocol: "dhcp", carrier: &up, physical: lease}, "dhcp", "leased", "eth0"},
		{"DHCP waiting", wanProfileInput{protocol: "dhcp", carrier: &up}, "dhcp", "waiting", "eth0"},
		{"DHCP over VLAN", wanProfileInput{protocol: "dhcp", carrier: &up, effective: lease, vlan: vlan}, "dhcp", "leased", roles.WANVLAN},
		{"static observed", wanProfileInput{protocol: "static", carrier: &up, static: cfg, physical: static}, "static", "configured", "eth0"},
		{"static not active with old DHCP lease", wanProfileInput{protocol: "static", carrier: &up, static: cfg, physical: lease}, "static", "waiting", "eth0"},
		{"static waiting", wanProfileInput{protocol: "static", carrier: &up, static: cfg}, "static", "waiting", "eth0"},
		{"PPPoE up", wanProfileInput{protocol: "pppoe", carrier: &up, effective: lease, pppoeConnected: true}, "pppoe", "connected", roles.WANPPP},
		{"PPPoE stale address after cable loss", wanProfileInput{protocol: "pppoe", carrier: &down, effective: lease, pppoeConnected: true}, "pppoe", "link_down", roles.WANPPP},
		{"PPPoE service inactive", wanProfileInput{protocol: "pppoe", carrier: &up, effective: lease}, "pppoe", "waiting", roles.WANPPP},
		{"external", wanProfileInput{foreign: true, carrier: &up, physical: lease}, "unknown", "unknown", ""},
		{"unsupported", wanProfileInput{carrier: &up}, "unsupported", "unknown", ""},
	} {
		t.Run(tt.label, func(t *testing.T) {
			got := observeWANProfile("eth0", tt.input)
			if got.Protocol != tt.protocol || got.State != tt.state || got.EffectiveDevice != tt.effective {
				t.Fatalf("unexpected observation: %+v", got)
			}
		})
	}
	got := observeWANProfile("eth0", wanProfileInput{protocol: "dhcp", carrier: &up, physical: lease})
	if !slices.Equal(got.IPv4.Gateways, []string{"192.0.2.1"}) ||
		!slices.Equal(got.IPv4.DNS, []string{"192.0.2.53"}) ||
		!slices.Equal(got.IPv6.Addresses, []string{"2001:db8::2/64"}) ||
		!slices.Equal(got.IPv6.Gateways, []string{"2001:db8::1"}) || !got.IPv6.DefaultRoute {
		t.Fatalf("unexpected IPv4/IPv6 settings: %+v", got)
	}
}

func TestImportWANPPPoEUsesOnlyCredentialFileMetadata(t *testing.T) {
	dir := t.TempDir()
	device := roles.Active().WAN
	base := filepath.Join(dir, "10-wan.network")
	manager := StaticWANManager{configPath: base, statePath: filepath.Join(dir, "wan-static")}
	const fixturePassword = "test-only-profile-credential"
	active := filepath.Join(dir, filepath.Base(pppoeActivePath))
	if err := os.Mkdir(active, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(active, "options"), []byte(fixturePassword), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(base, renderPPPoEPhysicalProfile(device), 0600); err != nil {
		t.Fatal(err)
	}
	down := false
	input := wanProfileInput{physical: networkctlStatus{NetworkFile: base}, carrier: &down}
	if err := manager.importWANProfile(context.Background(), &input, device); err != nil {
		t.Fatal(err)
	}
	result := observeWANProfile(device, input)
	raw, err := json.Marshal(result)
	if err != nil || result.Protocol != "pppoe" || result.State != "link_down" ||
		strings.Contains(string(raw), fixturePassword) {
		t.Fatal("expected a safe PPPoE observation with physical link down")
	}
}

func TestWANManagedIPv6DropIn(t *testing.T) {
	dir := t.TempDir()
	manager := StaticWANManager{
		configPath: filepath.Join(dir, "10-wan.network"),
		statePath:  filepath.Join(dir, "wan-static"),
	}
	config := RoutedIPv6{WANAddress: "2001:db8:1::2/64", WANGateway: "2001:db8:1::1", LANPrefix: "2001:db8:2::/64"}
	path := manager.ipv6DropIn(manager.configPath)
	if err := os.Mkdir(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := writeJSONFile(manager.routingPath(), RoutingConfig{IPv6: &config}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, renderWANIPv6(config), 0644); err != nil {
		t.Fatal(err)
	}
	link := networkctlStatus{NetworkFile: manager.configPath, NetworkFileDropins: []string{path}}
	if !manager.ownsWANIPv6DropIn(link) {
		t.Fatal("the routed IPv6 configuration generated by the agent must remain managed")
	}
	link.NetworkFileDropins = append(link.NetworkFileDropins, filepath.Join(dir, "99-external.conf"))
	if manager.ownsWANIPv6DropIn(link) {
		t.Fatal("an additional external drop-in must remain unsupported")
	}
	observed := wanIPProfile{}
	observeWANIPv6Policy(&observed, "wan0", []firewallRoute{
		{Destination: "default", Device: "wan0", Type: "unreachable"},
		{Destination: "default", Device: "lan0", Gateway: "2001:db8:2::1"},
		{Destination: "default", Device: "wan0", Gateway: config.WANGateway},
	})
	if !observed.DefaultRoute || !slices.Equal(observed.Gateways, []string{config.WANGateway}) {
		t.Fatalf("unexpected IPv6 policy observation: %+v", observed)
	}
}

// The PPPoE device is configured by pppd. Its direct default cannot be inferred
// from DHCP/networkd state or from the management route.
func TestObservePPPoEIPv4Default(t *testing.T) {
	status := wanIPProfile{}
	observePPPoEIPv4Default(&status, []firewallRoute{
		{Device: "wlp3s0", Destination: "default", Gateway: "192.0.2.1"},
		{Device: "ppp0", Destination: "default", Flags: []string{"linkdown"}},
	})
	if status.DefaultRoute {
		t.Fatal("management or inactive route shown as PPPoE default")
	}
	observePPPoEIPv4Default(&status, []firewallRoute{{Device: "ppp0", Destination: "default"}})
	if !status.DefaultRoute || len(status.Gateways) != 0 {
		t.Fatalf("direct PPPoE default not reflected: %+v", status)
	}
}
