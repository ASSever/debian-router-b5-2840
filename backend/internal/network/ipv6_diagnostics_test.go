package network

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestIPv6DiagnosticsSeparateTables(t *testing.T) {
	var routes []firewallRoute
	err := json.Unmarshal([]byte(`[
 {"dst":"default","dev":"wifi","gateway":"fe80::a"},
 {"dst":"default","dev":"wan","gateway":"fe80::1"},
 {"dst":"default","dev":"wan","table":24226,"gateway":"fe80::2"},
 {"dst":"default","dev":"wan","table":"24226","type":"unreachable"},
 {"dst":"default","dev":"wan","table":"24226","gateway":"fe80::3","flags":["linkdown"]},
 {"dst":"default","dev":"wan","gateway":"fe80::4","flags":["dead"]},
 {"dst":"default","dev":"wan","table":"other","gateway":"fe80::5"},
 {"dst":"default","dev":"wan","gateway":"192.0.2.1"},
 {"dst":"2001:db8::/32","dev":"wan","gateway":"fe80::6"}
 ]`), &routes)
	if err != nil {
		t.Fatal(err)
	}
	d := IPv6Diagnostics{WAN: "wan"}
	d.defaults(routes, nil)
	if !slices.Equal(d.WANDefaults, []string{"fe80::1"}) || !slices.Equal(d.LANDefaults, []string{"fe80::2"}) {
		t.Fatalf("defaults: %+v", d)
	}
	d.defaults(routes[:2], nil)
	if d.LANDefaults == nil || len(d.LANDefaults) != 0 {
		t.Fatal("host default used for LAN")
	}
}

func TestIPv6DiagnosticsPartialObservation(t *testing.T) {
	m := StaticWANManager{run: func(_ context.Context, command string, args ...string) (string, error) {
		line := strings.Join(args, " ")
		switch {
		case strings.HasPrefix(line, "-6 -json address show dev "):
			if args[len(args)-1] == LANDevice() {
				return `[{"addr_info":[{"local":"fe80::1","prefixlen":64},{"local":"fd00::1","prefixlen":64,"dadfailed":true}]}]`, nil
			}
			return `[{"addr_info":[{"local":"fe80::2","prefixlen":64},{"local":"2001:db8::1","prefixlen":64,"tentative":true},{"local":"2001:db8::2","prefixlen":64}]}]`, nil
		case line == "-6 -json route show table all":
			return "", errors.New("route lookup failed")
		case line == "-6 -json rule show":
			return "[]", nil
		case strings.HasSuffix(line, "/usr/sbin/nft -j list tables"):
			return `{"nftables":[]}`, nil
		default:
			t.Fatalf("unexpected command %s %s", command, line)
			return "", nil
		}
	}}
	d, active := m.ipv6Diagnostics(context.Background(), nil)
	if active || !slices.Equal(d.WANAddresses, []string{"2001:db8::2/64"}) || d.LANPrefixes == nil || len(d.LANPrefixes) != 0 ||
		d.LANDefaults != nil || d.WANDefaults != nil || d.Delegation != "not_requested" || d.FirewallTable == nil || *d.FirewallTable {
		t.Fatalf("unexpected status %+v", d)
	}
}

func TestIPv6DiagnosticsRARequiresSelectedProfile(t *testing.T) {
	m := StaticWANManager{configPath: filepath.Join(t.TempDir(), "wan.network")}
	config := RoutedIPv6{WANAddress: "2001:db8:1::1/64", WANGateway: "fe80::1", LANPrefix: "2001:db8:2::/64"}
	path := m.ipv6DropIn(m.lanPath())
	if err := os.Mkdir(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, renderLANIPv6(config), 0644); err != nil {
		t.Fatal(err)
	}
	link := networkctlStatus{NetworkFile: m.lanPath()}
	m.run = func(context.Context, string, ...string) (string, error) {
		raw, err := json.Marshal(link)
		return string(raw), err
	}
	check := func(expected bool) {
		t.Helper()
		got := m.ipv6RAProfile(context.Background(), &config)
		if got == nil || *got != expected {
			t.Fatalf("expected selected RA profile %t", expected)
		}
	}
	check(false)
	link.NetworkFileDropins = []string{path}
	check(true)
	config.LANPrefix = "2001:db8:3::/64"
	check(false)
}
