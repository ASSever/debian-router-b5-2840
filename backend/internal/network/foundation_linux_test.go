package network

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

func TestCoordinatorFoundationMapping(t *testing.T) {
	names := roles.Resolver{WAN: "a", LAN: "b", Management: "c"}
	links := []Interface{
		{Name: "a", Hardware: &InterfaceHardware{Presence: "present", PhysicalWAN: true, DeviceID: "first"}},
		{Name: "b", Hardware: &InterfaceHardware{Presence: "present", PhysicalWAN: true, DeviceID: "second"}},
		{Name: "c", Hardware: &InterfaceHardware{Presence: "present"}},
	}
	if _, err := foundationPorts(names, links); err != nil {
		t.Fatal(err)
	}
	if _, err := foundationPorts(names, links[:2]); !errors.Is(err, ErrRoleDeviceChanged) {
		t.Fatal("missing management")
	}
	links[1].Hardware.DeviceID = "first"
	if _, err := foundationPorts(names, links); !errors.Is(err, ErrRoleDeviceChanged) {
		t.Fatal("ambiguous device")
	}
	links[1].Hardware.DeviceID = "second"
	links[1].Hardware.PhysicalWAN = false
	if _, err := foundationPorts(names, links); !errors.Is(err, ErrRoleDeviceChanged) {
		t.Fatal("foreign device")
	}
}

func TestCoordinatorFoundationDecision(t *testing.T) {
	m := &StaticWANManager{statePath: filepath.Join(t.TempDir(), "wan-static"), now: time.Now}
	id := strings.Repeat("a", 32)
	for range 2 {
		if err := m.PublishFoundation(id, 0); err != nil {
			t.Fatal(err)
		}
	}
	j, err := readTransactionJournal(m.statePath)
	if err != nil || j.Stage != confirmed || roleRevision(j) != 1 {
		t.Fatal(j, err)
	}
	if m.PublishFoundation(strings.Repeat("b", 32), 0) == nil || m.PublishFoundation("../invalid", 1) == nil {
		t.Fatal("stale or invalid")
	}
}

func TestBootGuardBeforeForwarding(t *testing.T) {
	m := &StaticWANManager{statePath: filepath.Join(t.TempDir(), "wan-static"), executable: "/opt/debian-router-b5-2840/releases/example/router-agent"}
	if (&StaticWANManager{statePath: staticWANStatePath}).vpnGuardPath() != "/var/lib/debian-router-agent/vpn-guard.json" {
		t.Fatal("guard root drift")
	}
	if err := os.WriteFile(m.vpnGuardPath(), nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"error", "off", "", "waiting", "ready"} {
		called := false
		m.run = func(_ context.Context, exe string, args ...string) (string, error) {
			if exe != "/usr/bin/systemd-run" || !strings.HasSuffix(strings.Join(args, " "), m.executable+" vpn-guard apply") {
				t.Fatal("unexpected privileged action")
			}
			called = true
			return state + "\n", nil
		}
		if err := m.ensureVPNGuard(t.Context()); !called || (err == nil) != (state == "waiting" || state == "ready") {
			t.Fatal(state, err)
		}
	}
}

func TestStrictStartupWithoutGuardBlocksForwarding(t *testing.T) {
	dir := t.TempDir()
	m := &StaticWANManager{statePath: filepath.Join(dir, "wan-static"), executable: "/opt/debian-router-b5-2840/releases/example/router-agent"}
	if err := os.WriteFile(filepath.Join(dir, "vpn-startup.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	m.run = func(_ context.Context, exe string, args ...string) (string, error) {
		calls++
		if exe != "/usr/bin/systemd-run" || !strings.HasSuffix(strings.Join(args, " "), m.executable+" vpn-guard apply") {
			t.Fatal("attempt to enable forwarding without protection")
		}
		return "error\n", nil
	}
	if err := m.enableForwarding(t.Context(), &firewallState{}); !errors.Is(err, ErrFirewallUnavailable) || calls != 1 || !m.vpnPortsReserved() {
		t.Fatal(err, calls)
	}
}

func TestCoordinatorFoundationBootSnapshot(t *testing.T) {
	link, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	m := &StaticWANManager{statePath: filepath.Join(t.TempDir(), "wan-static")}
	value, err := readInterfaceSetting("lo", "forwarding")
	if err != nil {
		t.Fatal(err)
	}
	old := "1"
	if value == "1" {
		old = "0"
	}
	state := &firewallState{Boot: "previous", Interfaces: map[string]forwardingSnapshot{"lo": {Index: link.Index, Forwarding: old}}}
	// A fake runner verifies that the new baseline is durable before sysctl.
	check := func() {
		boot, err := currentBoot()
		saved, readErr := m.readFirewall()
		if err != nil || readErr != nil || saved == nil || saved.Boot != boot || saved.Interfaces["lo"].Forwarding != value {
			t.Fatal("lost original flags")
		}
	}
	m.run = func(context.Context, string, ...string) (string, error) { check(); return "", nil }
	if err = m.enableForwarding(t.Context(), state, "lo"); err != nil {
		t.Fatal(err)
	}
	check()
}
