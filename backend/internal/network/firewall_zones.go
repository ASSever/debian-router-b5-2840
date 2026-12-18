package network

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const firewallZonesRevision = 1

var ErrFirewallZoneRevision = errors.New("firewall_zone_revision_conflict")

type FirewallZoneStatus struct {
	Name       string   `json:"name"`
	Interfaces []string `json:"interfaces"`
	Input      string   `json:"input"`
	Forward    string   `json:"forward"`
}

type firewallZones struct {
	lan        string
	wan        [3]string
	management string
}

func currentFirewallZones(lan LANConfig) firewallZones {
	assigned := roles.Active()
	return firewallZones{
		lan: lanDevice(&lan), wan: [3]string{assigned.WAN, roles.WANVLAN, roles.WANPPP}, management: assigned.Management,
	}
}

func (z firewallZones) status() []FirewallZoneStatus {
	links, _ := net.Interfaces()
	unknown := []string{}
	for _, link := range links {
		if link.Flags&net.FlagLoopback == 0 && link.Name != z.lan && link.Name != z.management && !slices.Contains(z.wan[:], link.Name) {
			unknown = append(unknown, link.Name)
		}
	}
	slices.Sort(unknown)
	return []FirewallZoneStatus{
		{Name: "lan", Interfaces: []string{z.lan}, Input: "allow", Forward: "wan"},
		{Name: "wan", Interfaces: z.wan[:], Input: "services", Forward: "reply_or_dnat"},
		{Name: "management", Interfaces: []string{z.management}, Input: "allow", Forward: "deny"},
		{Name: "unknown", Interfaces: unknown, Input: "local_policy", Forward: "local_policy"},
	}
}

func (z firewallZones) renderManaged(out *strings.Builder) {
	fmt.Fprintf(out, " set zoned_ingress { type ifname; elements = { %q, %q, \"lo\" }; }\n", z.lan, z.management)
}

func renderZoneInput(out *strings.Builder, lan LANConfig, ipv6 *RoutedIPv6) {
	address := netip.MustParsePrefix(lan.Address).Addr()
	fmt.Fprintf(out, "  iifname != @zoned_ingress ip daddr %s counter drop\n", address)
	if ipv6 != nil {
		fmt.Fprintf(out, "  iifname != @zoned_ingress ip6 daddr %s counter drop\n", ipv6.LANPrefix)
	}
}

func (m *StaticWANManager) installedFirewallZones(ctx context.Context) bool {
	return m.lanNetAdmin(ctx, "/usr/sbin/nft", "list", "set", "inet", firewallTable, "zoned_ingress") == nil
}

func (m *StaticWANManager) migrateFirewallZones(ctx context.Context, lan LANConfig, state *firewallState) (StaticWANTransaction, error) {
	if !m.firewallReady(ctx) || m.installedFirewallZones(ctx) {
		return StaticWANTransaction{}, ErrFirewallUnavailable
	}
	now := m.now()
	return m.startTransaction(ctx, staticWANRecord{FirewallExpiry: &now, FirewallZones: true}, m.firewallPath(), func() error {
		candidate := *state
		candidate.ZoneRevision = firewallZonesRevision
		if err := writeJSONFile(m.firewallPath(), &candidate); err != nil {
			return err
		}
		return m.installFirewallRules(ctx, lan)
	})
}

func (m *StaticWANManager) restoreFirewallZones(ctx context.Context, directory string, backup staticWANBackup) error {
	if !backup.OriginalExists {
		return ErrStaticWANTransaction
	}
	original, err := os.ReadFile(filepath.Join(directory, "original"))
	if err != nil {
		return err
	}
	content, err := os.ReadFile(filepath.Join(directory, "firewall.previous"))
	if err != nil {
		return err
	}
	if err := m.applyFirewallContent(ctx, content); err != nil {
		return err
	}
	return writeAtomicFile(m.firewallPath(), original, os.FileMode(backup.OriginalMode))
}
