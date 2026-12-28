package network

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"os/exec"
	"reflect"
	"slices"
	"strings"
)

// Feed the rendered input through the parsers, without writing even a
// temporary profile. Commands never receive addresses or rules in argv.
func linkedSyntax(ctx context.Context, data []byte, binary string, args ...string) error {
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Stdin = bytes.NewReader(data)
	if cmd.Run() != nil {
		return ErrFoundation
	}
	return nil
}

func (m *StaticWANManager) checkLinkedSyntax(ctx context.Context, next ConfirmedNetwork) error {
	input, err := m.clientDNSInput(ctx)
	if err != nil {
		return err
	}
	conf := renderLANService(next.LAN, m.reservationPath(), next.DNS, m.clientForwarders(input, next.DNS))
	hosts := []byte("\ndhcp-hostsfile=" + m.reservationPath() + "\n")
	if !next.LAN.DHCPDisabled() && bytes.Count(conf, hosts) != 1 {
		return ErrReservationsUnavailable
	}
	conf = bytes.Replace(conf, hosts, []byte("\n"), 1)
	for line := range bytes.Lines(renderReservations(next.Reservations)) {
		conf = append(conf, "dhcp-host="...)
		conf = append(conf, line...)
	}
	if linkedSyntax(ctx, conf, "/usr/sbin/dnsmasq", "--test", "--conf-file=-") != nil {
		return ErrInvalidLANDNS
	}
	rules := renderLANAccess(next.LAN, next.DNS)
	if next.Enabled {
		policy, err := m.firewallFor(ctx, next.LAN, next.Rules, next.Routing)
		if err != nil {
			return err
		}
		rules = append(rules, policy...)
	}
	return linkedSyntax(ctx, rules, "/usr/bin/systemd-run", "--system", "--quiet", "--wait", "--pipe", "--collect",
		"--property=Type=oneshot", "--property=CapabilityBoundingSet=CAP_NET_ADMIN",
		"--property=NoNewPrivileges=yes", "--property=ProtectSystem=strict", "--property=ProtectHome=yes",
		"--property=RestrictAddressFamilies=AF_UNIX AF_NETLINK", "--property=TimeoutStartSec=5s",
		"--", "/usr/sbin/nft", "-c", "-f", "-")
}

func (m *StaticWANManager) prepareLinked(ctx context.Context, f *Foundation, c, next ConfirmedNetwork) error {
	if next.Enabled != c.Enabled || next.Zoned != c.Zoned || next.Routing.Backup != nil || next.Routing.IPv6Auto ||
		!reflect.DeepEqual(next.Routing.IPv6, c.Routing.IPv6) {
		return ErrFoundation
	}
	var err error
	if next.DNS, err = normalizeLANDNS(next.DNS); err != nil || lanUsesDNSAddress(next.LAN, next.DNS) {
		return ErrInvalidLANDNS
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return err
	}
	for _, addr := range addrs {
		prefix, err := netip.ParsePrefix(addr.String())
		if err != nil || next.DNS.uses(prefix.Addr().Unmap().String()) {
			return ErrInvalidLANDNS
		}
	}
	if next.Static != nil && next.DNS.uses(netip.MustParsePrefix(next.Static.Address).Addr().String()) {
		return ErrInvalidLANDNS
	}
	next.Rules.Revision = ruleRevision(c.Rules)
	if err = ValidateFirewallPolicyRequest(next.Rules); err != nil {
		return err
	}
	next.Rules.Revision = ""
	if next.Rules, err = normalizeFirewallRules(next.LAN, next.Rules); err != nil {
		return err
	}
	next.Routing.Revision = c.Routing.revision()
	if !next.Routing.ValidRequest() {
		return ErrInvalidRouting
	}
	if next.Routing, err = normalizeRouting(next.LAN, next.Routing); err != nil {
		return err
	}
	if !next.Enabled {
		if !reflect.DeepEqual(next.Routing, c.Routing) || !reflect.DeepEqual(next.Rules, c.Rules) {
			return ErrFirewallUnavailable
		}
	} else {
		if err = m.checkRouting(ctx, next.Routing); err != nil {
			return err
		}
		if err = m.checkStaticConflicts(ctx, next.Routing); err != nil {
			return err
		}
		if _, err = m.inspectPaths(ctx, len(next.Routing.Paths) > 0); err != nil {
			return err
		}
	}
	if err = m.captureLinked(f, c, next); err != nil {
		return err
	}
	if err = m.recheckLinkedBatch(ctx, *f); err != nil {
		return err
	}
	if err = m.checkLinkedSyntax(ctx, next); err != nil {
		return err
	}
	return m.CheckLinked(ctx, *f, c, false)
}

// Reuse the complete batch validator. At the final check dnsmasq is
// stopped, so read the lease file through its existing unprivileged reader.
func (m *StaticWANManager) recheckLinkedBatch(ctx context.Context, f Foundation) error {
	_, old, err := m.readReservations()
	if err != nil {
		return err
	}
	wanted := old
	for _, p := range f.Profiles {
		if p.Owner == "reservations" {
			if _, old, err = parseReservationFile(p.Before); err != nil {
				return err
			}
			if _, wanted, err = parseReservationFile(p.After); err != nil {
				return err
			}
		}
	}
	// Absence of the lease file is not proof of address availability.
	// An empty, unchanged list needs no assignment check on a new LAN.
	if len(old) == 0 && len(wanted) == 0 {
		return nil
	}
	leases, err := m.LANDHCPLeases(ctx)
	if err != nil || leases.SkippedRows != 0 || leases.SourceUpdatedAt == nil {
		return ErrReservationsUnavailable
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return err
	}
	base := reservationBase{zone: f.Binding.LAN, lan: f.LAN, entries: old, leases: leases.Entries, own: map[string]bool{}}
	for _, addr := range addrs {
		prefix, err := netip.ParsePrefix(addr.String())
		if err != nil {
			return err
		}
		base.own[prefix.Addr().Unmap().String()] = true
	}
	return base.checkLinkedReservations(f.NextLAN, wanted)
}

func (base reservationBase) checkLinkedReservations(lan LANConfig, wanted []DHCPReservation) error {
	subnet := (reservationBase{lan: lan}).subnet()
	b := ReservationBatch{Mode: "replace", Destructive: true, Target: &subnet, Items: make([]ReservationItem, 0, len(wanted))}
	for _, r := range wanted {
		b.Items = append(b.Items, ReservationItem{ID: ReservationID(r.MAC), MAC: r.MAC, Address: r.Address})
	}
	result, err := base.resolve(b)
	sorted := slices.Clone(wanted)
	slices.SortFunc(sorted, func(a, b DHCPReservation) int { return strings.Compare(a.MAC, b.MAC) })
	if err != nil || !result.Valid || !slices.Equal(sorted, result.Final) {
		return ErrReservationChanged
	}
	return nil
}

// Check the active service sockets, kernel chains, named rules and the
// actual policy lookup for a LAN source. Client observations are separate
// and required before confirmation, including after any subnet change.
func (m *StaticWANManager) CheckLinked(ctx context.Context, f Foundation, c ConfirmedNetwork, after bool) error {
	if !f.Linked {
		return nil
	}
	if err := m.checkLinkedFiles(f, after); err != nil {
		return err
	}
	if _, err := m.lanServiceSockets(ctx, c.LAN, !c.LAN.DHCPDisabled()); err != nil {
		return err
	}
	if after {
		if err := m.recheckLinkedBatch(ctx, f); err != nil {
			return err
		}
	}
	live, err := m.runNetAdmin(ctx, "/usr/sbin/nft", "-j", "list", "table", "inet", lanTable)
	if err != nil || !observedPolicy(renderLANAccess(c.LAN, c.DNS), []byte(live), false, c.DNS.RouterOnly) {
		return ErrFirewallUnavailable
	}
	if !c.Enabled {
		return nil
	}
	routing := c.Routing
	routing.IPv6 = m.firewallIPv6(ctx, routing)
	if err = m.checkInstalledRules(ctx, c.LAN, c.Rules, routing); err != nil {
		return err
	}
	uplink, ok := m.foundationUplink(ctx, c.Mode, c.Static, c.LAN)
	if !ok {
		return ErrFoundation
	}
	probe := func(src, dst, table string) bool {
		got := m.LookupRoute(ctx, RouteLookup{Source: src, Destination: dst})
		return got != nil && got.Type == "unicast" && got.Device == f.Binding.WAN && got.Table == table
	}
	if !probe(c.LAN.PoolStart, uplink.IPv4.Gateways[0], wanRouteTable) {
		return ErrRoutingGateway
	}
	if v6 := c.Routing.IPv6; v6 != nil {
		if !probe(v6.lanAddress().Addr().Next().String(), v6.WANGateway, ipv6PolicyTable) {
			return ErrRoutingGateway
		}
	}
	return nil
}
