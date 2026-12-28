package network

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

// When networkd temporarily removes the last WAN address, Linux can
// choose another interface's address for ARP even with arp_announce=2.
// Start with an empty set. Address conflict detection still uses 0.0.0.0.
func foundationARPRule(id, device string) string {
	return fmt.Sprintf(`oifname %q arp saddr ip != 0.0.0.0 arp saddr ip != @valid drop comment "b5-%s"`, device, id)
}

func foundationARPCreate(id, device string) string {
	table := "debian_router_move_" + id
	return "create table arp " + table + "; add set arp " + table + " valid { type ipv4_addr; }; " +
		"add chain arp " + table + " outbound { type filter hook output priority -250; policy accept; }; " +
		"add rule arp " + table + " outbound " + foundationARPRule(id, device) + "; "
}

// Before changing or deleting a table on a retry, require the entire
// managed shape, including our interface, marker and at most one address.
func foundationARPState(body, id, device string) (netip.Addr, error) {
	var addr netip.Addr
	norm := strings.Join(strings.Fields(body), " ")
	head := "table arp debian_router_move_" + id + " { set valid { type ipv4_addr "
	tail := "} chain outbound { type filter hook output priority -250; policy accept; " + foundationARPRule(id, device) + " } }"
	if norm == head+tail {
		return addr, nil
	}
	start := head + "elements = { "
	end := " } " + tail
	value := strings.TrimSuffix(strings.TrimPrefix(norm, start), end)
	addr, err := netip.ParseAddr(value)
	if err != nil || !addr.Is4() || !addr.IsGlobalUnicast() || norm != start+addr.String()+end {
		return netip.Addr{}, ErrFoundation
	}
	return addr, nil
}

func (m *StaticWANManager) foundationARPRead(ctx context.Context, id string) (netip.Addr, error) {
	if !validStaticWANTransactionID(id) {
		return netip.Addr{}, ErrFoundation
	}
	body, err := m.runNetAdmin(ctx, "/usr/sbin/nft", "list", "table", "arp", "debian_router_move_"+id)
	if err != nil {
		return netip.Addr{}, err
	}
	return foundationARPState(body, id, roles.Active().WAN)
}

func (m *StaticWANManager) foundationARPAllow(ctx context.Context, id string, want netip.Addr) error {
	old, err := m.foundationARPRead(ctx, id)
	if err != nil || old == want {
		return err
	}
	table := "debian_router_move_" + id
	cmd := "flush set arp " + table + " valid; "
	if want.IsValid() {
		if !want.Is4() || !want.IsGlobalUnicast() {
			return ErrFoundation
		}
		cmd += "add element arp " + table + " valid { " + want.String() + " };"
	}
	if err = m.lanNetAdmin(ctx, "/usr/sbin/nft", cmd); err != nil {
		return err
	}
	if got, err := m.foundationARPRead(ctx, id); err != nil || got != want {
		return ErrFoundation
	}
	return nil
}

func foundationOnLink(p WanProfile) bool {
	if len(p.IPv4.Addresses) != 1 || len(p.IPv4.Gateways) != 1 || p.EffectiveDevice != roles.Active().WAN {
		return false
	}
	prefix, err := netip.ParsePrefix(p.IPv4.Addresses[0])
	return err == nil && prefix.Addr().Is4() && prefix.Addr().IsGlobalUnicast() &&
		pathGatewayUsable(pathHop{Device: p.EffectiveDevice, Gateway: p.IPv4.Gateways[0]}, []netip.Prefix{prefix})
}

// Do not release transit while neighbour resolution from the addressless
// interval is still INCOMPLETE. Reuse the routing owner's on-link check
// and NTF_USE requests, without clearing the neighbour table.
func (m *StaticWANManager) resolveFoundationWAN(ctx context.Context, id string, p WanProfile) error {
	if !foundationOnLink(p) {
		return ErrFoundation
	}
	prefix := netip.MustParsePrefix(p.IPv4.Addresses[0])
	if err := m.foundationARPAllow(ctx, id, prefix.Addr()); err != nil {
		return err
	}
	hop := pathHop{Device: p.EffectiveDevice, Gateway: p.IPv4.Gateways[0]}
	deadline, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	for {
		ready, err := m.pathReachable(deadline, hop)
		if err != nil || ready {
			return err
		}
		select {
		case <-deadline.Done():
			return ErrFoundation
		case <-time.After(200 * time.Millisecond):
		}
	}
}
