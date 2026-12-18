package network

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
)

// nil means the observation failed. Empty lists mean a successful lookup
// found no usable address, prefix or default on the selected interface.
type IPv6Diagnostics struct {
	Segments      []IPv6SegmentStatus `json:"segments,omitempty"`
	Lease         *IPv6Lease          `json:"lease,omitempty"`
	WAN           string              `json:"wan"`
	WANAddresses  []string            `json:"wan_addresses"`
	WANDefaults   []string            `json:"wan_defaults"`
	LANDefaults   []string            `json:"lan_defaults"`
	LANPrefixes   []string            `json:"lan_prefixes"`
	Delegation    string              `json:"delegation"`
	PolicyRule    *bool               `json:"policy_rule"`
	Forwarding    *bool               `json:"forwarding"`
	RAProfile     *bool               `json:"ra_profile"`
	FirewallTable *bool               `json:"firewall_table"`
}

func observedFlag(value bool, err error) *bool {
	if err != nil {
		return nil
	}
	return &value
}

func ipv6Networks(addresses []netip.Prefix, err error, mask bool) []string {
	if err != nil {
		return nil
	}
	result := []string{}
	for _, p := range addresses {
		if !p.IsValid() || !routableIPv6(p.Addr()) {
			continue
		}
		if mask {
			p = p.Masked()
		}
		result = append(result, p.String())
	}
	return uniqueSorted(result)
}

func usableIPv6Default(r firewallRoute, device string) bool {
	if r.Device != device || r.Destination != "default" || (r.Type != "" && r.Type != "unicast") ||
		slices.Contains(r.Flags, "linkdown") || slices.Contains(r.Flags, "dead") {
		return false
	}
	if r.Gateway == "" {
		return true
	}
	ip, err := netip.ParseAddr(r.Gateway)
	return err == nil && ip.Is6() && !ip.Is4In6() && !ip.IsUnspecified() && !ip.IsMulticast() && ip.Zone() == ""
}

func (d *IPv6Diagnostics) defaults(routes []firewallRoute, err error) {
	if err != nil {
		return
	}
	d.WANDefaults, d.LANDefaults = []string{}, []string{}
	for _, r := range routes {
		if !usableIPv6Default(r, d.WAN) {
			continue
		}
		gateway := r.Gateway
		if gateway == "" {
			gateway = d.WAN
		}
		switch strings.Trim(string(r.Table), `"`) {
		case "", "main", "254":
			d.WANDefaults = append(d.WANDefaults, gateway)
		case ipv6PolicyTable:
			d.LANDefaults = append(d.LANDefaults, gateway)
		}
	}
	d.WANDefaults = uniqueSorted(d.WANDefaults)
	d.LANDefaults = uniqueSorted(d.LANDefaults)
}

func linkLocal(prefix netip.Prefix) bool {
	return prefix.IsValid() && prefix.Addr().IsLinkLocalUnicast()
}

// Keep the confirmation gate independent of networkd and nft inventory.
// A main-table route (including the management path) cannot satisfy it.
func (m *StaticWANManager) observeIPv6Path(ctx context.Context, config *RoutedIPv6) (IPv6Diagnostics, bool) {
	d := IPv6Diagnostics{WAN: m.ipv6Device(), Delegation: "not_requested"}
	wan, wanErr := m.usableIPv6Addresses(ctx, d.WAN)
	lan, lanErr := m.usableIPv6Addresses(ctx, LANDevice())
	d.WANAddresses = ipv6Networks(wan, wanErr, false)
	d.LANPrefixes = ipv6Networks(lan, lanErr, true)
	d.defaults(m.allIPv6Routes(ctx))
	rule, foreign, err := m.ipv6PolicyRule(ctx)
	d.PolicyRule = observedFlag(rule && !foreign, err)
	flag, err := readIPv6Flag("all", "forwarding")
	d.Forwarding = observedFlag(flag == "1", err)
	if config == nil || d.Forwarding == nil || !*d.Forwarding || d.PolicyRule == nil || !*d.PolicyRule {
		return d, false
	}
	prefix, err := netip.ParsePrefix(config.LANPrefix)
	return d, err == nil && prefix.Bits() == 64 &&
		slices.Contains(d.WANAddresses, config.WANAddress) && slices.Contains(lan, config.lanAddress()) &&
		slices.ContainsFunc(wan, linkLocal) && slices.ContainsFunc(lan, linkLocal) &&
		slices.Contains(d.LANDefaults, config.WANGateway)
}

func (m *StaticWANManager) ipv6Ready(ctx context.Context, config RoutedIPv6) bool {
	_, active := m.observeIPv6Path(ctx, &config)
	return active
}

// Check the selected networkd profile, not just a leftover file on disk.
// Only a client can confirm that advertisements actually arrived.
func (m *StaticWANManager) ipv6RAProfile(ctx context.Context, config *RoutedIPv6) *bool {
	if config == nil {
		return observedFlag(false, nil)
	}
	prefix, err := netip.ParsePrefix(config.LANPrefix)
	if err != nil || prefix.Bits() != 64 {
		return nil
	}
	raw, err := m.run(ctx, "/usr/bin/networkctl", "--json=short", "status", LANDevice())
	var link networkctlStatus
	if err != nil || json.Unmarshal([]byte(raw), &link) != nil || link.NetworkFile == "" {
		return nil
	}
	path := m.ipv6DropIn(m.lanPath())
	if link.NetworkFile != m.lanPath() || !slices.Contains(link.NetworkFileDropins, path) {
		return observedFlag(false, nil)
	}
	content, err := readWANProfileFile(path)
	return observedFlag(bytes.Equal(content, renderLANIPv6(*config)), err)
}

func (m *StaticWANManager) ipv6Diagnostics(ctx context.Context, config *RoutedIPv6) (IPv6Diagnostics, bool) {
	d, active := m.observeIPv6Path(ctx, config)
	d.RAProfile = m.ipv6RAProfile(ctx, config)
	d.FirewallTable = observedFlag(m.firewallTableExists(ctx))
	return d, active
}
