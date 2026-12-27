package network

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/hostmetrics"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

type networkdPrefix struct {
	Prefix                []int
	PrefixLength          int
	PreferredLifetimeUSec *uint64
	ValidLifetimeUSec     *uint64
}

// IPv6Lease contains only observed delegation data. A nil lifetime means infinity.
type IPv6Lease struct {
	Prefix    string  `json:"prefix"`
	Preferred *uint64 `json:"preferred_seconds"`
	Valid     *uint64 `json:"valid_seconds"`
}

// networkd reports absolute CLOCK_BOOTTIME deadlines in microseconds,
// omitting infinite lifetimes. An explicit zero deprecates immediately.
func remainingSeconds(deadline *uint64, now uint64) *uint64 {
	if deadline == nil {
		return nil
	}
	var left uint64
	if *deadline > now {
		left = (*deadline - now) / 1_000_000
	}
	return &left
}

func (l *IPv6Lease) preferred() bool { return l != nil && (l.Preferred == nil || *l.Preferred > 0) }

func selectDelegation(prefixes []networkdPrefix, now uint64) *IPv6Lease {
	var result *IPv6Lease
	for _, p := range prefixes {
		ip := wanIPAddress(p.Prefix, 10)
		prefix := netip.PrefixFrom(ip, p.PrefixLength)
		if !routableIPv6(ip) || p.PrefixLength < 3 || p.PrefixLength > 64 || prefix != prefix.Masked() || ip.IsPrivate() && p.PrefixLength < 7 {
			continue
		}
		lease := &IPv6Lease{prefix.String(), remainingSeconds(p.PreferredLifetimeUSec, now), remainingSeconds(p.ValidLifetimeUSec, now)}
		if lease.Valid != nil && (*lease.Valid == 0 || lease.Preferred == nil || *lease.Preferred > *lease.Valid) {
			continue
		}
		if lease.preferred() {
			return lease
		}
		result = lease
	}
	return result
}

// A networkd reconfigure can remove foreign addresses. Refuse to take
// over links with an unrelated profile, drop-in or global IPv6 address.
func (m *StaticWANManager) checkAutoLinks(ctx context.Context) error {
	device := m.ipv6Device()
	lan, err := ManagedLAN(m.lanPath())
	if err != nil || lan == nil {
		return ErrRoutingResources
	}
	state, err := m.readIPv6Runtime()
	if err != nil {
		return err
	}
	var initial []ipv6Segment
	profiles := map[string]string{device: "", LANDevice(): m.lanPath()}
	for _, s := range vlanSegments(lan.Bridge) {
		profiles[vlanDevice(s.VID)] = m.segmentFile(s.VID)
		if state == nil || !state.Auto {
			initial = append(initial, ipv6Segment{VID: s.VID})
		}
	}
	if len(initial) > 0 {
		installed, err := m.segmentRules(ctx, initial)
		if err != nil || len(installed) != 0 {
			return ErrRoutingResources
		}
	}
	for dev, profile := range profiles {
		if dev == roles.WANPPP {
			if _, err := net.InterfaceByName(dev); err != nil {
				continue
			}
		}
		link, err := readWANNetwork(ctx, dev)
		if err != nil {
			return err
		}
		if dev != device && link.NetworkFile != profile || dev == device && !m.validIPv6Profile(device, link.NetworkFile) {
			return ErrRoutingResources
		}
		content, exists, _, err := readStaticWANFile(m.ipv6DropIn(link.NetworkFile))
		if err != nil || exists && !bytes.HasPrefix(content, []byte(ipv6Marker)) {
			return ErrRoutingResources
		}
		for _, path := range link.NetworkFileDropins {
			if path != m.ipv6DropIn(link.NetworkFile) {
				return ErrRoutingResources
			}
		}
		for _, a := range link.Addresses {
			if a.Family == 10 && a.ConfigSource == "foreign" && !wanIPAddress(a.Address, 10).IsLinkLocalUnicast() && !pppSLAAC(dev, a) {
				return ErrRoutingResources
			}
		}
	}
	return nil
}

func (m *StaticWANManager) ipv6WANPath(state *ipv6Runtime) string {
	switch state.device() {
	case roles.WANVLAN:
		return m.wanVLANPath(".network")
	case roles.WANPPP:
		return m.pppNetwork()
	}
	if state.Line {
		return wanLinePath(m.configPath)
	}
	return m.configPath
}

func autoWANProfile(path string) ([]byte, error) {
	base, err := readWANProfileFile(path)
	if err != nil {
		return nil, err
	}
	return renderAutoWANProfile(base), nil
}

func renderAutoWANProfile(base []byte) []byte {
	dhcp := "ipv6"
	for _, line := range strings.Split(string(base), "\n") {
		if strings.TrimSpace(line) == "DHCP=ipv4" {
			dhcp = "yes"
		}
	}
	return fmt.Appendf(nil, ipv6Marker+`[Network]
LinkLocalAddressing=ipv6
IPv6AcceptRA=yes
DHCP=%s

[IPv6AcceptRA]
RouteTable=24226
UseDNS=no
UseDomains=no
UseMTU=no

[DHCPv6]
WithoutRA=solicit
UseDelegatedPrefix=yes
UseDNS=no
UseDomains=no
`, dhcp)
}

func autoLANProfile(state *ipv6Runtime) []byte {
	if len(state.Segments) > 0 {
		return segmentProfile(state, state.Segments[0], false)
	}
	return segmentProfile(state, ipv6Segment{Prefix: state.Announced, Old: state.Withdrawn}, false)
}

func (m *StaticWANManager) loadedIPv6(link networkctlStatus, profile string, expected []byte) bool {
	path := m.ipv6DropIn(profile)
	if link.NetworkFile != profile || !slices.Equal(link.NetworkFileDropins, []string{path}) {
		return false
	}
	content, err := readWANProfileFile(path)
	return err == nil && bytes.Equal(content, expected)
}

func (m *StaticWANManager) delegation(ctx context.Context, state *ipv6Runtime) (*IPv6Lease, bool) {
	wan, err := readWANNetwork(ctx, state.device())
	if err != nil {
		return nil, false
	}
	path := m.ipv6WANPath(state)
	profile, err := autoWANProfile(path)
	uptime := hostmetrics.UptimeSeconds()
	if err != nil || !m.loadedIPv6(wan, path, profile) || uptime == nil || state.device() == roles.WANPPP && !hasIPv6CP(wan) {
		return nil, false
	}
	if wan.DHCPv6Client == nil {
		return nil, true
	}
	return selectDelegation(wan.DHCPv6Client.Prefixes, uint64(*uptime*1e6)), true
}

func (lease *IPv6Lease) subnet() string {
	if !lease.preferred() {
		return ""
	}
	prefix := netip.MustParsePrefix(lease.Prefix)
	return netip.PrefixFrom(prefix.Addr(), 64).String()
}

// Authorize a /64 only when the actual DHCP-PD address has passed DAD.
func (m *StaticWANManager) delegatedLAN(ctx context.Context, lease *IPv6Lease, lan networkctlStatus) *RoutedIPv6 {
	if !lease.preferred() {
		return nil
	}
	cfg := &RoutedIPv6{LANPrefix: lease.subnet()}
	address := cfg.lanAddress()
	for _, a := range lan.Addresses {
		if a.ConfigSource != "DHCP-PD" || a.Family != 10 || a.PrefixLength != 64 || wanIPAddress(a.Address, 10) != address.Addr() {
			continue
		}
		addresses, err := m.usableIPv6Addresses(ctx, LANDevice())
		if err == nil && slices.Contains(addresses, address) {
			return cfg
		}
	}
	return nil
}

func (m *StaticWANManager) firewallIPv6(ctx context.Context, c RoutingConfig) *RoutedIPv6 {
	if !c.IPv6Auto {
		if c.IPv6 == nil {
			return nil
		}
		cfg := *c.IPv6
		cfg.device = m.ipv6Device()
		return &cfg
	}
	state, err := m.readIPv6Runtime()
	if err != nil || state == nil || !state.Auto {
		return nil
	}
	lease, ok := m.delegation(ctx, state)
	if !ok || !lease.preferred() {
		return nil
	}
	lan, err := readWANNetwork(ctx, LANDevice())
	if err != nil || !m.loadedIPv6(lan, m.lanPath(), autoLANProfile(state)) {
		return nil
	}
	cfg := m.delegatedLAN(ctx, lease, lan)
	if cfg != nil {
		cfg.device = state.device()
		cfg.segments = m.observedSegments(ctx, state, lease)
	}
	return cfg
}

func autoFallback(r firewallRoute) bool {
	return r.Destination == "default" && r.Type == "unreachable" && r.Metric == 32767
}

func (m *StaticWANManager) autoGuard(ctx context.Context, device string) (bool, error) {
	rule, foreign, err := m.ipv6PolicyRule(ctx)
	if err != nil {
		return false, err
	}
	if foreign {
		return false, ErrRoutingResources
	}
	routes, err := m.ipv6Routes(ctx)
	if err != nil {
		return false, err
	}
	for _, r := range routes {
		if !autoFallback(r) && (r.Protocol != "ra" || r.Device != device) {
			return false, ErrRoutingResources
		}
	}
	if !slices.ContainsFunc(routes, autoFallback) {
		if err := m.lanNetAdmin(ctx, ipBinary, "-6", "route", "add", "unreachable", "default", "table", ipv6PolicyTable, "metric", "32767"); err != nil {
			return false, err
		}
	}
	if !rule {
		if err := m.lanNetAdmin(ctx, ipBinary, "-6", "rule", "add", "priority", ipv6PolicyTable, "iif", LANDevice(), "lookup", ipv6PolicyTable); err != nil {
			return false, err
		}
	}
	for _, r := range routes {
		if r.Protocol == "ra" && usableIPv6Default(r, device) {
			return true, nil
		}
	}
	return false, nil
}

func (m *StaticWANManager) syncAutoIPv6(ctx context.Context, state *ipv6Runtime) error {
	gateway, err := m.autoGuard(ctx, state.device())
	if err != nil {
		return err
	}
	path := m.ipv6WANPath(state)
	profile, err := autoWANProfile(path)
	if err != nil {
		return err
	}
	if err = m.syncIPv6Link(ctx, path, state.device(), profile, netip.Prefix{}); err != nil {
		return err
	}
	if err = m.enableIPv6Forwarding(ctx, state); err != nil {
		return err
	}
	lease, _ := m.delegation(ctx, state)
	config, err := m.readRouting()
	if err != nil {
		return err
	}
	plan, err := m.loadSubnetPlan(config.IPv6ULA)
	if err != nil {
		return err
	}
	now := m.now().Unix()
	changed := state.updateSegments(plan, lease, config.IPv6ULA, now)
	if state.updateAnnouncement(lease, gateway, now) || changed {
		if err := m.checkAutoLinks(ctx); err != nil {
			return err
		}
		if err := writeJSONFile(m.ipv6StatePath(), state); err != nil {
			return err
		}
	}
	return m.syncSegments(ctx, state, false)
}

func (s *ipv6Runtime) updateAnnouncement(lease *IPv6Lease, gateway bool, now int64) bool {
	next := lease.subnet()
	advertise := gateway && next != ""
	if next == s.Announced && advertise == s.DefaultRoute && (s.Withdrawn == "" || now < s.WithdrawUntil) {
		return false
	}
	if s.Announced != "" && s.Announced != next {
		s.Withdrawn = s.Announced
		s.WithdrawUntil = now + 30
	}
	if s.Withdrawn == next || now >= s.WithdrawUntil {
		s.Withdrawn = ""
	}
	s.Announced = next
	s.DefaultRoute = advertise
	return true
}

func (m *StaticWANManager) observeAutoIPv6(ctx context.Context, d *IPv6Diagnostics) bool {
	d.Delegation = "unknown"
	d.RAProfile = nil
	state, err := m.readIPv6Runtime()
	if err != nil || state == nil || !state.Auto {
		return false
	}
	lease, ok := m.delegation(ctx, state)
	if ok {
		d.Lease = lease
		switch {
		case lease == nil:
			d.Delegation = "waiting"
		case lease.preferred():
			d.Delegation = "delegated"
		default:
			d.Delegation = "deprecated"
		}
	}
	lan, err := readWANNetwork(ctx, LANDevice())
	d.Segments = m.observedSegments(ctx, state, lease)
	d.RAProfile = observedFlag(m.loadedIPv6(lan, m.lanPath(), autoLANProfile(state)), err)
	if !segmentsReady(d.Segments) || !ok || !lease.preferred() || !slices.Contains(d.LANPrefixes, lease.subnet()) || state.Announced != lease.subnet() {
		return false
	}
	applied, exists, _, err := readStaticWANFile(m.appliedFirewallPath())
	if err != nil || !exists || !bytes.Contains(applied, []byte("ip6 saddr "+lease.subnet()+" ct state ")) {
		return false
	}
	for _, s := range d.Segments {
		if s.Prefix != "" && !bytes.Contains(applied, []byte("ip6 saddr "+s.Prefix+" ct state ")) {
			return false
		}
	}
	return state.DefaultRoute && len(d.LANDefaults) > 0 && d.PolicyRule != nil && *d.PolicyRule && d.Forwarding != nil && *d.Forwarding &&
		d.FirewallTable != nil && *d.FirewallTable && d.RAProfile != nil && *d.RAProfile && m.delegatedLAN(ctx, lease, lan) != nil
}

// A provider may offer no PD. Confirm the guarded client in that case,
// without reporting working IPv6 or permitting a fabricated subnet.
func (m *StaticWANManager) autoReady(ctx context.Context) bool {
	d, _ := m.ipv6Diagnostics(ctx, nil)
	active := m.observeAutoIPv6(ctx, &d)
	routes, err := m.ipv6Routes(ctx)
	if err != nil || !slices.ContainsFunc(routes, autoFallback) || d.PolicyRule == nil || !*d.PolicyRule || d.Forwarding == nil || !*d.Forwarding || d.RAProfile == nil || !*d.RAProfile {
		return false
	}
	if !segmentsReady(d.Segments) {
		return false
	}
	if d.WAN == roles.WANPPP {
		return active
	}
	if d.Delegation == "waiting" || d.Delegation == "deprecated" {
		return true
	}
	return active
}
