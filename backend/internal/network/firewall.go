package network

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/vpn"
)

const (
	firewallTable     = "debian_router_edge"
	wanRouteTable     = "24224"
	wanPolicyPriority = 24224
	wanRouteMetric    = 10
	wanLinkMetric     = 11
)

var ErrFirewallUnavailable = errors.New("firewall_unavailable")

type FirewallStatus struct {
	Enabled      bool                  `json:"enabled"`
	WAN          string                `json:"wan,omitempty"`
	Pending      *StaticWANTransaction `json:"pending,omitempty"`
	ZoneRevision int                   `json:"zone_revision"`
	ZonesActive  bool                  `json:"zones_active"`
	Zones        []FirewallZoneStatus  `json:"zones,omitempty"`
}

type forwardingSnapshot struct {
	Index      int    `json:"index"`
	Forwarding string `json:"forwarding"`
	RPFilter   string `json:"rp_filter"`
}

type firewallState struct {
	Boot         string                        `json:"boot"`
	Interfaces   map[string]forwardingSnapshot `json:"interfaces"`
	ZoneRevision int                           `json:"zone_revision,omitempty"`
}

type firewallRoute struct {
	Scope       string          `json:"scope"`
	Protocol    string          `json:"protocol"`
	Device      string          `json:"dev"`
	Gateway     string          `json:"gateway"`
	Metric      int             `json:"metric"`
	Table       json.RawMessage `json:"table"`
	Destination string          `json:"dst"`
	Type        string          `json:"type"`
	Flags       []string        `json:"flags"`
}

func isFirewallWAN(name string) bool {
	return roles.Active().IsWAN(name)
}

func selectWANRoute(routes []firewallRoute) firewallRoute {
	var selected firewallRoute
	for _, route := range routes {
		if !isFirewallWAN(route.Device) || route.Destination != "default" ||
			route.Type != "" && route.Type != "unicast" {
			continue
		}
		unusable := false
		for _, flag := range route.Flags {
			unusable = unusable || flag == "dead" || flag == "linkdown"
		}
		if route.Gateway != "" {
			ip, err := netip.ParseAddr(route.Gateway)
			unusable = unusable || err != nil || !ip.Is4() || !isUsableIPv4(ip)
		}
		if !unusable && (selected.Device == "" || route.Metric < selected.Metric) {
			selected = route
		}
	}
	return selected
}

func renderFirewall(lan LANConfig, rules FirewallRules, ingress firewallIngress, ipv6 *RoutedIPv6, zoned bool) []byte {
	subnet := netip.MustParsePrefix(lan.Address).Masked()
	zones := currentFirewallZones(lan)
	var out strings.Builder
	extra := ""
	if ingress.Backup != "" {
		extra = ", " + strconv.Quote(ingress.Backup)
	}
	fmt.Fprintf(&out, `destroy table inet %[1]s
table inet %[1]s {
 set wan_devices {
  type ifname
  elements = { "%[2]s", "%[3]s", "%[4]s"%[5]s }
 }
`, firewallTable, zones.wan[0], zones.wan[1], zones.wan[2], extra)
	if zoned {
		zones.renderManaged(&out)
	}
	renderVLANFirewallSets(&out, lan)
	renderForwardCounters(&out, rules)
	if zoned && len(rules.Devices) > 0 {
		renderDeviceInternet(&out, lan, rules.Devices, time.Now(), deviceClockSynced())
	}
	if zoned {
		renderPolicySets(&out, rules.Policy, ipv6)
		renderPolicies(&out, lan, rules.Policy, ipv6, zones)
	}
	renderPaths(&out, lan, ingress.Paths, ingress.Excluded)
	renderForwardNAT(&out, rules, ingress, zones.lan, subnet.String())
	out.WriteString(`
 chain input {
  type filter hook input priority filter; policy accept;
`)
	if ingress.AutoIPv6 && len(vlanSegments(lan.Bridge)) > 0 {
		out.WriteString("  iifname @vlan_devices ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept\n  iifname @vlan_devices ip6 daddr fe80::/10 meta l4proto { tcp, udp } th dport 53 accept\n")
	}
	renderVLANFirewallInput(&out, lan)
	if zoned {
		renderZoneInput(&out, lan, ipv6)
	} else if ipv6 != nil {
		fmt.Fprintf(&out, "  ip6 daddr %s iifname != { %q, \"lo\" } counter drop\n", ipv6.LANPrefix, zones.lan)
	}
	out.WriteString(`
  iifname @wan_devices tcp dport { 22, 80, 443, 8080, 8081, 8443 } counter drop
  iifname @wan_devices ct state established,related accept
  iifname @wan_devices ip protocol udp udp sport 67 udp dport 68 accept
  iifname @wan_devices meta nfproto ipv6 udp sport 547 udp dport 546 accept
  iifname @wan_devices meta l4proto ipv6-icmp accept
  iifname @wan_devices counter drop
 }
 chain forward {
  type filter hook forward priority filter; policy accept;
`)
	if zoned {
		// Native LAN peers communicate on-link. Never send their traffic to the WAN
		// when the policy table lacks a local route, including after VLAN removal.
		fmt.Fprintf(&out, "  iifname %q oifname @wan_devices ip daddr %s counter drop\n", zones.lan, subnet)
	}
	renderSegmentGuards(&out, ipv6)
	if zoned && len(rules.Devices) > 0 {
		out.WriteString("  oifname @wan_devices ct direction original jump device_internet\n")
	}
	if zoned && len(rules.Policy) > 0 {
		out.WriteString("  jump zone_policy\n")
	}
	if ipv6 != nil {
		renderSegmentIPv6(&out, lan, ipv6, ipv6.output(zones.wan[0]))
	}
	renderVLANFirewallForward(&out, lan)
	renderForwardAllows(&out, rules, ingress, zones.lan, subnet.String())
	renderIPv6Forward(&out, ipv6, zones, zoned)
	if zoned {
		fmt.Fprintf(&out, "  iifname %q counter drop\n  oifname %q counter drop\n", zones.management, zones.management)
	}
	fmt.Fprintf(&out, `  iifname @wan_devices oifname "%[1]s" ct status dnat counter drop
  iifname "%[1]s" oifname @wan_devices ip saddr %[2]s ct state new,established,related counter accept
  iifname @wan_devices oifname "%[1]s" ip daddr %[2]s ct state established,related counter accept
  iifname "%[1]s" counter drop
  oifname "%[1]s" counter drop
  iifname @wan_devices counter drop
  oifname @wan_devices counter drop
 }
 chain postrouting {
  type nat hook postrouting priority srcnat; policy accept;
  iifname "%[1]s" oifname @wan_devices ip saddr %[2]s counter masquerade
`, zones.lan, subnet)
	if rules.hasHairpin() && len(ingress.IPv4) > 0 {
		fmt.Fprintf(&out, "  iifname %q oifname %q ip saddr %s ip daddr %s ct status dnat ct original ip daddr @forward_wan_ipv4 counter masquerade\n", zones.lan, zones.lan, subnet, subnet)
	}
	renderVLANFirewallNAT(&out, lan)
	out.WriteString(" }\n}\n")
	return []byte(out.String())
}

func (m *StaticWANManager) firewallPath() string {
	return filepath.Join(filepath.Dir(m.statePath), "firewall.json")
}

func (m *StaticWANManager) readFirewall() (*firewallState, error) {
	data, exists, _, err := readStaticWANFile(m.firewallPath())
	if err != nil || !exists {
		return nil, err
	}
	var state firewallState
	if err := json.Unmarshal(data, &state); err != nil || state.Boot == "" || state.Interfaces == nil ||
		state.ZoneRevision < 0 || state.ZoneRevision > firewallZonesRevision {
		return nil, errors.New("invalid firewall state")
	}
	return &state, nil
}

func currentBoot() (string, error) {
	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(data)), err
}

func (m *StaticWANManager) ipRoutes(ctx context.Context, args ...string) ([]firewallRoute, error) {
	output, err := m.run(ctx, "/usr/sbin/ip", append([]string{"-4", "-json", "route", "show"}, args...)...)
	if err != nil {
		return nil, err
	}
	var routes []firewallRoute
	err = json.Unmarshal([]byte(output), &routes)
	return routes, err
}

func (m *StaticWANManager) preferredWAN(ctx context.Context) (firewallRoute, error) {
	routes, err := m.ipRoutes(ctx, "default")
	if err != nil {
		return firewallRoute{}, err
	}
	return selectWANRoute(routes), nil
}

func (m *StaticWANManager) policyRuleStatus(ctx context.Context) (matching, foreign bool, err error) {
	output, err := m.run(ctx, "/usr/sbin/ip", "-4", "-json", "rule", "show")
	if err != nil {
		return false, false, err
	}
	var rules []struct {
		Priority int             `json:"priority"`
		Input    string          `json:"iif"`
		Table    json.RawMessage `json:"table"`
		Source   string          `json:"src"`
	}
	if err := json.Unmarshal([]byte(output), &rules); err != nil {
		return false, false, err
	}
	for _, rule := range rules {
		if rule.Priority != wanPolicyPriority {
			continue
		}
		own := rule.Input == LANDevice() && rule.Source == "all" &&
			strings.Trim(string(rule.Table), `"`) == wanRouteTable
		matching = matching || own
		foreign = foreign || !own
	}
	return matching, foreign, nil
}

func (m *StaticWANManager) policyRoutes(ctx context.Context) ([]firewallRoute, error) {
	routes, err := m.ipRoutes(ctx, "table", "all")
	if err != nil {
		return nil, err
	}
	var result []firewallRoute
	for _, route := range routes {
		if strings.Trim(string(route.Table), `"`) == wanRouteTable {
			result = append(result, route)
		}
	}
	return result, nil
}

func (m *StaticWANManager) firewallTableExists(ctx context.Context) (bool, error) {
	output, err := m.runNetAdmin(ctx, "/usr/sbin/nft", "-j", "list", "tables")
	if err != nil {
		return false, err
	}
	var inventory struct {
		Entries []struct {
			Table struct {
				Family string `json:"family"`
				Name   string `json:"name"`
			} `json:"table"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(output), &inventory); err != nil {
		return false, err
	}
	for _, entry := range inventory.Entries {
		if entry.Table.Family == "inet" && entry.Table.Name == firewallTable {
			return true, nil
		}
	}
	return false, nil
}

func (m *StaticWANManager) installFirewallRules(ctx context.Context, lan LANConfig) error {
	content, err := m.firewallContent(ctx, lan)
	if err != nil {
		return err
	}
	return m.applyFirewallContent(ctx, content)
}

func (m *StaticWANManager) firewallContent(ctx context.Context, lan LANConfig) ([]byte, error) {
	rules, err := m.readFirewallRules()
	if err != nil {
		return nil, err
	}
	rules, err = normalizeFirewallRules(lan, rules)
	if err != nil {
		return nil, err
	}
	routing, err := m.routingConfig(lan)
	if err != nil {
		return nil, err
	}
	return m.firewallFor(ctx, lan, rules, routing)
}

func (m *StaticWANManager) firewallFor(ctx context.Context, lan LANConfig, rules FirewallRules, routing RoutingConfig) ([]byte, error) {
	var err error
	var ingress firewallIngress
	if len(rules.Forwards) != 0 {
		ingress, err = m.forwardIngress(ctx)
		if err != nil {
			return nil, err
		}
	}
	state, err := m.readFirewall()
	if err != nil {
		return nil, err
	}
	if routing.Backup != nil {
		ingress.Backup = routing.Backup.Device
	}
	ingress.Paths = routing.Paths
	if len(routing.Paths) > 0 {
		ingress.Excluded, err = pathExclusions(lan, m.ipv6Device())
		if err != nil {
			return nil, err
		}
	}
	ingress.AutoIPv6 = routing.IPv6Auto
	return renderFirewall(lan, rules, ingress, m.firewallIPv6(ctx, routing), state != nil && state.ZoneRevision == firewallZonesRevision), nil
}

func (m *StaticWANManager) appliedFirewallPath() string {
	return filepath.Join(filepath.Dir(m.statePath), "firewall.nft")
}

func (m *StaticWANManager) applyFirewallContent(ctx context.Context, content []byte) error {
	path := m.appliedFirewallPath() + ".next"
	if err := writeAtomicFile(path, content, 0600); err != nil {
		return err
	}
	defer os.Remove(path)
	if err := m.lanNetAdmin(ctx, "/usr/sbin/nft", "-c", "-f", path); err != nil {
		return err
	}
	// Install the guard before enabling marking, including on a fresh boot.
	if bytes.Contains(content, []byte("chain pbr_select {")) {
		config, err := m.readRouting()
		if err != nil {
			return err
		}
		wan, err := m.preferredWAN(ctx)
		if err != nil {
			return err
		}
		if err = m.syncPaths(ctx, config.Paths, wan.Device, false); err != nil {
			return err
		}
	}
	if err := m.lanNetAdmin(ctx, "/usr/sbin/nft", "-f", path); err != nil {
		return err
	}
	m.notifyVPNRefresh()
	return os.Rename(path, m.appliedFirewallPath())
}

func (m *StaticWANManager) syncPolicyRoute(ctx context.Context, desired firewallRoute) error {
	routes, err := m.policyRoutes(ctx)
	if err != nil {
		return err
	}
	var fallback, matching, hasWAN bool
	for _, route := range routes {
		fallback = fallback || route.Type == "unreachable" && route.Destination == "default"
		if route.Metric == wanRouteMetric && route.Destination == "default" {
			hasWAN = true
			matching = route.Device == desired.Device && route.Gateway == desired.Gateway
		}
	}
	if !fallback {
		if err := m.lanNetAdmin(ctx, "/usr/sbin/ip", "-4", "route", "replace", "unreachable", "default",
			"table", wanRouteTable, "metric", "32767"); err != nil {
			return err
		}
	}
	if desired.Device == "" && hasWAN {
		if err := m.lanNetAdmin(ctx, "/usr/sbin/ip", "-4", "route", "del", "default", "table", wanRouteTable, "metric", "10"); err != nil {
			return err
		}
	}
	if desired.Device != "" && !matching {
		args := []string{"/usr/sbin/ip", "-4", "route", "replace", "default", "table", wanRouteTable, "metric", "10"}
		if desired.Gateway != "" {
			args = append(args, "via", desired.Gateway, "dev", desired.Device, "onlink")
		} else {
			args = append(args, "dev", desired.Device)
		}
		if err := m.lanNetAdmin(ctx, args...); err != nil {
			return err
		}
	}
	if !isFirewallWAN(desired.Device) {
		return m.syncPolicyWANLinks(ctx, "", routes)
	}
	return m.syncPolicyWANLinks(ctx, desired.Device, routes)
}

func linkDestination(destination string) string {
	if prefix, err := netip.ParsePrefix(destination); err == nil && prefix.Addr().Is4() && prefix.Bits() != 0 {
		return prefix.Masked().String()
	}
	if address, err := netip.ParseAddr(destination); err == nil && address.Is4() {
		return netip.PrefixFrom(address, 32).String()
	}
	return ""
}

func (m *StaticWANManager) syncPolicyWANLinks(ctx context.Context, device string, routes []firewallRoute) error {
	wanted := map[string]bool{}
	if device != "" {
		links, err := m.ipRoutes(ctx, "table", "main", "dev", device, "scope", "link")
		if err != nil {
			return err
		}
		for _, link := range links {
			if link.Type != "" && link.Type != "unicast" || slices.Contains(link.Flags, "linkdown") {
				continue
			}
			if destination := linkDestination(link.Destination); destination != "" {
				wanted[destination] = true
			}
		}
	}
	current := map[string]string{}
	metric := strconv.Itoa(wanLinkMetric)
	for _, route := range routes {
		destination := linkDestination(route.Destination)
		if route.Metric != wanLinkMetric || !isFirewallWAN(route.Device) || destination == "" {
			continue
		}
		if route.Gateway != "" || route.Protocol != "" && route.Protocol != "boot" {
			if wanted[destination] {
				return ErrRoutingResources
			}
			continue
		}
		if !wanted[destination] {
			if err := m.lanNetAdmin(ctx, "/usr/sbin/ip", "-4", "route", "del", destination,
				"dev", route.Device, "table", wanRouteTable, "metric", metric); err != nil {
				return err
			}
		} else {
			current[destination] = route.Device
		}
	}
	// Replies to clients on the WAN link must go to the client directly. The
	// LAN policy lookup cannot fall back to main, where Wi-Fi may share a subnet.
	for destination := range wanted {
		if current[destination] != device {
			if err := m.lanNetAdmin(ctx, "/usr/sbin/ip", "-4", "route", "replace", destination,
				"dev", device, "scope", "link", "table", wanRouteTable, "metric", metric); err != nil {
				return err
			}
		}
	}
	return nil
}

func readInterfaceSetting(name, key string) (string, error) {
	data, err := os.ReadFile(filepath.Join("/proc/sys/net/ipv4/conf", name, key))
	return strings.TrimSpace(string(data)), err
}

func (m *StaticWANManager) vpnGuardPath() string {
	return filepath.Join(filepath.Dir(m.statePath), filepath.Base(vpn.GuardPath))
}

func (m *StaticWANManager) vpnPortsReserved() bool {
	_, err := os.Lstat(m.vpnGuardPath())
	return !os.IsNotExist(err) || vpn.StartupPendingAt(filepath.Dir(m.statePath))
}

// A coordinator may enable forwarding before the agent's maintenance
// loop. Reconcile under CAP_NET_ADMIN in the same boot as the sysctl.
func (m *StaticWANManager) ensureVPNGuard(ctx context.Context) error {
	if _, err := os.Lstat(m.vpnGuardPath()); os.IsNotExist(err) {
		if !vpn.StartupGuardRequired(filepath.Dir(m.statePath)) {
			return nil
		}
	} else if err != nil {
		return ErrFirewallUnavailable
	}
	snapshot := roles.InstalledSnapshot(m.executable)
	if snapshot == "" {
		return ErrFirewallUnavailable
	}
	state, err := m.runNetAdminWithProperties(ctx, []string{"--property=ReadWritePaths=/run/lock"},
		filepath.Join(filepath.Dir(snapshot), "router-agent"), "vpn-guard", "apply")
	switch strings.TrimSpace(state) {
	case "ready", "waiting":
		return err
	default:
		return ErrFirewallUnavailable
	}
}

func (m *StaticWANManager) enableForwarding(ctx context.Context, state *firewallState, names ...string) error {
	// Never rely on the optional worker winning the boot race with forwarding.
	if _, err := os.Lstat(filepath.Join(filepath.Dir(m.statePath), "managed-proxy.json")); !os.IsNotExist(err) {
		snapshot := roles.InstalledSnapshot(m.executable)
		if snapshot == "" {
			return ErrFirewallUnavailable
		}
		if _, err := m.runNetAdminWithProperties(ctx, nil, filepath.Join(filepath.Dir(snapshot), "router-agent"), "transparent", "service", "shield"); err != nil {
			return ErrFirewallUnavailable
		}
	}
	if err := m.ensureVPNGuard(ctx); err != nil {
		return err
	}
	allRPF, err := readInterfaceSetting("all", "rp_filter")
	if err != nil {
		return err
	}
	// A coordinator can restore a profile during boot, before the agent's
	// maintenance loop. Reset old interface indices before the first sysctl
	// and persist this boot's original values in the same owner snapshot.
	boot, err := currentBoot()
	if err != nil || boot == "" {
		return ErrFirewallUnavailable
	}
	var settings []string
	changed := state.Boot != boot
	if changed {
		state.Boot = boot
		state.Interfaces = map[string]forwardingSnapshot{}
	}
	for _, name := range names {
		if name == "" {
			continue
		}
		link, err := net.InterfaceByName(name)
		if err != nil {
			return err
		}
		forward, err := readInterfaceSetting(name, "forwarding")
		if err != nil {
			return err
		}
		rpf, err := readInterfaceSetting(name, "rp_filter")
		if err != nil {
			return err
		}
		if state.Interfaces[name].Index != link.Index {
			state.Interfaces[name] = forwardingSnapshot{Index: link.Index, Forwarding: forward, RPFilter: rpf}
			changed = true
		}
		if forward != "1" {
			settings = append(settings, "net.ipv4.conf."+name+".forwarding=1")
		}
		if isFirewallWAN(name) && rpf != "2" && (allRPF == "1" || rpf == "1") {
			settings = append(settings, "net.ipv4.conf."+name+".rp_filter=2")
		}
	}
	if changed {
		if err := writeJSONFile(m.firewallPath(), state); err != nil {
			return err
		}
	}
	if len(settings) == 0 {
		return nil
	}
	return m.lanNetAdmin(ctx, append([]string{"/usr/sbin/sysctl", "-q", "-w"}, settings...)...)
}

// VPNRefresh coalesces real firewall replacements and repairs of the
// base routing rule. Steady-state polling must not restart a failed VPN.
func (m *StaticWANManager) VPNRefresh() <-chan struct{} { return m.vpnRefresh }

func (m *StaticWANManager) notifyVPNRefresh() {
	select {
	case m.vpnRefresh <- struct{}{}:
	default:
	}
}

func (m *StaticWANManager) syncFirewallRoute(ctx context.Context, state *firewallState) error {
	route, err := m.preferredWAN(ctx)
	if err != nil {
		return err
	}
	if err := m.syncClientRoute(ctx, route); err != nil {
		return err
	}
	rule, foreign, err := m.policyRuleStatus(ctx)
	if err != nil {
		return err
	}
	if foreign {
		return errors.New("reserved routing rule priority is in use")
	}
	if !rule {
		if err := m.lanNetAdmin(ctx, "/usr/sbin/ip", "-4", "rule", "add", "priority", strconv.Itoa(wanPolicyPriority),
			"iif", LANDevice(), "lookup", wanRouteTable); err != nil {
			return err
		}
		m.notifyVPNRefresh()
	}
	if err := m.enableForwarding(ctx, state, LANDevice(), route.Device); err != nil {
		return err
	}
	lan, err := ManagedLAN(m.lanPath())
	if err != nil {
		return err
	}
	if lan == nil {
		return ErrFirewallUnavailable
	}
	if err := m.syncVLANSwitchRoutes(ctx, *lan); err != nil {
		return err
	}
	if err := m.syncVLANRules(ctx, lan.Bridge); err != nil {
		return err
	}
	config, err := m.routingConfig(*lan)
	if err != nil {
		return err
	}
	return m.syncRouting(ctx, config, route.Device)
}

func (m *StaticWANManager) ApplyFirewall(ctx context.Context, zoneRevision *int) (StaticWANTransaction, error) {
	var txn StaticWANTransaction
	err := withFileLock(wanLockPath(m.statePath), func() error {
		if err := requireStableNetwork(m.statePath); err != nil {
			return err
		}
		lan, err := ManagedLAN(m.lanPath())
		if err != nil {
			return err
		}
		if lan == nil {
			return ErrFirewallUnavailable
		}
		state, err := m.readFirewall()
		if err != nil {
			return err
		}
		if zoneRevision != nil {
			if state == nil || state.ZoneRevision != *zoneRevision || state.ZoneRevision != 0 {
				return ErrFirewallZoneRevision
			}
			txn, err = m.migrateFirewallZones(ctx, *lan, state)
			return err
		}
		if state != nil {
			return ErrFirewallUnavailable
		}
		route, err := m.preferredWAN(ctx)
		if err != nil || route.Device == "" {
			return ErrFirewallUnavailable
		}
		exists, err := m.firewallTableExists(ctx)
		if err != nil || exists {
			return ErrFirewallUnavailable
		}
		rule, foreign, err := m.policyRuleStatus(ctx)
		if err != nil || rule || foreign {
			return ErrFirewallUnavailable
		}
		routes, err := m.policyRoutes(ctx)
		if err != nil || len(routes) > 0 {
			return ErrFirewallUnavailable
		}
		boot, err := currentBoot()
		if err != nil {
			return err
		}
		now := m.now()
		txn, err = m.startTransaction(ctx, staticWANRecord{FirewallExpiry: &now}, m.firewallPath(), func() error {
			state := firewallState{Boot: boot, Interfaces: map[string]forwardingSnapshot{}, ZoneRevision: firewallZonesRevision}
			if err := writeJSONFile(m.firewallPath(), &state); err != nil {
				return err
			}
			if err := m.installFirewallRules(ctx, *lan); err != nil {
				return err
			}
			return m.syncFirewallRoute(ctx, &state)
		})
		return err
	})
	return txn, err
}

func (m *StaticWANManager) FirewallStatus(ctx context.Context) (FirewallStatus, error) {
	var result FirewallStatus
	err := withFileLock(wanLockPath(m.statePath), func() error {
		state, err := m.readFirewall()
		if err != nil {
			return err
		}
		result.Enabled = state != nil
		if state != nil {
			lan, err := ManagedLAN(m.lanPath())
			if err != nil {
				return err
			}
			if lan != nil {
				result.ZoneRevision = state.ZoneRevision
				result.ZonesActive = state.ZoneRevision == firewallZonesRevision && m.installedFirewallZones(ctx)
				result.Zones = currentFirewallZones(*lan).status()
			}
		}
		route, err := m.preferredWAN(ctx)
		if err != nil {
			return err
		}
		result.WAN = route.Device
		if config, err := m.readRouting(); err == nil && config.Backup != nil {
			b := config.Backup
			if status := m.backupStatus(ctx, b); status != nil {
				if status.Active == "backup" {
					result.WAN = b.Device
				} else if status.Active == "offline" {
					result.WAN = ""
				}
			} else {
				result.WAN = ""
			}
			for i, z := range result.Zones {
				if z.Name == "wan" {
					result.Zones[i].Interfaces = append(z.Interfaces, b.Device)
				}
				if z.Name == "unknown" {
					result.Zones[i].Interfaces = slices.DeleteFunc(z.Interfaces, func(d string) bool { return d == b.Device })
				}
			}
		}
		entries, err := os.ReadDir(m.statePath)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if !entry.IsDir() || !validStaticWANTransactionID(entry.Name()) {
				continue
			}
			_, record, err := m.loadTransaction(entry.Name())
			if err == nil && record.FirewallExpiry != nil {
				result.Pending = &StaticWANTransaction{ID: entry.Name(), ExpiresAt: *record.FirewallExpiry}
				break
			}
		}
		return nil
	})
	return result, err
}

func (m *StaticWANManager) firewallReady(ctx context.Context) bool {
	state, err := m.readFirewall()
	if err != nil || state == nil {
		return false
	}
	route, err := m.preferredWAN(ctx)
	if err != nil || route.Device == "" {
		return false
	}
	routes, err := m.policyRoutes(ctx)
	if err != nil {
		return false
	}
	rule, foreign, err := m.policyRuleStatus(ctx)
	if err != nil || !rule || foreign {
		return false
	}
	for _, name := range []string{LANDevice(), route.Device} {
		if value, err := readInterfaceSetting(name, "forwarding"); err != nil || value != "1" {
			return false
		}
	}
	for _, candidate := range routes {
		if candidate.Destination == "default" && candidate.Device == route.Device &&
			candidate.Gateway == route.Gateway && candidate.Metric == wanRouteMetric {
			exists, err := m.firewallTableExists(ctx)
			return err == nil && exists && (state.ZoneRevision == 0 || m.installedFirewallZones(ctx))
		}
	}
	return false
}

func (m *StaticWANManager) DisableFirewall(ctx context.Context) error {
	return withFileLock(wanLockPath(m.statePath), func() error {
		if err := requireStableNetwork(m.statePath); err != nil {
			return err
		}
		lan, err := ManagedLAN(m.lanPath())
		if err != nil {
			return err
		}
		if vlanPlan(bridgeOf(lan)) != nil {
			return ErrLANVLANConflict
		}
		if c, err := m.readRouting(); err != nil || c.Backup != nil {
			return ErrRoutingResources
		}
		return m.restoreFirewall(ctx)
	})
}

func (m *StaticWANManager) restoreFirewall(ctx context.Context) error {
	state, err := m.readFirewall()
	if err != nil || state == nil {
		return err
	}
	if err := m.syncIPv6(ctx, nil, nil); err != nil {
		return err
	}
	boot, err := currentBoot()
	if err != nil {
		return err
	}
	var settings []string
	if boot == state.Boot {
		for name, old := range state.Interfaces {
			if name != roles.Active().LAN && name != lanBridgeName && !isFirewallWAN(name) {
				return errors.New("unexpected interface in firewall snapshot")
			}
			if (old.Forwarding != "0" && old.Forwarding != "1") || (old.RPFilter != "0" && old.RPFilter != "1" && old.RPFilter != "2") {
				return errors.New("invalid saved forwarding settings")
			}
			link, err := net.InterfaceByName(name)
			if err == nil && link.Index == old.Index {
				settings = append(settings, "net.ipv4.conf."+name+".forwarding="+old.Forwarding, "net.ipv4.conf."+name+".rp_filter="+old.RPFilter)
			}
		}
	}
	if len(settings) > 0 {
		if err := m.lanNetAdmin(ctx, append([]string{"/usr/sbin/sysctl", "-q", "-w"}, settings...)...); err != nil {
			return err
		}
	}
	rule, _, err := m.policyRuleStatus(ctx)
	if err != nil {
		return err
	}
	if rule {
		if err := m.lanNetAdmin(ctx, "/usr/sbin/ip", "-4", "rule", "del", "priority", strconv.Itoa(wanPolicyPriority),
			"iif", LANDevice(), "lookup", wanRouteTable); err != nil {
			return err
		}
	}
	routes, err := m.policyRoutes(ctx)
	if err != nil {
		return err
	}
	if len(routes) > 0 {
		if err := m.releasePolicyRoutes(ctx, "-4", wanRouteTable, routes); err != nil {
			return err
		}
	}
	if err := m.lanNetAdmin(ctx, "/usr/sbin/nft", "destroy", "table", "inet", firewallTable); err != nil {
		return err
	}
	if err := m.syncPaths(ctx, nil, "", true); err != nil {
		return err
	}
	if err := removeRegularFile(filepath.Join(filepath.Dir(m.statePath), "firewall.nft")); err != nil {
		return err
	}
	return removeRegularFile(m.firewallPath())
}

// A first activation may reconfigure both links for a saved IPv6 profile.
// networkd can remove both policy rules after the tables are populated.
// Reconcile the candidate while the independent rollback is still armed.
// A zone migration only owns the filter and must not touch routing.
func (m *StaticWANManager) refreshFirewallActivation(ctx context.Context, record staticWANRecord) error {
	if record.FirewallZones {
		return nil
	}
	if record.FirewallExpiry == nil || !m.now().Before(*record.FirewallExpiry) || record.FirewallRules || record.Routing {
		return ErrStaticWANTransaction
	}
	state, err := m.readFirewall()
	if err != nil {
		return err
	}
	if state == nil || state.ZoneRevision != firewallZonesRevision || !m.installedFirewallZones(ctx) {
		return ErrFirewallUnavailable
	}
	return m.syncFirewallRoute(ctx, state)
}

// MaintainFirewall tracks WAN DHCP, static and point-to-point route changes.
func (m *StaticWANManager) MaintainFirewall(ctx context.Context) {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		task, cancel := context.WithTimeout(ctx, 12*time.Second)
		err := withFileLock(wanLockPath(m.statePath), func() error {
			if err := requireStableNetwork(m.statePath); err != nil {
				if !errors.Is(err, ErrStaticWANPending) {
					return err
				}
				journal, journalErr := readTransactionJournal(m.statePath)
				if journalErr != nil {
					return journalErr
				}
				if journal == nil || journal.Stage != pending {
					return nil
				}
				if journal.Kind == "pppoe" && !m.now().Before(journal.Deadline) {
					return nil
				}
				if journal.Kind == "routing" && m.now().Before(journal.Deadline) {
					if m.ipv6Device() != roles.Active().WAN {
						if err := m.syncWANForwarders(task); err != nil {
							return err
						}
					}
					routing, err := m.readRouting()
					if err != nil {
						return err
					}
					// A networkd reload can remove the agent's policy rules.
					// Reconcile both families during static IPv6 confirmation too.
					if !routing.IPv6Auto && routing.IPv6 == nil {
						// Leaving auto can restart DHCPv4 as well. Refresh only
						// the IPv4 path until the user confirms the new profile.
						route, err := m.preferredWAN(task)
						if err != nil {
							return err
						}
						if err := m.syncClientRoute(task, route); err != nil {
							return err
						}
						return m.syncPaths(task, routing.Paths, route.Device, true)
					}
					if err := m.refreshPendingDeviceSchedule(task); err != nil {
						return err
					}
					state, err := m.readFirewall()
					if err != nil || state == nil {
						return err
					}
					return m.syncFirewallRoute(task, state)
				}
				if journal.Kind == "firewall-rules" && m.now().Before(journal.Deadline) {
					return m.refreshPendingDeviceSchedule(task)
				}
				if journal.Kind == "firewall" && m.now().Before(journal.Deadline) {
					_, record, err := m.loadTransaction(journal.ID)
					if err != nil {
						return err
					}
					return m.refreshFirewallActivation(task, record)
				}
				if journal.Kind != "roles" && journal.Kind != "pppoe" {
					active, err := m.pendingWANModeChange(journal)
					if err != nil || !active {
						return err
					}
				}
			}
			if err := m.syncWANForwarders(task); err != nil {
				log.Printf("refresh WAN DNS forwarders: %v", err)
			}
			state, err := m.readFirewall()
			if err != nil || state == nil {
				return err
			}
			exists, err := m.firewallTableExists(task)
			if err != nil {
				return err
			}
			lan, err := ManagedLAN(m.lanPath())
			if err != nil {
				return err
			}
			if lan == nil {
				return ErrFirewallUnavailable
			}
			content, err := m.firewallContent(task, *lan)
			if err != nil {
				return err
			}
			applied, _, _, err := readStaticWANFile(m.appliedFirewallPath())
			if err != nil {
				return err
			}
			if !exists || !bytes.Equal(content, applied) {
				if err := m.applyFirewallContent(task, content); err != nil {
					return err
				}
			}
			return m.syncFirewallRoute(task, state)
		})
		cancel()
		if err != nil && ctx.Err() == nil {
			log.Printf("refresh firewall routing: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
