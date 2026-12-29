package network

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

func (m *StaticWANManager) validateVLANTransition(ctx context.Context, old, next *LANBridge, upstream []upstreamPrefix) error {
	if !sameLANBridge(old, next) {
		if _, err := os.Lstat(m.vpnGuardPath()); !os.IsNotExist(err) {
			return ErrLANVLANConflict
		}
	}
	if vlanPlan(old) != nil || vlanPlan(next) != nil {
		held, err := m.RoleLANHeld()
		if err != nil {
			return err
		}
		if held {
			return ErrLANVLANConflict
		}
		output, err := m.runNetAdmin(ctx, "/usr/sbin/nft", "list", "tables")
		if err != nil {
			return err
		}
		if slices.Contains(strings.Split(strings.TrimSpace(output), "\n"), "table inet "+lanVLANGuard) {
			return ErrLANVLANConflict
		}
	}
	if vlanPlan(next) == nil {
		return nil
	}
	// Enable the established bridge first so the native LAN has an already
	// confirmed endpoint throughout the VLAN transaction.
	if old == nil || !bridgeMatches(old) || !slices.Equal(old.Members, next.Members) {
		return ErrLANVLANConflict
	}
	state, err := m.readFirewall()
	if err != nil {
		return err
	}
	if state == nil || state.ZoneRevision != firewallZonesRevision || !m.installedFirewallZones(ctx) {
		return ErrLANVLANConflict
	}
	routing, err := m.readRouting()
	if err != nil {
		return err
	}
	for _, s := range next.VLAN.Segments {
		subnet := netip.MustParsePrefix(s.Address).Masked()
		for _, other := range upstream {
			if subnet.Overlaps(other.subnet) {
				return ErrLANSegmentOverlap
			}
		}
		for _, route := range routing.Routes {
			prefix, err := netip.ParsePrefix(route.Destination)
			if err == nil && prefix.Overlaps(subnet) {
				return ErrLANSegmentOverlap
			}
		}
		known := slices.ContainsFunc(vlanSegments(old), func(prior LANVLANSegment) bool { return prior.VID == s.VID })
		if _, err := net.InterfaceByName(vlanDevice(s.VID)); err == nil && (!known || !m.vlanLink(ctx, s)) {
			return ErrLANVLANConflict
		}
		rule, err := m.vlanRule(ctx, s.VID)
		if err != nil || rule && !known {
			return ErrLANVLANConflict
		}
	}
	return nil
}

func (m *StaticWANManager) vlanRule(ctx context.Context, vid int) (bool, error) {
	output, err := m.run(ctx, ipBinary, "-4", "-json", "rule", "show")
	if err != nil {
		return false, err
	}
	var rules []struct {
		Priority int             `json:"priority"`
		Source   string          `json:"src"`
		Device   string          `json:"iif"`
		Table    json.RawMessage `json:"table"`
	}
	if err := json.Unmarshal([]byte(output), &rules); err != nil {
		return false, err
	}
	found := false
	for _, rule := range rules {
		if rule.Priority != lanVLANPriority+vid {
			continue
		}
		if found || rule.Source != "all" || rule.Device != vlanDevice(vid) || strings.Trim(string(rule.Table), "\"") != wanRouteTable {
			return false, ErrLANVLANConflict
		}
		found = true
	}
	return found, nil
}

func (m *StaticWANManager) syncVLANRules(ctx context.Context, b *LANBridge) error {
	if vlanPlan(b) != nil {
		if _, err := os.Lstat(m.vpnGuardPath()); !os.IsNotExist(err) {
			return ErrLANVLANConflict
		}
	}
	for _, s := range vlanSegments(b) {
		found, err := m.vlanRule(ctx, s.VID)
		if err != nil {
			return err
		}
		if !found {
			if err := m.lanNetAdmin(ctx, ipBinary, "-4", "rule", "add", "priority", vlanPriority(s.VID),
				"iif", vlanDevice(s.VID), "lookup", wanRouteTable); err != nil {
				return err
			}
		}
		device := vlanDevice(s.VID)
		forwarding, err := readInterfaceSetting(device, "forwarding")
		if err != nil {
			return err
		}
		if forwarding != "1" {
			if err := m.lanNetAdmin(ctx, "/usr/sbin/sysctl", "-q", "-w", "net/ipv4/conf/"+device+"/forwarding=1"); err != nil {
				return err
			}
		}
	}
	return nil
}

// These are connected segment routes in the managed WAN-policy table, where
// the default WAN route would otherwise also be selected for local destinations.
const vlanLinkRouteMetric = "12"

func (m *StaticWANManager) syncVLANSwitchRoutes(ctx context.Context, lan LANConfig) error {
	type linkRoute struct{ prefix, device string }
	var wanted []linkRoute
	segments := vlanSegments(lan.Bridge)
	rules, err := m.readFirewallRules()
	if err != nil {
		return err
	}
	// DNAT and the reverse SNAT lookup both run before LAN policy routing.
	if len(segments) > 0 || rules.hasHairpin() {
		wanted = append(wanted, linkRoute{netip.MustParsePrefix(lan.Address).Masked().String(), lanDevice(&lan)})
		for _, segment := range segments {
			wanted = append(wanted, linkRoute{netip.MustParsePrefix(segment.Address).Masked().String(), vlanDevice(segment.VID)})
		}
	}
	routes, err := m.policyRoutes(ctx)
	if err != nil {
		return err
	}
	installed := make(map[linkRoute]bool)
	for _, route := range routes {
		if strconv.Itoa(route.Metric) != vlanLinkRouteMetric {
			continue
		}
		ours := route.Device == lanBridgeName || route.Device == lanDevice(nil)
		if suffix, ok := strings.CutPrefix(route.Device, "router-lan."); ok {
			vid, err := strconv.Atoi(suffix)
			ours = err == nil && vid >= 2 && vid <= 4094 && route.Device == vlanDevice(vid)
		}
		prefix := linkDestination(route.Destination)
		if !ours || prefix == "" || route.Protocol != "static" || route.Gateway != "" ||
			(route.Type != "" && route.Type != "unicast") {
			return ErrLANVLANConflict
		}
		installed[linkRoute{prefix, route.Device}] = true
	}
	for route := range installed {
		if !slices.Contains(wanted, route) {
			if err := m.lanNetAdmin(ctx, ipBinary, "-4", "route", "del", route.prefix, "dev", route.device,
				"table", wanRouteTable, "proto", "static", "metric", vlanLinkRouteMetric); err != nil {
				return err
			}
		}
	}
	for _, route := range wanted {
		if !installed[route] {
			if err := m.lanNetAdmin(ctx, ipBinary, "-4", "route", "add", route.prefix, "dev", route.device,
				"scope", "link", "table", wanRouteTable, "proto", "static", "metric", vlanLinkRouteMetric); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *StaticWANManager) removeVLANDevices(ctx context.Context, old, next *LANBridge) error {
	for _, s := range vlanSegments(old) {
		if slices.ContainsFunc(vlanSegments(next), func(candidate LANVLANSegment) bool { return candidate.VID == s.VID }) {
			continue
		}
		found, err := m.vlanRule(ctx, s.VID)
		if err != nil {
			return err
		}
		if found {
			if err := m.lanNetAdmin(ctx, ipBinary, "-4", "rule", "del", "priority", vlanPriority(s.VID),
				"iif", vlanDevice(s.VID), "lookup", wanRouteTable); err != nil {
				return err
			}
		}
		device := vlanDevice(s.VID)
		if _, err := net.InterfaceByName(device); err != nil {
			continue
		}
		if !m.vlanLink(ctx, s) {
			return ErrLANVLANConflict
		}
		if err := m.lanNetAdmin(ctx, ipBinary, "link", "delete", "dev", device); err != nil {
			return err
		}
	}
	return nil
}

func (m *StaticWANManager) fenceVLANTransition(ctx context.Context, old, next *LANBridge) error {
	devices := []string{}
	for _, b := range []*LANBridge{old, next} {
		for _, s := range vlanSegments(b) {
			devices = append(devices, strconv.Quote(vlanDevice(s.VID)))
		}
	}
	if len(devices) == 0 {
		return nil
	}
	path := filepath.Join(filepath.Dir(m.statePath), "lan-vlan-guard.nft")
	if _, owned, _, err := readStaticWANFile(path); err != nil {
		return err
	} else if !owned {
		output, err := m.runNetAdmin(ctx, "/usr/sbin/nft", "list", "tables")
		if err != nil {
			return err
		}
		if slices.Contains(strings.Split(strings.TrimSpace(output), "\n"), "table inet "+lanVLANGuard) {
			return ErrLANVLANConflict
		}
	}
	slices.Sort(devices)
	members := strings.Join(slices.Compact(devices), ", ")
	rules := fmt.Appendf(nil, `destroy table inet %[1]s
table inet %[1]s {
 chain input { type filter hook input priority -5; policy accept; iifname { %[2]s } drop; }
 chain forward { type filter hook forward priority -5; policy accept; iifname { %[2]s } drop; oifname { %[2]s } drop; }
}
`, lanVLANGuard, members)
	if err := writeAtomicFile(path, rules, 0600); err != nil {
		return err
	}
	if err := m.lanNetAdmin(ctx, "/usr/sbin/nft", "-c", "-f", path); err != nil {
		return err
	}
	if err := m.lanNetAdmin(ctx, "/usr/sbin/nft", "-f", path); err != nil {
		return err
	}
	return m.stopVLANDNS(ctx)
}

func (m *StaticWANManager) stopVLANDNS(ctx context.Context) error {
	state, err := m.run(ctx, "/usr/bin/systemctl", "--system", "show", "--property=LoadState", "--value", lanVLANDNSUnit)
	if err != nil {
		return err
	}
	if strings.TrimSpace(state) == "loaded" {
		_, err = m.run(ctx, "/usr/bin/systemctl", "--system", "stop", lanVLANDNSUnit)
	}
	return err
}

func (m *StaticWANManager) syncVLANDNS(ctx context.Context, config *LANConfig) error {
	if err := m.waitVLANDevices(ctx, config.Bridge); err != nil {
		return err
	}
	content := []byte("bind-dynamic\nexcept-interface=lo\nuser=nobody\ngroup=nogroup\nno-hosts\ndomain-needed\nlocal=/home.arpa/\ndhcp-authoritative\n")
	for _, s := range vlanSegments(config.Bridge) {
		device := vlanDevice(s.VID)
		address := netip.MustParsePrefix(s.Address).Addr()
		content = fmt.Appendf(content, "interface=%s\ndhcp-range=set:vlan%d,%s,%s,12h\n", device, s.VID, s.PoolStart, s.PoolEnd)
		content = fmt.Appendf(content, "dhcp-option=tag:vlan%d,option:router,%s\ndhcp-option=tag:vlan%d,option:dns-server,%s\n",
			s.VID, address, s.VID, address)
	}
	if input, err := m.clientDNSInput(ctx); err == nil {
		upstream := m.clientForwarders(input, LANDNSConfig{})
		if upstream == nil && input.protocol == "dhcp" && !input.foreign {
			for _, value := range wanDNSAddresses(input.dhcpStatus(), "DHCPv4") {
				ip, err := netip.ParseAddr(value)
				if err == nil && isUsableIPv4(ip) {
					if len(upstream) == 0 {
						upstream = []byte("no-resolv\n")
					}
					upstream = fmt.Appendf(upstream, "server=%s@%s\n", ip, input.transportDevice())
				}
			}
		}
		content = append(content, upstream...)
	}
	path := filepath.Join(filepath.Dir(m.statePath), "lan-vlan-dnsmasq.conf")
	previous, _, _, err := readStaticWANFile(path)
	if err != nil {
		return err
	}
	if string(previous) == string(content) {
		if _, err := m.run(ctx, "/usr/bin/systemctl", "--system", "is-active", lanVLANDNSUnit); err == nil {
			return nil
		}
	}
	if err := m.stopVLANDNS(ctx); err != nil {
		return err
	}
	if err := m.waitLANUnitCollected(ctx, lanVLANDNSUnit); err != nil {
		return err
	}
	if err := writeAtomicFile(path, content, 0600); err != nil {
		return err
	}
	_, err = m.run(ctx, "/usr/bin/systemd-run", "--system", "--quiet", "--collect", "--unit="+lanVLANDNSUnit,
		"--property=Type=forking", "--property=PIDFile=/run/debian-router-lan-vlans/dnsmasq.pid",
		"--property=Restart=on-failure", "--property=RestartSec=2s",
		"--property=StartLimitIntervalSec=60s", "--property=StartLimitBurst=4",
		"--property=RuntimeDirectory=debian-router-lan-vlans", "--property=StateDirectory=debian-router-lan-vlans",
		"--property=ProtectSystem=strict", "--property=ProtectHome=yes", "--property=PrivateTmp=yes",
		"--property=ExecStartPre=/usr/bin/install -d -o nobody -g nogroup -m 0700 /var/lib/debian-router-lan-vlans/leases",
		"--", "/usr/sbin/dnsmasq", "--pid-file=/run/debian-router-lan-vlans/dnsmasq.pid",
		"--dhcp-leasefile=/var/lib/debian-router-lan-vlans/leases/dnsmasq.leases", "--conf-file="+path)
	return err
}

func (m *StaticWANManager) vlanFenced() bool {
	_, exists, _, err := readStaticWANFile(filepath.Join(filepath.Dir(m.statePath), "lan-vlan-guard.nft"))
	return err != nil || exists
}

func (m *StaticWANManager) vlanReady(ctx context.Context, config *LANConfig) bool {
	if !m.vlanMembership(ctx, config.Bridge) {
		return false
	}
	if _, err := m.run(ctx, "/usr/bin/systemctl", "--system", "is-active", lanVLANDNSUnit); err != nil {
		return false
	}
	for _, s := range vlanSegments(config.Bridge) {
		status, err := m.readStatus(vlanDevice(s.VID))
		if err != nil || !slices.Contains(status.Addresses, s.Address) || !m.vlanLink(ctx, s) {
			return false
		}
		if found, err := m.vlanRule(ctx, s.VID); err != nil || !found {
			return false
		}
		if forwarding, err := readInterfaceSetting(vlanDevice(s.VID), "forwarding"); err != nil || forwarding != "1" {
			return false
		}
	}
	return m.vlanFirewallReady(ctx, config.Bridge)
}

func (m *StaticWANManager) vlanFirewallReady(ctx context.Context, b *LANBridge) bool {
	output, err := m.runNetAdmin(ctx, "/usr/sbin/nft", "-j", "list", "table", "inet", firewallTable)
	var document struct {
		NFTables []struct {
			Set *struct {
				Name     string            `json:"name"`
				Elements []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err != nil || json.Unmarshal([]byte(output), &document) != nil {
		return false
	}
	var devices []string
	var protected bool
	for _, entry := range document.NFTables {
		if entry.Set == nil {
			continue
		}
		switch entry.Set.Name {
		case "vlan_protected":
			protected = len(entry.Set.Elements) != 0
		case "vlan_devices":
			devices = []string{}
			for _, element := range entry.Set.Elements {
				var name string
				if json.Unmarshal(element, &name) != nil {
					return false
				}
				devices = append(devices, name)
			}
		}
	}
	segments := vlanSegments(b)
	if len(segments) == 0 {
		return devices == nil && !protected
	}
	if len(segments) != len(devices) || !protected {
		return false
	}
	for _, s := range segments {
		if !slices.Contains(devices, vlanDevice(s.VID)) {
			return false
		}
	}
	return true
}

func (m *StaticWANManager) finishVLANTransition(ctx context.Context, config *LANConfig) error {
	path := filepath.Join(filepath.Dir(m.statePath), "lan-vlan-guard.nft")
	if _, owned, _, err := readStaticWANFile(path); err != nil {
		return err
	} else if owned {
		if err := m.lanNetAdmin(ctx, "/usr/sbin/nft", "destroy", "table", "inet", lanVLANGuard); err != nil {
			return err
		}
		if err := removeRegularFile(path); err != nil {
			return err
		}
	}
	if vlanPlan(bridgeOf(config)) == nil {
		return removeRegularFile(filepath.Join(filepath.Dir(m.statePath), "lan-vlan-dnsmasq.conf"))
	}
	return nil
}

func vlanManagementPrefixes() []string {
	link, err := net.InterfaceByName(roles.Active().Management)
	if err != nil {
		return nil
	}
	addresses, _ := link.Addrs()
	var prefixes []string
	for _, address := range addresses {
		if prefix, err := netip.ParsePrefix(address.String()); err == nil && prefix.Addr().Is4() {
			prefixes = append(prefixes, prefix.Masked().String())
		}
	}
	slices.Sort(prefixes)
	return slices.Compact(prefixes)
}

func validateVLANStaticRoutes(lan LANConfig, prefix netip.Prefix) error {
	for _, s := range vlanSegments(lan.Bridge) {
		if prefix.Overlaps(netip.MustParsePrefix(s.Address)) {
			return ErrRoutingOverlap
		}
	}
	return nil
}
