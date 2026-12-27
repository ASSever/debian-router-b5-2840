package portable

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/devices"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
)

func (c *Candidate) checkFields() {
	d := c.doc
	if c.unreadable["$"] {
		return
	}
	if d.Format != Format {
		c.add("format", "foreign_format")
	}
	if d.Schema != Schema {
		c.add("schema", "unsupported_schema")
	}
	s := d.Sections
	if w := s.WAN; w != nil {
		if w.Port != "wan" {
			c.add("sections.wan.port_ref", "invalid_role")
		}
		if w.Mode != "static" && w.Static != nil || w.Mode != "pppoe" && w.Credentials != nil {
			if !c.unreadable["sections.wan.mode"] {
				c.add("sections.wan", "conflicting_mode")
			}
		}
		switch w.Mode {
		case "dhcp":
		case "pppoe":
			if value(w.Credentials) != "pppoe-credentials" {
				c.add("sections.wan.credentials_ref", "invalid_secret_reference")
			}
		case "static":
			if !c.broken("sections.wan.static") {
				c.checkStatic(w.Static)
			}
		default:
			c.add("sections.wan.mode", "invalid_mode")
		}
	}
	if l := s.LAN; l != nil {
		if l.Port != "lan" {
			c.add("sections.lan.port_ref", "invalid_role")
		}
		if l.Uplink != "wan" {
			c.add("sections.lan.uplink_ref", "invalid_role")
		}
		if l.DHCP != nil && (l.DHCP.LeaseSeconds < 120 || l.DHCP.LeaseSeconds > 604800) {
			c.add("sections.lan.dhcp.lease_seconds", "invalid_lease")
		}
		if !c.broken("sections.lan") {
			if err := network.ValidateLAN(l.config()); err != nil {
				switch err.Error() {
				case "invalid_lan_address":
					c.add("sections.lan.address", "invalid_address")
				case "invalid_lan_pool":
					c.add("sections.lan.pool_start", "invalid_pool")
				default:
					if l.DHCP == nil || l.DHCP.LeaseSeconds >= 120 && l.DHCP.LeaseSeconds <= 604800 {
						c.add("sections.lan.dhcp", "invalid_lan")
					}
				}
			}
		}
	}
	if s.Proxy != nil && s.Proxy.Subscription != "proxy-subscription" {
		c.add("sections.proxy.subscription_ref", "invalid_secret_reference")
	}
	c.checkDevices(s.Devices)
	c.checkRules(s.Rules)
	c.checkNetwork(s)
	if services := s.Services; services != nil {
		services.checkServices(s.Proxy != nil, func(key string) {
			path := "sections.services." + key
			if c.broken(path) {
				return
			}
			switch {
			case key == "dependencies":
				c.add(path, "invalid_dependencies")
			case strings.HasPrefix(key, "units["):
				c.add(path, "unsupported_service")
			default:
				c.add(path, "invalid_settings")
			}
		})
	}
}

func (c *Candidate) checkStatic(v *Static) {
	const base = "sections.wan.static"
	if v == nil {
		c.add(base, "field_required")
		return
	}
	switch network.ValidateStaticWAN(network.StaticWANConfig{Address: v.Address, Gateway: v.Gateway, DNS: v.DNS}) {
	case network.ErrStaticWANAddress:
		c.add(base+".address", "invalid_address")
	case network.ErrStaticWANGateway:
		c.add(base+".gateway", "invalid_gateway")
	case network.ErrStaticWANDNS:
		c.add(base+".dns", "invalid_dns")
	case nil:
	default:
		c.add(base, "invalid_static")
	}
}

func inspectIDs[T any](c *Candidate, col *Collection[T], limit int, path string, id func(T) string) {
	if col.Mode != "merge" && col.Mode != "replace" {
		c.add(path+".mode", "invalid_mode")
	}
	if len(col.Items) > limit {
		c.add(path+".items", "collection_limit")
	}
	if len(value(col.Delete)) > limit {
		c.add(path+".delete", "collection_limit")
	}
	if col.Mode == "replace" && col.Delete != nil {
		c.add(path+".delete", "invalid_removal")
	}
	if !c.unreadable[path+".mode"] && !c.broken(path+".delete") && value(col.Destructive) != (col.Mode == "replace" || len(value(col.Delete)) != 0) {
		c.add(path+".destructive", "explicit_intent_required")
	}
	seen := map[string]bool{}
	add := func(key, where string) {
		if !objectID.MatchString(key) {
			c.add(where, "invalid_id")
		} else if !unique(seen, key) {
			c.add(where, "duplicate_id")
		}
	}
	for i, item := range col.Items {
		p := fmt.Sprintf("%s.items[%d]", path, i)
		if !c.unreadable[p] {
			add(id(item), p+".id")
		}
	}
	for i, key := range value(col.Delete) {
		add(key, fmt.Sprintf("%s.delete[%d]", path, i))
	}
}

func (c *Candidate) checkDevices(col *Collection[Device]) {
	if col == nil {
		return
	}
	const path = "sections.devices"
	inspectIDs(c, col, 2048, path, func(v Device) string { return v.ID })
	seen := map[string]bool{}
	for i, v := range col.Items {
		p := fmt.Sprintf("%s.items[%d]", path, i)
		if c.unreadable[p] {
			continue
		}
		if utf8.RuneCountInString(v.Name) > 64 || strings.ContainsFunc(v.Name, unicode.IsControl) {
			c.add(p+".name", "invalid_name")
		}
		if utf8.RuneCountInString(v.Comment) > 512 || strings.ContainsFunc(v.Comment, unicode.IsControl) {
			c.add(p+".comment", "invalid_comment")
		}
		if v.Offline < 0 || v.Offline > 10080 {
			c.add(p+".offline_after_minutes", "invalid_timeout")
		}
		if !c.unreadable[p+".zone"] && !c.unreadable[p+".mac"] && !unique(seen, v.Zone+"\x00"+v.MAC) {
			c.add(p+".mac", "duplicate_device")
		}
		key := devices.Key{Zone: v.Zone, MAC: v.MAC}
		if !key.ValidArchiveZone() {
			c.add(p+".zone", "invalid_device")
		}
		if !key.ValidArchiveMAC() {
			c.add(p+".mac", "invalid_device")
		}
	}
}

func (c *Candidate) checkRules(col *Collection[Rule]) {
	if col == nil {
		return
	}
	const path = "sections.rules"
	inspectIDs(c, col, 32, path, func(v Rule) string { return v.ID })
	for i, v := range col.Items {
		p := fmt.Sprintf("%s.items[%d]", path, i)
		if !c.broken(p) && network.ValidateFirewallPolicyRequest(network.FirewallRules{Policy: []network.PolicyRule{v.policy()}, Revision: strings.Repeat("0", 64)}) != nil {
			c.add(p, "invalid_rule")
		}
	}
}

func (c *Candidate) checkNetwork(s Sections) {
	n := s.Network
	if n == nil {
		return
	}
	path := fieldPath("sections", "network")
	leases := path + ".reservations"
	n.checkLinks(s.WAN, func(key, code string) {
		if !c.broken(key) {
			c.add(key, code)
		}
	})
	if !c.unreadable[leases] {
		inspectIDs(c, &n.Reservations, 128, leases, func(v Reservation) string { return v.ID })
	}
	if s.LAN == nil || s.WAN == nil {
		if !c.broken("sections.lan") && !c.broken("sections.wan") {
			c.add(path, "missing_profile")
		}
		return
	}
	if n.Edge.Zoned && !n.Edge.Enabled && !c.broken(path+".edge") {
		c.add(path+".edge.zoned", "invalid_zones")
	}
	if network.ValidateLANDNS(n.DNS.config()) != nil && !c.broken(path+".dns") {
		c.add(path+".dns", "invalid_dns")
	}
	lan := s.LAN.config()
	prefix, err := netip.ParsePrefix(lan.Address)
	if err != nil || !prefix.Addr().Is4() {
		return
	}
	gateway := ""
	if lan.DHCP != nil {
		gateway = lan.DHCP.Gateway
	}
	validLAN := network.ValidateLAN(lan) == nil
	seen := map[string]bool{}
	for i, r := range n.Reservations.Items {
		p := fmt.Sprintf("%s.items[%d]", leases, i)
		if c.broken(p) {
			continue
		}
		if !unique(seen, r.MAC) {
			c.add(p+".mac", "duplicate_device")
		}
		if !unique(seen, r.Address) || r.Address == prefix.Addr().String() || r.Address == gateway {
			c.add(p+".address", "address_in_use")
			continue
		}
		rows := []network.DHCPReservation{{MAC: r.MAC, Address: r.Address}}
		if validLAN && network.ValidateNetworkOptions(lan, network.LANDNSConfig{}, network.RoutingConfig{}, network.FirewallRules{}, rows) != nil {
			if !macAddress.MatchString(r.MAC) {
				c.add(p+".mac", "invalid_device")
			} else {
				c.add(p+".address", "invalid_reservation")
			}
		}
	}
	if !validLAN {
		return
	}
	lan.Bridge = n.Bridge
	check := func(dns network.LANDNSConfig, routes network.RoutingConfig, rules network.FirewallRules) bool {
		return network.ValidateNetworkOptions(lan, dns, routes, rules, nil) == nil
	}
	if n.Bridge != nil && !check(network.LANDNSConfig{}, network.RoutingConfig{}, network.FirewallRules{}) {
		if !c.broken(path + ".bridge") {
			c.add(path+".bridge", "invalid_network_settings")
		}
		return
	}
	if !c.broken(path+".dns") && !check(n.DNS.config(), network.RoutingConfig{}, network.FirewallRules{}) {
		c.add(path+".dns", "invalid_dns")
	}
	if !c.broken(path+".routing") && !check(network.LANDNSConfig{}, n.Routing.config(), network.FirewallRules{}) {
		c.add(path+".routing", "invalid_network_settings")
	}
	if !c.broken(path+".edge") && !check(network.LANDNSConfig{}, network.RoutingConfig{}, n.Edge.config(nil)) {
		c.add(path+".edge", "invalid_network_settings")
	}
	if s.Rules != nil && !c.broken("sections.rules") && !slices.ContainsFunc(c.result.Issues, func(d Diagnostic) bool { return strings.HasPrefix(d.Path, "sections.rules") }) && !check(network.LANDNSConfig{}, network.RoutingConfig{}, (Edge{}).config(s.Rules)) {
		c.add("sections.rules", "invalid_rule")
	}
}
