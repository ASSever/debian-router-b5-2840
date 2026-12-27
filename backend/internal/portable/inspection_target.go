package portable

import (
	"fmt"
	"net/netip"
	"slices"
)

// Compare only with the verified configuration projected by the owners.
// A matching reference says nothing about the remote provider accepting it.
func (c *Candidate) checkTarget(t Sections) {
	s := c.doc.Sections
	w, l := s.WAN, s.LAN
	if w == nil {
		w = t.WAN
	}
	if l == nil {
		l = t.LAN
	}
	if w != nil && w.Mode == "static" && w.Static != nil && l != nil && (s.LAN != nil || s.WAN != nil) {
		up, _ := netip.ParsePrefix(w.Static.Address)
		down, _ := netip.ParsePrefix(l.Address)
		if up.Overlaps(down) {
			path := "sections.lan.address"
			if s.LAN == nil {
				path = "sections.wan.static.address"
			}
			c.add(path, "overlapping_networks")
		}
	}
	if s.WAN != nil && s.WAN.Mode == "pppoe" && value(s.WAN.Credentials) == "pppoe-credentials" && (t.WAN == nil || value(t.WAN.Credentials) != "pppoe-credentials") {
		c.add("sections.wan.credentials_ref", "missing_secret")
	}
	if s.Proxy != nil && s.Proxy.Subscription == "proxy-subscription" && t.Proxy == nil {
		c.add("sections.proxy.subscription_ref", "missing_secret")
	}
	c.checkReservations(s, t)
	if s.Devices != nil && t.Devices != nil && s.Devices.Mode == "merge" {
		kept := retained(t.Devices.Items, s.Devices, func(v Device) string { return v.ID })
		keys := map[string]bool{}
		for _, v := range kept {
			keys[v.Zone+"\x00"+v.MAC] = true
		}
		if len(kept)+len(s.Devices.Items) > 2048 {
			c.add("sections.devices.items", "collection_limit")
		}
		for i, v := range s.Devices.Items {
			if keys[v.Zone+"\x00"+v.MAC] {
				c.add(fmt.Sprintf("sections.devices.items[%d].mac", i), "duplicate_device")
			}
		}
	}
	if s.Rules != nil && t.Rules != nil && s.Rules.Mode == "merge" && len(retained(t.Rules.Items, s.Rules, func(v Rule) string { return v.ID }))+len(s.Rules.Items) > 32 {
		c.add("sections.rules.items", "collection_limit")
	}
	if s.Services != nil {
		c.checkServiceTarget(s.Services, t.Services)
	}
}

func retained[T any](old []T, next *Collection[T], id func(T) string) []T {
	if next == nil {
		return old
	}
	if next.Mode == "replace" {
		return nil
	}
	changed := map[string]bool{}
	for _, v := range next.Items {
		changed[id(v)] = true
	}
	for _, key := range value(next.Delete) {
		changed[key] = true
	}
	var keep []T
	for _, v := range old {
		if !changed[id(v)] {
			keep = append(keep, v)
		}
	}
	return keep
}

func (c *Candidate) checkReservations(s, t Sections) {
	if s.Network == nil && s.LAN == nil {
		return
	}
	path := fieldPath("sections", "network")
	var old []Reservation
	if t.Network != nil {
		old = t.Network.Reservations.Items
	}
	var next *Collection[Reservation]
	if n := s.Network; n != nil {
		next = &n.Reservations
		if n.Routing.Backup != nil && (t.Network == nil || t.Network.Routing.Backup == nil) {
			c.add(path+".routing.backup_wan.port_ref", "unmapped_port")
		}
		if n.Bridge != nil {
			for i, ref := range n.Bridge.Members {
				if ref != "lan" && (t.Network == nil || t.Network.Bridge == nil || !slices.Contains(t.Network.Bridge.Members, ref)) {
					c.add(fmt.Sprintf("%s.bridge.members[%d]", path, i), "unmapped_port")
				}
			}
		}
	}
	keep := retained(old, next, func(v Reservation) string { return v.ID })
	used := map[string]bool{}
	for _, v := range keep {
		used[v.MAC], used[v.Address] = true, true
		if s.LAN != nil && !c.broken("sections.lan.address") {
			prefix, err := netip.ParsePrefix(s.LAN.Address)
			addr, _ := netip.ParseAddr(v.Address)
			if s.LAN.DHCP != nil && value(s.LAN.DHCP.Gateway) == v.Address {
				c.add("sections.lan.dhcp.gateway", "address_in_use")
			}
			if err == nil && prefix.Addr() == addr {
				c.add("sections.lan.address", "address_in_use")
			} else if err == nil && !prefix.Contains(addr) {
				c.add("sections.lan.address", "retained_reservation")
			}
		}
	}
	if next == nil {
		return
	}
	if len(keep)+len(next.Items) > 128 {
		c.add(path+".reservations.items", "collection_limit")
	}
	for i, v := range next.Items {
		p := fmt.Sprintf("%s.reservations.items[%d]", path, i)
		if used[v.Address] {
			c.add(p+".address", "address_in_use")
		}
		if used[v.MAC] {
			c.add(p+".mac", "duplicate_device")
		}
	}
}

func (c *Candidate) checkServiceTarget(s, t *Services) {
	const base = "sections.services."
	if t == nil {
		c.add("sections.services", "unsupported_service")
		return
	}
	available := map[string]string{}
	for _, u := range t.Units {
		available[u.ID] = u.Mode
	}
	for i, u := range s.Units {
		if !c.broken(fmt.Sprintf("%sunits[%d]", base, i)) && u.Mode != "missing" && (available[u.ID] == "" || available[u.ID] == "missing") {
			c.add(fmt.Sprintf("%sunits[%d]", base, i), "unsupported_service")
		}
	}
	need := func(path string, missing bool) {
		if missing && !c.broken(base+path) {
			c.add(base+path, "missing_secret")
		}
	}
	need("schedule.recipient_ref", s.Schedule.Recipient == "backup-recipient" && t.Schedule.Recipient == "")
	need("vpn.server.account_ref", s.VPN.Server != nil && t.VPN.Server == nil)
	need("vpn.client.account_ref", s.VPN.Client != nil && t.VPN.Client == nil)
	need("wifi.identity_ref", s.WiFi != nil && t.WiFi == nil)
	need("failover.endpoint_ref", s.Failover != nil && t.Failover == nil)
	need("recovery.endpoint_ref", s.Recovery != nil && t.Recovery == nil)
	for i, d := range s.DDNS {
		found := slices.ContainsFunc(t.DDNS, func(v DDNSProfile) bool {
			return v.Account == d.Account && v.Provider == d.Provider && v.Record == d.Record && (!d.Enabled || v.Enabled)
		})
		need(fmt.Sprintf("ddns[%d].account_ref", i), !found)
	}
	for i, m := range s.MQTT {
		found := slices.ContainsFunc(t.MQTT, func(v MQTTProfile) bool {
			return m.Account == v.Account && (!m.Enabled || v.Enabled) && (!m.CA || v.CA)
		})
		need(fmt.Sprintf("mqtt[%d].account_ref", i), !found)
	}
	if s.Transport.Base == "external" && t.Transport.Base != "external" || s.Transport.Active == "external" && t.Transport.Active != "external" {
		c.add(base+"transport", "missing_secret")
	}
	servers := map[int]string{}
	for _, v := range t.Transport.Servers {
		servers[v.ID] = v.Protocol
	}
	for i, v := range s.Transport.Servers {
		if c.broken(fmt.Sprintf("%stransport.servers[%d]", base, i)) {
			continue
		}
		if protocol, ok := servers[v.ID]; !ok || protocol != v.Protocol {
			c.add(fmt.Sprintf("%stransport.servers[%d].id", base, i), "unknown_server")
		}
	}
}
