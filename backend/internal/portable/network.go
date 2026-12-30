package portable

import (
	"fmt"
	"slices"
	"strings"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/resolver"
)

// Fixed owner values have no revision fields. Hardware assignments and
// observations stay outside the file. Lists inside a profile are its value.
type NetworkOptions struct {
	Line         *Line                      `json:"line,omitempty" spec:"явные параметры канального уровня WAN"`
	Provider     *network.WANProviderConfig `json:"dhcp_provider,omitempty" spec:"заданный профиль DHCP, в том числе сохранённый для другого режима"`
	PPP          *PPPSizes                  `json:"pppoe,omitempty" spec:"ограничения PPPoE, без учётных данных"`
	Bridge       *network.LANBridge         `json:"bridge,omitempty" spec:"LAN с логическими участниками"`
	Reservations Collection[Reservation]    `json:"reservations" spec:"до 128 постоянных назначений DHCP, по id"`
	DNS          LocalDNS                   `json:"dns" spec:"настройки локального DNS"`
	Edge         Edge                       `json:"edge" spec:"пересылка, NAT и режим зон"`
	Routing      Routing                    `json:"routing" spec:"IPv4, IPv6 и резервный путь"`
}
type Line struct {
	VLAN     int    `json:"vlan_id" spec:"0 без VLAN, иначе 1–4094"`
	Priority int    `json:"priority" spec:"0–7, без VLAN только 0"`
	MTU      int    `json:"mtu" spec:"байт, 0 либо 1280–1500"`
	MAC      string `json:"mac" spec:"явная подмена MAC, пусто для исходного"`
}
type PPPSizes struct {
	MTU int `json:"mtu" spec:"байт, 0 либо 1280–1492"`
	MRU int `json:"mru" spec:"байт, 0 либо 1280–1492"`
}
type Reservation struct {
	ID      string `json:"id" spec:"устойчивый ID"`
	MAC     string `json:"mac" spec:"канонический уникальный MAC"`
	Address string `json:"address" spec:"уникальный IPv4 в LAN"`
}
type LocalDNS struct {
	Primary    string              `json:"primary" spec:"IPv4 или IPv6, пусто для системного выбора"`
	Backup     string              `json:"backup" spec:"второй IP или пустая строка"`
	RouterOnly bool                `json:"router_only" spec:"запретить прямой DNS из LAN"`
	Records    []network.DNSRecord `json:"records" spec:"до 24 локальных записей"`
	Resolver   *resolver.Profile   `json:"resolver,omitempty" spec:"политика разрешения имён"`
}
type Edge struct {
	IGD      *network.IGDPermissions      `json:"igd,omitempty" spec:"разрешения клиентов изолированной LAN, без включения и пробросов"`
	Enabled  bool                         `json:"enabled" spec:"маршрутизация и исходящий NAT IPv4"`
	Zoned    bool                         `json:"zoned" spec:"включить политику зон LAN, WAN, управления и VLAN"`
	Devices  []network.DeviceInternetRule `json:"devices" spec:"до 32 правил устройств"`
	Forwards []network.PortForward        `json:"forwards" spec:"до 32 перенаправлений в порядке владельца"`
	Allow    []string                     `json:"allow" spec:"до 32 разрешённых источников IPv4"`
	Block    []string                     `json:"block" spec:"до 32 запрещённых источников IPv4"`
}
type Routing struct {
	Backup   *Backup               `json:"backup_wan,omitempty" spec:"альтернативный статический выход"`
	Paths    []network.PathPolicy  `json:"paths" spec:"до 8 политик по приоритету"`
	IPv6ULA  bool                  `json:"ipv6_ula" spec:"локальный адрес при автоматическом IPv6"`
	IPv6Auto bool                  `json:"ipv6_auto" spec:"автоматическое делегирование префикса"`
	Routes   []network.StaticRoute `json:"routes" spec:"до 24 статических маршрутов"`
	IPv6     *IPv6                 `json:"ipv6,omitempty" spec:"статический IPv6 вместо автоматического"`
}
type IPv6 struct {
	WANAddress string `json:"wan_address" spec:"глобальный IPv6 с длиной префикса"`
	WANGateway string `json:"wan_gateway" spec:"шлюз IPv6"`
	LANPrefix  string `json:"lan_prefix" spec:"отдельная подсеть IPv6 /64"`
}
type Backup struct {
	Port    string `json:"port_ref" spec:"backup, требует сопоставления свободного порта"`
	Address string `json:"address" spec:"IPv4 с префиксом 8–30"`
	Gateway string `json:"gateway" spec:"другой адрес той же подсети IPv4"`
}

func (d Document) validateNetwork() error {
	n := d.Sections.Network
	if n == nil {
		return nil
	}
	path := fieldPath("sections", "network")
	w, l := d.Sections.WAN, d.Sections.LAN
	if w == nil || l == nil {
		return issue(path, "missing_profile")
	}
	var first error
	n.checkLinks(w, func(path, code string) {
		if first == nil {
			first = issue(path, code)
		}
	})
	if first != nil {
		return first
	}
	if err := checkCollection(&n.Reservations, 128, path+".reservations", func(r Reservation) string { return r.ID }); err != nil {
		return err
	}
	entries := make([]network.DHCPReservation, 0, len(n.Reservations.Items))
	for _, r := range n.Reservations.Items {
		entries = append(entries, network.DHCPReservation{MAC: r.MAC, Address: r.Address})
	}
	edge := n.Edge
	if edge.Zoned && !edge.Enabled {
		return issue(path+".edge", "invalid_zones")
	}
	rules := edge.config(d.Sections.Rules)
	lan := l.config()
	lan.Bridge = n.Bridge
	r := n.Routing
	if b := r.Backup; b != nil && (b.Port != "backup" || !network.ValidBackupAddress(b.Address, b.Gateway) || r.IPv6 != nil || r.IPv6Auto || len(r.Paths) > 0 || len(r.Routes) > 0) {
		return issue(path+".routing.backup_wan", "invalid_backup")
	}
	routes := r.config()
	dns := n.DNS.config()
	if network.ValidateNetworkOptions(lan, dns, routes, rules, entries) != nil {
		return issue(path, "invalid_network_settings")
	}
	return nil
}

func (n NetworkOptions) checkLinks(w *WAN, add func(string, string)) {
	path := fieldPath("sections", "network")
	if v := n.Line; v != nil && network.ValidateWANLine(network.WANLineConfig{VLANID: v.VLAN, Priority: v.Priority, MTU: v.MTU, MAC: v.MAC}) != nil {
		add(path+".line", "invalid_line")
	}
	if n.Provider != nil && network.ValidateWANProvider(*n.Provider) != nil {
		add(path+".dhcp_provider", "invalid_provider")
	}
	if v := n.PPP; v != nil {
		valid := func(size int) bool { return size == 0 || size >= 1280 && size <= 1492 }
		if w == nil || w.Mode != "pppoe" || !valid(v.MTU) || !valid(v.MRU) {
			add(path+".pppoe", "invalid_pppoe")
		}
	}
	if b := n.Bridge; b != nil {
		for i, ref := range b.Members {
			if ref != "lan" && (len(ref) != 5 || !strings.HasPrefix(ref, "lan-") || ref[4] < '1' || ref[4] > '7') {
				add(fmt.Sprintf("%s.bridge.members[%d]", path, i), "invalid_role")
			}
		}
	}

}

func (edge Edge) config(policy *Collection[Rule]) network.FirewallRules {
	rules := network.FirewallRules{Devices: edge.Devices, Forwards: edge.Forwards, Allow: edge.Allow, Block: edge.Block}
	if c := policy; c != nil {
		for _, r := range c.Items {
			rules.Policy = append(rules.Policy, r.policy())
		}
	}

	return rules
}

func (r Routing) config() network.RoutingConfig {
	routes := network.RoutingConfig{Paths: r.Paths, IPv6ULA: r.IPv6ULA, IPv6Auto: r.IPv6Auto, Routes: r.Routes}
	if v := r.IPv6; v != nil {
		routes.IPv6 = &network.RoutedIPv6{WANAddress: v.WANAddress, WANGateway: v.WANGateway, LANPrefix: v.LANPrefix}
	}

	return routes
}

func (d LocalDNS) config() network.LANDNSConfig {
	return network.LANDNSConfig{Resolver: d.Resolver, Primary: d.Primary, Backup: d.Backup, Records: d.Records, RouterOnly: d.RouterOnly}
}

func (l *LAN) config() network.LANConfig {
	cfg := network.LANConfig{Address: l.Address, PoolStart: l.PoolStart, PoolEnd: l.PoolEnd}
	if s := l.DHCP; s != nil {
		cfg.DHCP = &network.LANDHCPSettings{Enabled: &s.Enabled, LeaseSeconds: s.LeaseSeconds, Gateway: value(s.Gateway), DNS: value(s.DNS), Domain: value(s.Domain), NTP: value(s.NTP)}
	}
	return cfg
}

func (r Rule) policy() network.PolicyRule {
	return network.PolicyRule{Source: r.Source, Destination: r.Destination, Family: r.Family, Protocol: r.Protocol, FirstPort: r.FirstPort, LastPort: r.LastPort, Action: r.Action, Enabled: r.Enabled, Comment: value(r.Comment), SourceMAC: value(r.SourceMAC), SourceCIDR: value(r.SourceCIDR), TargetCIDR: value(r.TargetCIDR)}
}

// Physical port names live only in the authenticated comparison envelope.
func logicalBridge(b *network.LANBridge, lan string) (*network.LANBridge, map[string]string) {
	if b == nil {
		return nil, nil
	}
	out := *b
	ports := map[string]string{}
	refs := map[string]string{lan: "lan"}
	out.Members = slices.Clone(b.Members)
	slices.Sort(out.Members)
	for i, name := range out.Members {
		if name != lan {
			refs[name] = fmt.Sprintf("lan-%d", len(refs))
		}
		ref := refs[name]
		ports[ref] = name
		out.Members[i] = ref
	}
	if b.VLAN != nil {
		plan := *b.VLAN
		plan.Ports = slices.Clone(plan.Ports)
		for i, p := range plan.Ports {
			plan.Ports[i].Name = refs[p.Name]
			plan.Ports[i].Tagged = append([]int{}, p.Tagged...)
		}
		out.VLAN = &plan
	}
	return &out, ports
}
