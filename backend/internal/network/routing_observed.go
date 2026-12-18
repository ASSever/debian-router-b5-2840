package network

import (
	"context"
	"encoding/json"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
	"net/netip"
	"strings"
)

type ObservedRoute struct {
	Family      string `json:"family"`
	Destination string `json:"destination"`
	Gateway     string `json:"gateway,omitempty"`
	Device      string `json:"device,omitempty"`
	Interface   string `json:"interface"`
	Table       string `json:"table"`
	Metric      int    `json:"metric"`
	Protocol    string `json:"protocol"`
	Scope       string `json:"scope"`
	Type        string `json:"type"`
}

type RouteLookup struct {
	Source      string `json:"source"`
	Destination string `json:"destination"`
}

func (q RouteLookup) Valid() bool {
	if len(q.Source) > 45 || len(q.Destination) > 45 {
		return false
	}
	src, e := netip.ParseAddr(q.Source)
	dst, f := netip.ParseAddr(q.Destination)
	return e == nil && f == nil && src.Is4() == dst.Is4() && !src.Is4In6() && !dst.Is4In6() && src.Zone() == "" && dst.Zone() == "" && src.IsGlobalUnicast() && dst.IsGlobalUnicast()
}

func routeInterface(dev string) string {
	switch dev {
	case roles.Active().WAN:
		return "ethernet"
	case roles.WANVLAN:
		return "wan-vlan"
	case roles.WANPPP:
		return "pppoe"
	case LANDevice():
		return "lan"
	case roles.Active().Management:
		return "management"
	case "lo":
		return "loopback"
	}
	if id, ok := strings.CutPrefix(dev, "router-lan."); ok {
		return "vlan-" + id
	}
	return "other"
}

func describeRoute(r firewallRoute, family string) ObservedRoute {
	// iproute2 omits defaults in non-detailed JSON output.
	table := strings.Trim(string(r.Table), "\"")
	if table == "" {
		table = "main"
	}
	if r.Protocol == "" {
		r.Protocol = "boot"
	}
	if r.Scope == "" {
		r.Scope = "global"
	}
	if r.Type == "" {
		r.Type = "unicast"
	}
	return ObservedRoute{Family: family, Destination: r.Destination, Gateway: r.Gateway, Device: r.Device, Interface: routeInterface(r.Device), Table: table, Metric: r.Metric, Protocol: r.Protocol, Scope: r.Scope, Type: r.Type}
}

func (m *StaticWANManager) observedRoutes(ctx context.Context) ([]ObservedRoute, bool) {
	v4, err := m.ipRoutes(ctx, "table", "all")
	if err != nil {
		return nil, false
	}
	v6, err := m.allIPv6Routes(ctx)
	if err != nil {
		return nil, false
	}
	result := []ObservedRoute{}
	for i, group := range [][]firewallRoute{v4, v6} {
		for _, r := range group {
			if len(result) == 512 {
				return result, true
			}
			result = append(result, describeRoute(r, []string{"IPv4", "IPv6"}[i]))
		}
	}
	return result, false
}

// Ask the kernel for the FIB match for traffic entering the native LAN.
// No packet is sent and no interface name is accepted from the client.
func (m *StaticWANManager) LookupRoute(ctx context.Context, q RouteLookup) *ObservedRoute {
	if !q.Valid() {
		return nil
	}
	family, label := "-4", "IPv4"
	if netip.MustParseAddr(q.Source).Is6() {
		family, label = "-6", "IPv6"
	}
	raw, err := m.run(ctx, ipBinary, family, "-json", "route", "get", "fibmatch", q.Destination, "from", q.Source, "iif", LANDevice())
	var routes []firewallRoute
	if err != nil || json.Unmarshal([]byte(raw), &routes) != nil || len(routes) != 1 {
		return nil
	}
	match := describeRoute(routes[0], label)
	return &match
}
