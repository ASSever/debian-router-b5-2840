package network

import (
	"fmt"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const (
	pbrMask    = 0x0c000000
	pbrDirect  = 0x0c000000
	pbrPrefer  = 0x04000000
	pbrRequire = 0x08000000
)

type PathPolicy struct {
	Priority    int    `json:"priority"`
	Segment     string `json:"segment"`
	MAC         string `json:"mac,omitempty"`
	IP          string `json:"ip,omitempty"`
	Destination string `json:"destination"`
	Protocol    string `json:"protocol"`
	Path        string `json:"path"`
	Gateway     string `json:"gateway,omitempty"`
	Fallback    string `json:"fallback,omitempty"`
}

func (p PathPolicy) mark() int {
	if p.Path == "direct" {
		return pbrDirect
	}
	if p.Fallback == "direct" {
		return pbrPrefer
	}
	return pbrRequire
}

func (p PathPolicy) family() string {
	if strings.Contains(p.Destination, ":") {
		return "-6"
	}
	return "-4"
}

func (p PathPolicy) counter() string { return "pbr_" + strconv.Itoa(p.Priority) }

func normalizePaths(input []PathPolicy, lan *LANConfig, config RoutingConfig) ([]PathPolicy, error) {
	if len(input) > 8 {
		return nil, ErrInvalidRouting
	}
	result := slices.Clone(input)
	slices.SortFunc(result, func(a, b PathPolicy) int {
		if a.Priority < b.Priority {
			return -1
		}
		if a.Priority > b.Priority {
			return 1
		}
		return 0
	})
	gateways := map[string]string{}
	for i := range result {
		p := &result[i]
		if p.Priority < 1 || p.Priority > 9999 || i > 0 && result[i-1].Priority == p.Priority || !isSegmentZone(p.Segment) || len(p.Destination) > 50 || len(p.MAC) > 17 || len(p.IP) > 45 || len(p.Gateway) > 45 || p.IP != "" && p.MAC != "" {
			return nil, ErrInvalidRouting
		}
		switch p.Protocol {
		case "any", "tcp", "udp", "icmp":
		default:
			return nil, ErrInvalidRouting
		}
		dst, err := netip.ParsePrefix(p.Destination)
		if err != nil || dst.Addr().Is4In6() || dst != dst.Masked() || dst.Bits() != 0 && !dst.Addr().IsGlobalUnicast() {
			return nil, ErrInvalidRouting
		}
		p.Destination = dst.String()
		if dst.Addr().Is6() && (!config.IPv6Auto && (config.IPv6 == nil || p.Segment != "lan")) {
			return nil, ErrInvalidRouting
		}
		if p.MAC != "" {
			if !validWANMAC(p.MAC) {
				return nil, ErrInvalidRouting
			}
			mac, _ := net.ParseMAC(p.MAC)
			p.MAC = mac.String()
		}
		if p.IP != "" {
			ip, err := netip.ParseAddr(p.IP)
			if err != nil || ip.Zone() != "" || ip.Is4In6() || !ip.IsGlobalUnicast() || ip.Is4() != dst.Addr().Is4() {
				return nil, ErrInvalidRouting
			}
			p.IP = ip.String()
		}
		if lan != nil {
			zone, ok := policyZones(*lan)[p.Segment]
			if !ok {
				return nil, ErrInvalidRouting
			}
			if p.IP != "" {
				address := netip.MustParseAddr(p.IP)
				if address.Is4() {
					prefix := netip.MustParsePrefix(zone.prefix)
					if address == prefix.Addr() || !usableLANAddress(prefix.Masked(), address) || !prefix.Contains(address) {
						return nil, ErrInvalidRouting
					}
				} else if config.IPv6 != nil && !netip.MustParsePrefix(config.IPv6.LANPrefix).Contains(address) {
					return nil, ErrInvalidRouting
				}
			}
		}
		switch p.Path {
		case "direct":
			if p.Gateway != "" || p.Fallback != "" {
				return nil, ErrInvalidRouting
			}
		case "alternate":
			gateway, err := netip.ParseAddr(p.Gateway)
			if err != nil || gateway.Is4In6() || gateway.Zone() != "" || gateway.Is4() != dst.Addr().Is4() || gateway.Is4() && !isUsableIPv4(gateway) || gateway.Is6() && !gateway.IsLinkLocalUnicast() && !routableIPv6(gateway) || p.Fallback != "direct" && p.Fallback != "block" {
				return nil, ErrInvalidRouting
			}
			p.Gateway = gateway.String()
			if other := gateways[p.family()]; other != "" && other != p.Gateway {
				return nil, ErrInvalidRouting
			}
			gateways[p.family()] = p.Gateway
		default:
			return nil, ErrInvalidRouting
		}
	}
	return result, nil
}

// Exclude connected networks, management and downstream destinations before
// restoring a conntrack decision. Keep unrelated packet and connection bits.
func pathExclusions(lan LANConfig, dev string) ([]string, error) {
	values := []string{"ip daddr 127.0.0.0/8", "ip daddr 169.254.0.0/16", "ip daddr 224.0.0.0/4", "ip6 daddr fe80::/10", "ip6 daddr ff00::/8", "ip6 daddr fc00::/7"}
	for _, zone := range policyZones(lan) {
		values = append(values, "ip daddr "+netip.MustParsePrefix(zone.prefix).Masked().String())
	}
	links, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, link := range links {
		if link.Name != dev && link.Name != roles.Active().Management && link.Name != lanDevice(&lan) && !strings.HasPrefix(link.Name, "router-lan.") {
			continue
		}
		prefixes, err := interfacePrefixes(link.Name)
		if err != nil {
			return nil, err
		}
		for _, prefix := range prefixes {
			if !prefix.Addr().IsGlobalUnicast() {
				continue
			}
			family := "ip"
			if prefix.Addr().Is6() {
				family = "ip6"
			}
			values = append(values, family+" daddr "+prefix.Masked().String())
		}
	}
	slices.Sort(values)
	return slices.Compact(values), nil
}

func renderPaths(out *strings.Builder, lan LANConfig, policies []PathPolicy, excluded []string) {
	if len(policies) == 0 {
		return
	}
	for _, p := range policies {
		fmt.Fprintf(out, " counter %s {}\n", p.counter())
	}
	zones := policyZones(lan)
	var inputs []string
	for _, zone := range zones {
		inputs = append(inputs, strconv.Quote(zone.device))
	}
	slices.Sort(inputs)
	fmt.Fprintf(out, " chain pbr_select {\n  type filter hook prerouting priority -150; policy accept;\n  iifname != { %s } return\n  ct direction reply return\n  fib daddr type { local, broadcast, multicast } return\n", strings.Join(inputs, ", "))
	for _, exclude := range excluded {
		fmt.Fprintf(out, "  %s return\n", exclude)
	}
	out.WriteString("  ct state invalid,untracked return\n")
	for _, p := range policies {
		family := "ip"
		if p.family() == "-6" {
			family = "ip6"
		}
		fmt.Fprintf(out, "  ct state new ct mark & 0x%08x == 0 iifname %q %s daddr %s ", pbrMask, zones[p.Segment].device, family, p.Destination)
		if p.IP != "" {
			fmt.Fprintf(out, "%s saddr %s ", family, p.IP)
		}
		if p.MAC != "" {
			fmt.Fprintf(out, "ether saddr %s ", p.MAC)
		}
		if p.Protocol != "any" {
			proto := p.Protocol
			if proto == "icmp" && family == "ip6" {
				proto = "ipv6-icmp"
			}
			fmt.Fprintf(out, "meta l4proto %s ", proto)
		}
		fmt.Fprintf(out, "counter name %s ct mark set ct mark | 0x%08x\n", p.counter(), p.mark())
	}
	// Unmatched new connections retain the direct path after a policy edit.
	fmt.Fprintf(out, "  ct state new ct mark & 0x%08x == 0 ct mark set ct mark | 0x%08x\n", pbrMask, pbrDirect)
	for _, mark := range []int{pbrPrefer, pbrRequire, pbrDirect} {
		fmt.Fprintf(out, "  ct mark & 0x%08x == 0x%08x meta mark set (meta mark & 0x%08x) | 0x%08x\n", pbrMask, mark, ^uint32(pbrMask), mark)
	}
	out.WriteString(" }\n")
}
