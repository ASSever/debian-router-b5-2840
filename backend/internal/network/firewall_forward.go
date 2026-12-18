package network

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

func (f PortForward) active() bool { return f.Enabled == nil || *f.Enabled }

func (f PortForward) width() int {
	if f.WANEnd == 0 {
		return 1
	}
	return int(f.WANEnd) - int(f.WANPort) + 1
}

func (f PortForward) portRange() string {
	if f.width() == 1 {
		return fmt.Sprint(f.WANPort)
	}
	return fmt.Sprintf("%d-%d", f.WANPort, f.WANEnd)
}

func (rules FirewallRules) advancedForwards() bool {
	return slices.ContainsFunc(rules.Forwards, func(f PortForward) bool {
		return f.Name != "" || f.Enabled != nil || f.WANEnd != 0 || len(f.Sources) > 0 || f.Hairpin || f.Protocol == "tcp+udp"
	})
}

func (rules FirewallRules) hasHairpin() bool {
	return slices.ContainsFunc(rules.Forwards, func(f PortForward) bool { return f.active() && f.Hairpin })
}

// Map offsets explicitly so ranges never become a pool of random DNAT ports.
// Bound the total number of expanded protocol/port pairs before rendering.
func normalizeForwards(input []PortForward) ([]PortForward, error) {
	if len(input) > maxFirewallEntries {
		return nil, ErrInvalidFirewallRules
	}
	result := make([]PortForward, 0, len(input))
	occupied := map[string]bool{}
	for _, f := range input {
		addr, err := netip.ParseAddr(f.LANAddress)
		if err != nil || !addr.Is4() || !addr.IsGlobalUnicast() ||
			(f.Protocol != "tcp" && f.Protocol != "udp" && f.Protocol != "tcp+udp") ||
			!utf8.ValidString(f.Name) || len(f.Name) > 128 || strings.IndexFunc(f.Name, unicode.IsControl) >= 0 ||
			f.WANPort == 0 || f.LANPort == 0 || f.width() < 1 || int(f.LANPort)+f.width()-1 > 65535 ||
			len(f.Sources) > maxFirewallEntries {
			return nil, ErrInvalidFirewallRules
		}
		f.Name = strings.TrimSpace(f.Name)
		f.Sources, err = normalizedSources(f.Sources)
		if err != nil {
			return nil, err
		}
		for _, proto := range strings.Split(f.Protocol, "+") {
			if len(occupied)+f.width() > 128 {
				return nil, ErrInvalidFirewallRules
			}
			for offset := range f.width() {
				key := fmt.Sprintf("%s:%d", proto, int(f.WANPort)+offset)
				if occupied[key] {
					return nil, ErrInvalidFirewallRules
				}
				occupied[key] = true
			}
		}
		result = append(result, f)
	}
	return result, nil
}

func natWarning(addresses []string) string {
	hint := ""
	for _, raw := range addresses {
		addr, err := netip.ParseAddr(raw)
		if err != nil || !addr.Is4() {
			continue
		}
		if netip.MustParsePrefix("100.64.0.0/10").Contains(addr) {
			return "shared_ipv4"
		}
		if addr.IsPrivate() {
			hint = "private_ipv4"
		}
	}
	return hint
}
