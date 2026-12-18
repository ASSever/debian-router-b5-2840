package network

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// PolicyRule matches a forwarded flow originating in a managed LAN zone.
// Policies are evaluated in array order. Router input and WAN ingress are separate.
type PolicyRule struct {
	Source      string `json:"source_zone"`
	Destination string `json:"destination_zone"`
	Family      string `json:"family"`
	SourceCIDR  string `json:"source_cidr,omitempty"`
	TargetCIDR  string `json:"destination_cidr,omitempty"`
	SourceMAC   string `json:"source_mac,omitempty"`
	Protocol    string `json:"protocol"`
	FirstPort   uint16 `json:"first_port,omitempty"`
	LastPort    uint16 `json:"last_port,omitempty"`
	Action      string `json:"action"`
	Enabled     bool   `json:"enabled"`
	Comment     string `json:"comment,omitempty"`
}

type PolicyWarning struct {
	Rule    int    `json:"rule"`
	Earlier int    `json:"earlier"`
	Kind    string `json:"kind"`
}

func ruleRevision(rules FirewallRules) string {
	rules.Revision = ""
	data, _ := json.Marshal(rules)
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func isSegmentZone(name string) bool {
	if name == "lan" {
		return true
	}
	vid, err := strconv.Atoi(strings.TrimPrefix(name, "vlan-"))
	return err == nil && vid >= 2 && vid <= 4094 && name == fmt.Sprintf("vlan-%d", vid)
}

// ValidateFirewallPolicyRequest checks the wire grammar before contacting the agent.
func ValidateFirewallPolicyRequest(rules FirewallRules) error {
	if _, err := normalizeForwards(rules.Forwards); err != nil {
		return err
	}
	for _, sources := range [][]string{rules.Allow, rules.Block} {
		if len(sources) > maxFirewallEntries {
			return ErrInvalidFirewallRules
		}
		if _, err := normalizedSources(sources); err != nil {
			return err
		}
	}
	if _, err := normalizeDevices(rules.Devices, nil); err != nil {
		return err
	}
	if rules.Devices == nil && rules.Policy == nil && !rules.advancedForwards() {
		return nil
	}
	if len(rules.Revision) != 64 || strings.IndexFunc(rules.Revision, func(r rune) bool {
		return !strings.ContainsRune("0123456789abcdef", r)
	}) >= 0 {
		return ErrInvalidFirewallRules
	}
	_, err := normalizePolicies(rules.Policy)
	return err
}

func normalizePolicies(input []PolicyRule) ([]PolicyRule, error) {
	if len(input) > maxFirewallEntries {
		return nil, ErrInvalidFirewallRules
	}
	rules := slices.Clone(input)
	for i := range rules {
		rule := &rules[i]
		ipv4 := rule.Family == "ipv4"
		if (!ipv4 && rule.Family != "ipv6") ||
			!isSegmentZone(rule.Source) || (rule.Destination != "wan" && !isSegmentZone(rule.Destination)) ||
			rule.Source == rule.Destination || (!ipv4 && (rule.Source != "lan" || rule.Destination != "wan")) ||
			(rule.Action != "allow" && rule.Action != "drop") ||
			!utf8.ValidString(rule.Comment) || len(rule.Comment) > 160 || strings.IndexFunc(rule.Comment, unicode.IsControl) >= 0 {
			return nil, ErrInvalidFirewallRules
		}
		switch rule.Protocol {
		case "tcp", "udp":
			if rule.FirstPort == 0 || rule.LastPort < rule.FirstPort {
				return nil, ErrInvalidFirewallRules
			}
		case "any", "icmp":
			if rule.FirstPort != 0 || rule.LastPort != 0 {
				return nil, ErrInvalidFirewallRules
			}
		default:
			return nil, ErrInvalidFirewallRules
		}
		for _, value := range []*string{&rule.SourceCIDR, &rule.TargetCIDR} {
			if *value == "" {
				continue
			}
			prefix, err := netip.ParsePrefix(*value)
			if err != nil || prefix.Addr().Is4In6() || prefix.Addr().Is4() != ipv4 {
				return nil, ErrInvalidFirewallRules
			}
			*value = prefix.Masked().String()
		}
		if rule.SourceMAC != "" {
			mac, err := net.ParseMAC(rule.SourceMAC)
			if err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" {
				return nil, ErrInvalidFirewallRules
			}
			rule.SourceMAC = mac.String()
		}
	}
	return rules, nil
}

type policyZone struct {
	device string
	prefix string
}

func policyZones(lan LANConfig) map[string]policyZone {
	zones := map[string]policyZone{"lan": {lanDevice(&lan), lan.Address}}
	for _, segment := range vlanSegments(lan.Bridge) {
		zones[fmt.Sprintf("vlan-%d", segment.VID)] = policyZone{vlanDevice(segment.VID), segment.Address}
	}
	return zones
}

func normalizeFirewallPolicies(lan LANConfig, input []PolicyRule) ([]PolicyRule, error) {
	rules, err := normalizePolicies(input)
	if err != nil || len(rules) == 0 {
		return rules, err
	}
	zones := policyZones(lan)
	for _, rule := range rules {
		if _, ok := zones[rule.Source]; !ok {
			return nil, ErrInvalidFirewallRules
		}
		if _, ok := zones[rule.Destination]; !ok && rule.Destination != "wan" {
			return nil, ErrInvalidFirewallRules
		}
	}
	return rules, nil
}

func policyCounter(index int) string {
	return fmt.Sprintf("policy_%d", index+1)
}

func activePolicy(rule PolicyRule, ipv6 *RoutedIPv6) bool {
	return rule.Enabled && (rule.Family == "ipv4" || ipv6 != nil)
}

func renderPolicySets(out *strings.Builder, rules []PolicyRule, ipv6 *RoutedIPv6) {
	for index, rule := range rules {
		if !activePolicy(rule, ipv6) {
			continue
		}
		key := policyCounter(index)
		fmt.Fprintf(out, " counter %s {}\n", key)
		for _, selector := range []struct{ suffix, prefix string }{{"src", rule.SourceCIDR}, {"dst", rule.TargetCIDR}} {
			if selector.prefix != "" {
				fmt.Fprintf(out, " set %s_%s { type %s_addr; flags interval; elements = { %s }; }\n",
					key, selector.suffix, rule.Family, selector.prefix)
			}
		}
		if rule.FirstPort != 0 {
			ports := strconv.Itoa(int(rule.FirstPort))
			if rule.FirstPort != rule.LastPort {
				ports += "-" + strconv.Itoa(int(rule.LastPort))
			}
			fmt.Fprintf(out, " set %s_ports { type inet_service; flags interval; elements = { %s }; }\n", key, ports)
		}
	}
}

func renderPolicies(out *strings.Builder, lan LANConfig, rules []PolicyRule, ipv6 *RoutedIPv6, zones firewallZones) {
	if len(rules) == 0 {
		return
	}
	out.WriteString(" chain zone_policy {\n  ct status dnat return\n")
	segments := policyZones(lan)
	replies := make(map[[2]string]bool)
	for index, rule := range rules {
		if !activePolicy(rule, ipv6) {
			continue
		}
		source := segments[rule.Source]
		dest := segments[rule.Destination]
		family, srcPrefix, output := "ip", netip.MustParsePrefix(source.prefix).Masked().String(), strconv.Quote(dest.device)
		if rule.Family == "ipv6" {
			family, srcPrefix, output = "ip6", ipv6.LANPrefix, strconv.Quote(ipv6.output(zones.wan[0]))
		} else if rule.Destination == "wan" {
			output = "@wan_devices"
		}
		key := policyCounter(index)
		fmt.Fprintf(out, "  iifname %q oifname %s %s saddr %s ct state new", source.device, output, family, srcPrefix)
		if rule.Destination != "wan" {
			fmt.Fprintf(out, " ip daddr %s", netip.MustParsePrefix(dest.prefix).Masked())
		} else if rule.Family == "ipv4" && len(segments) > 1 {
			out.WriteString(" ip daddr != @vlan_protected")
		}
		if rule.SourceCIDR != "" {
			fmt.Fprintf(out, " %s saddr @%s_src", family, key)
		}
		if rule.TargetCIDR != "" {
			fmt.Fprintf(out, " %s daddr @%s_dst", family, key)
		}
		if rule.SourceMAC != "" {
			fmt.Fprintf(out, " ether saddr %s", rule.SourceMAC)
		}
		switch rule.Protocol {
		case "icmp":
			proto := "icmp"
			if family == "ip6" {
				proto = "ipv6-icmp"
			}
			fmt.Fprintf(out, " meta l4proto %s", proto)
		case "tcp", "udp":
			fmt.Fprintf(out, " %s dport @%s_ports", rule.Protocol, key)
		}
		if rule.Action == "drop" {
			fmt.Fprintf(out, " counter name %s drop\n", key)
		} else {
			fmt.Fprintf(out, " counter name %s accept\n", key)
			if rule.Destination != "wan" {
				pair := [2]string{rule.Source, rule.Destination}
				slices.Sort(pair[:])
				replies[pair] = true
			}
		}
	}
	pairs := make([][2]string, 0, len(replies))
	for pair := range replies {
		pairs = append(pairs, pair)
	}
	slices.SortFunc(pairs, func(a, b [2]string) int {
		return strings.Compare(a[0]+"/"+a[1], b[0]+"/"+b[1])
	})
	for _, pair := range pairs {
		for _, direction := range [][2]string{pair, {pair[1], pair[0]}} {
			from, to := segments[direction[0]], segments[direction[1]]
			fmt.Fprintf(out, "  iifname %q oifname %q ip saddr %s ip daddr %s ct state established,related accept\n",
				from.device, to.device, netip.MustParsePrefix(from.prefix).Masked(), netip.MustParsePrefix(to.prefix).Masked())
		}
	}
	out.WriteString(" }\n")
}

func prefixRelation(earlier, later string) (overlap, covers bool) {
	if earlier == "" {
		return true, true
	}
	if later == "" {
		return true, netip.MustParsePrefix(earlier).Bits() == 0
	}
	a, b := netip.MustParsePrefix(earlier), netip.MustParsePrefix(later)
	return a.Overlaps(b), a.Bits() <= b.Bits() && a.Contains(b.Addr())
}

func policyWarnings(rules []PolicyRule) []PolicyWarning {
	warnings := []PolicyWarning{}
	for index, rule := range rules {
		if !rule.Enabled {
			continue
		}
		reportedConflict := false
		for earlier, first := range rules[:index] {
			if !first.Enabled || first.Source != rule.Source || first.Destination != rule.Destination || first.Family != rule.Family ||
				(first.Protocol != "any" && rule.Protocol != "any" && first.Protocol != rule.Protocol) ||
				(first.SourceMAC != "" && rule.SourceMAC != "" && first.SourceMAC != rule.SourceMAC) ||
				(first.FirstPort != 0 && rule.FirstPort != 0 && (first.LastPort < rule.FirstPort || rule.LastPort < first.FirstPort)) {
				continue
			}
			srcOverlap, srcCovers := prefixRelation(first.SourceCIDR, rule.SourceCIDR)
			dstOverlap, dstCovers := prefixRelation(first.TargetCIDR, rule.TargetCIDR)
			coversPort := first.FirstPort == 0 || (rule.FirstPort != 0 && first.FirstPort <= rule.FirstPort && first.LastPort >= rule.LastPort)
			coversProtocol := first.Protocol == "any" || first.Protocol == rule.Protocol
			coversMAC := first.SourceMAC == "" || first.SourceMAC == rule.SourceMAC
			if srcCovers && dstCovers && coversPort && coversProtocol && coversMAC {
				warnings = append(warnings, PolicyWarning{index + 1, earlier + 1, "shadowed"})
				break
			}
			if srcOverlap && dstOverlap && first.Action != rule.Action && !reportedConflict {
				warnings = append(warnings, PolicyWarning{index + 1, earlier + 1, "conflict"})
				reportedConflict = true
			}
		}
	}
	return warnings
}
