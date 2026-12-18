package network

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const maxFirewallEntries = 32

const FirewallRulesWireLimit = 64 * 1024

var ErrInvalidFirewallRules = errors.New("invalid_firewall_rules")
var ErrFirewallRulesRevision = errors.New("firewall_rules_revision_conflict")

type PortForward struct {
	Name       string   `json:"name,omitempty"`
	Enabled    *bool    `json:"enabled,omitempty"` // Missing on legacy, active forwards.
	WANEnd     uint16   `json:"wan_end,omitempty"`
	Sources    []string `json:"sources,omitempty"`
	Hairpin    bool     `json:"hairpin,omitempty"`
	Protocol   string   `json:"protocol"`
	WANPort    uint16   `json:"wan_port"`
	LANAddress string   `json:"lan_address"`
	LANPort    uint16   `json:"lan_port"`
}

type FirewallRules struct {
	Devices  []DeviceInternetRule `json:"devices"`
	Forwards []PortForward        `json:"forwards"`
	Allow    []string             `json:"allow"`
	Block    []string             `json:"block"`
	Policy   []PolicyRule         `json:"policy"`
	Revision string               `json:"revision,omitempty"`
}

type RuleCounter struct {
	Packets uint64 `json:"packets,string"`
	Bytes   uint64 `json:"bytes,string"`
}

type FirewallRulesStatus struct {
	DeviceStates   []DeviceInternetState  `json:"device_states,omitempty"`
	NATWarning     string                 `json:"nat_warning,omitempty"`
	Enabled        bool                   `json:"enabled"`
	Rules          FirewallRules          `json:"rules"`
	Counters       map[string]RuleCounter `json:"counters"`
	Warnings       []PolicyWarning        `json:"warnings"`
	PolicyZones    []string               `json:"policy_zones"`
	PolicyEditable bool                   `json:"policy_editable"`
	IPv6Routed     bool                   `json:"ipv6_routed"`
}

type firewallIngress struct {
	Backup   string
	Paths    []PathPolicy
	Excluded []string
	AutoIPv6 bool
	Device   string
	IPv4     []string
}

func (m *StaticWANManager) firewallRulesPath() string {
	return filepath.Join(filepath.Dir(m.statePath), "firewall-rules.json")
}

func (m *StaticWANManager) readFirewallRules() (FirewallRules, error) {
	rules := FirewallRules{Forwards: []PortForward{}, Allow: []string{}, Block: []string{}}
	data, exists, _, err := readStaticWANFile(m.firewallRulesPath())
	if err != nil || !exists {
		return rules, err
	}
	if err := json.Unmarshal(data, &rules); err != nil {
		return rules, err
	}
	return rules, nil
}

func normalizedSources(values []string) ([]string, error) {
	result := make([]string, 0, len(values))
	seen := make(map[netip.Prefix]bool, len(values))
	for _, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			if addr, addrErr := netip.ParseAddr(value); addrErr == nil && addr.Is4() {
				prefix = netip.PrefixFrom(addr, 32)
			}
		}
		if !prefix.IsValid() || !prefix.Addr().Is4() {
			return nil, ErrInvalidFirewallRules
		}
		prefix = prefix.Masked()
		if seen[prefix] {
			return nil, ErrInvalidFirewallRules
		}
		seen[prefix] = true
		result = append(result, prefix.String())
	}
	return result, nil
}

func normalizeFirewallRules(lan LANConfig, rules FirewallRules) (FirewallRules, error) {
	if len(rules.Forwards) > maxFirewallEntries || len(rules.Allow) > maxFirewallEntries || len(rules.Block) > maxFirewallEntries {
		return FirewallRules{}, ErrInvalidFirewallRules
	}
	var err error
	rules.Forwards, err = normalizeForwards(rules.Forwards)
	if err != nil {
		return FirewallRules{}, err
	}
	for _, rule := range rules.Forwards {
		if !validReservationAddress(lan, rule.LANAddress) {
			return FirewallRules{}, ErrInvalidFirewallRules
		}
	}
	rules.Allow, err = normalizedSources(rules.Allow)
	if err != nil {
		return FirewallRules{}, err
	}
	rules.Block, err = normalizedSources(rules.Block)
	if err != nil {
		return FirewallRules{}, err
	}
	rules.Devices, err = normalizeDevices(rules.Devices, policyZones(lan))
	if err != nil {
		return FirewallRules{}, err
	}
	rules.Policy, err = normalizeFirewallPolicies(lan, rules.Policy)
	return rules, err
}

func forwardCounter(rule PortForward) string {
	return "forward_" + strings.ReplaceAll(rule.Protocol, "+", "_") + "_" + strconv.FormatUint(uint64(rule.WANPort), 10)
}

func (m *StaticWANManager) forwardIngress(ctx context.Context) (firewallIngress, error) {
	route, err := m.preferredWAN(ctx)
	if err != nil || route.Device == "" {
		return firewallIngress{}, err
	}
	device, err := net.InterfaceByName(route.Device)
	// The route can disappear between the dump and interface lookup.
	if err != nil {
		return firewallIngress{}, nil
	}
	addresses, err := device.Addrs()
	if err != nil {
		return firewallIngress{}, err
	}
	ingress := firewallIngress{Device: route.Device}
	for _, value := range addresses {
		prefix, err := netip.ParsePrefix(value.String())
		if err == nil && prefix.Addr().Is4() {
			ingress.IPv4 = append(ingress.IPv4, prefix.Addr().String())
		}
	}
	slices.Sort(ingress.IPv4)
	return ingress, nil
}

func renderForwardCounters(out *strings.Builder, rules FirewallRules) {
	out.WriteString(" counter source_allowed {}\n counter source_blocked {}\n counter source_not_allowed {}\n")
	for _, rule := range rules.Forwards {
		if rule.active() {
			fmt.Fprintf(out, " counter %s {}\n", forwardCounter(rule))
		}
	}
}

func renderForwardNAT(out *strings.Builder, rules FirewallRules, ingress firewallIngress, lan, subnet string) {
	if len(rules.Forwards) == 0 || len(ingress.IPv4) == 0 {
		return
	}
	fmt.Fprintf(out, " set forward_wan_ipv4 { type ipv4_addr; elements = { %s }; }\n", strings.Join(ingress.IPv4, ", "))
	for _, list := range []struct {
		Name      string
		Addresses []string
	}{{"forward_allow", rules.Allow}, {"forward_block", rules.Block}} {
		if len(list.Addresses) != 0 {
			fmt.Fprintf(out, " set %s { type ipv4_addr; flags interval; auto-merge; elements = { %s }; }\n", list.Name, strings.Join(list.Addresses, ", "))
		}
	}
	var filter, dnat strings.Builder
	for _, rule := range rules.Forwards {
		if !rule.active() {
			continue
		}
		sources := "sources_" + forwardCounter(rule)
		if len(rule.Sources) > 0 {
			fmt.Fprintf(out, " set %s { type ipv4_addr; flags interval; auto-merge; elements = { %s }; }\n", sources, strings.Join(rule.Sources, ", "))
		}
		for _, proto := range strings.Split(rule.Protocol, "+") {
			match := fmt.Sprintf("iifname %q ip daddr @forward_wan_ipv4 %s dport %s", ingress.Device, proto, rule.portRange())
			if len(rules.Block) > 0 {
				fmt.Fprintf(&filter, "  %s ip saddr @forward_block counter name source_blocked drop\n", match)
			}
			if len(rules.Allow) > 0 {
				fmt.Fprintf(&filter, "  %s ip saddr != @forward_allow counter name source_not_allowed drop\n", match)
				fmt.Fprintf(&filter, "  %s ip saddr @forward_allow counter name source_allowed\n", match)
			}
			if len(rule.Sources) > 0 {
				fmt.Fprintf(&filter, "  %s ip saddr != @%s counter name source_not_allowed drop\n", match, sources)
				if rule.Hairpin {
					fmt.Fprintf(&filter, "  iifname %q ip saddr %s ip daddr @forward_wan_ipv4 %s dport %s ip saddr != @%s counter name source_not_allowed drop\n", lan, subnet, proto, rule.portRange(), sources)
				}
			}
			for offset := range rule.width() {
				fmt.Fprintf(&dnat, "  iifname %q ip daddr @forward_wan_ipv4 %s dport %d dnat ip to %s:%d\n", ingress.Device, proto, int(rule.WANPort)+offset, rule.LANAddress, int(rule.LANPort)+offset)
				if rule.Hairpin {
					fmt.Fprintf(&dnat, "  iifname %q ip saddr %s ip daddr @forward_wan_ipv4 %s dport %d dnat ip to %s:%d\n", lan, subnet, proto, int(rule.WANPort)+offset, rule.LANAddress, int(rule.LANPort)+offset)
				}
			}
		}
	}
	fmt.Fprintf(out, " chain forward_source {\n  type filter hook prerouting priority dstnat - 1; policy accept;\n%s }\n chain forward_dnat {\n  type nat hook prerouting priority dstnat; policy accept;\n%s }\n", filter.String(), dnat.String())
}

func renderForwardAllows(out *strings.Builder, rules FirewallRules, ingress firewallIngress, lan, subnet string) {
	if len(ingress.IPv4) == 0 {
		return
	}
	for _, rule := range rules.Forwards {
		if !rule.active() {
			continue
		}
		for _, proto := range strings.Split(rule.Protocol, "+") {
			for offset := range rule.width() {
				target := fmt.Sprintf("ct status dnat ct original ip daddr @forward_wan_ipv4 ip daddr %s %s dport %d ct original proto-dst %d counter name %s accept\n", rule.LANAddress, proto, int(rule.LANPort)+offset, int(rule.WANPort)+offset, forwardCounter(rule))
				fmt.Fprintf(out, "  iifname %q oifname %q %s", ingress.Device, lan, target)
				if rule.Hairpin {
					fmt.Fprintf(out, "  iifname %q oifname %q ip saddr %s %s", lan, lan, subnet, target)
				}
			}
		}
	}
	if rules.hasHairpin() {
		fmt.Fprintf(out, "  iifname %q oifname %q ct direction reply ct state established ct status dnat ct original ip daddr @forward_wan_ipv4 ip daddr %s accept\n", lan, lan, subnet)
	}
}

func (m *StaticWANManager) firewallCounters(ctx context.Context, rules FirewallRules) (map[string]RuleCounter, error) {
	output, err := m.runNetAdmin(ctx, "/usr/sbin/nft", "-j", "list", "table", "inet", firewallTable)
	if err != nil {
		return nil, err
	}
	var inventory struct {
		Entries []struct {
			Counter *struct {
				Name    string `json:"name"`
				Packets uint64 `json:"packets"`
				Bytes   uint64 `json:"bytes"`
			} `json:"counter"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(output), &inventory); err != nil {
		return nil, err
	}
	keys := map[string]bool{"source_allowed": true, "source_blocked": true, "source_not_allowed": true}
	for _, rule := range rules.Forwards {
		keys[forwardCounter(rule)] = true
	}
	for index := range rules.Policy {
		keys[policyCounter(index)] = true
	}
	result := map[string]RuleCounter{}
	for _, item := range inventory.Entries {
		if counter := item.Counter; counter != nil && (keys[counter.Name] || strings.HasPrefix(counter.Name, "device_") || strings.HasPrefix(counter.Name, "pbr_")) {
			result[counter.Name] = RuleCounter{Packets: counter.Packets, Bytes: counter.Bytes}
		}
	}
	return result, nil
}

func (m *StaticWANManager) FirewallRulesStatus(ctx context.Context) (FirewallRulesStatus, error) {
	var result FirewallRulesStatus
	err := withFileLock(wanLockPath(m.statePath), func() error {
		state, err := m.readFirewall()
		if err != nil {
			return err
		}
		result.Enabled = state != nil
		if ingress, err := m.forwardIngress(ctx); err == nil {
			result.NATWarning = natWarning(ingress.IPv4)
		}
		result.Rules, err = m.readFirewallRules()
		if err != nil {
			return err
		}
		result.Rules.Policy, err = normalizePolicies(result.Rules.Policy)
		if err != nil {
			return err
		}
		result.Rules.Revision = ruleRevision(result.Rules)
		result.Warnings = policyWarnings(result.Rules.Policy)
		result.PolicyZones = []string{"lan", "wan"}
		if result.Enabled {
			result.Counters, _ = m.firewallCounters(ctx, result.Rules)
			lan, err := ManagedLAN(m.lanPath())
			if err != nil {
				return err
			}
			if lan != nil {
				result.PolicyEditable = state.ZoneRevision == firewallZonesRevision
				for _, segment := range vlanSegments(lan.Bridge) {
					result.PolicyZones = append(result.PolicyZones, fmt.Sprintf("vlan-%d", segment.VID))
				}
				routing, err := m.routingConfig(*lan)
				if err != nil {
					return err
				}
				routing.IPv6 = m.firewallIPv6(ctx, routing)
				result.IPv6Routed = routing.IPv6 != nil
				result.DeviceStates, err = m.installedDeviceStates(ctx, *lan, result.Rules.Devices, result.Counters)
				if err != nil {
					return err
				}
				m.deviceAddresses(ctx, *lan, routing.IPv6, result.Rules.Devices, result.DeviceStates)
			}
		}
		return nil
	})
	return result, err
}

func (m *StaticWANManager) ApplyFirewallRules(ctx context.Context, requested FirewallRules) (StaticWANTransaction, error) {
	var transaction StaticWANTransaction
	err := withFileLock(wanLockPath(m.statePath), func() error {
		lan, err := ManagedLAN(m.lanPath())
		if err != nil {
			return err
		}
		state, err := m.readFirewall()
		if err != nil {
			return err
		}
		if lan == nil || state == nil {
			return ErrFirewallUnavailable
		}
		for _, path := range []string{m.statePath, filepath.Join(filepath.Dir(m.statePath), "wan-pppoe")} {
			pending, err := (&StaticWANManager{statePath: path}).hasPendingTransaction()
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if pending {
				return ErrStaticWANPending
			}
		}
		current, err := m.readFirewallRules()
		if err != nil {
			return err
		}
		if ValidateFirewallPolicyRequest(requested) != nil || (requested.Policy != nil || requested.Devices != nil) && state.ZoneRevision != firewallZonesRevision {
			return ErrInvalidFirewallRules
		}
		if (requested.Revision != "" || current.advancedForwards() || len(current.Devices) > 0) && requested.Revision != ruleRevision(current) {
			return ErrFirewallRulesRevision
		}
		if requested.Policy == nil {
			requested.Policy = current.Policy
		}
		if requested.Devices == nil {
			requested.Devices = current.Devices
		}
		requested.Revision = ""
		rules, err := normalizeFirewallRules(*lan, requested)
		if err != nil {
			return err
		}
		now := m.now()
		transaction, err = m.startTransaction(ctx, staticWANRecord{FirewallExpiry: &now, FirewallRules: true}, m.firewallRulesPath(), func() error {
			if err := writeJSONFile(m.firewallRulesPath(), rules); err != nil {
				return err
			}
			if err := m.installFirewallRules(ctx, *lan); err != nil {
				return err
			}
			if err := m.syncVLANSwitchRoutes(ctx, *lan); err != nil {
				return err
			}
			if len(rules.Policy) > 0 || len(rules.Forwards) > 0 || len(rules.Devices) > 0 || len(current.Devices) > 0 {
				routing, err := m.routingConfig(*lan)
				if err != nil {
					return err
				}
				routing.IPv6 = m.firewallIPv6(ctx, routing)
				counters, err := m.firewallCounters(ctx, rules)
				if err != nil {
					return err
				}
				if _, err := m.installedDeviceStates(ctx, *lan, rules.Devices, counters); err != nil {
					return err
				}
				for _, rule := range rules.Forwards {
					_, installed := counters[forwardCounter(rule)]
					if installed != rule.active() {
						return ErrFirewallUnavailable
					}
				}
				for index, rule := range rules.Policy {
					_, installed := counters[policyCounter(index)]
					if installed != activePolicy(rule, routing.IPv6) {
						return ErrFirewallUnavailable
					}
				}
			}
			return nil
		})
		return err
	})
	return transaction, err
}

func (m *StaticWANManager) restoreFirewallRules(ctx context.Context, directory string, backup staticWANBackup) error {
	path := m.firewallRulesPath()
	if backup.OriginalExists {
		data, err := os.ReadFile(filepath.Join(directory, "original"))
		if err != nil {
			return err
		}
		if err := writeAtomicFile(path, data, os.FileMode(backup.OriginalMode)); err != nil {
			return err
		}
	} else if err := removeRegularFile(path); err != nil {
		return err
	}
	previous, err := os.ReadFile(filepath.Join(directory, "firewall.previous"))
	if err == nil {
		if err := m.applyFirewallContent(ctx, previous); err != nil {
			return err
		}
		lan, err := ManagedLAN(m.lanPath())
		if err != nil {
			return err
		}
		if lan == nil {
			return ErrFirewallUnavailable
		}
		return m.syncVLANSwitchRoutes(ctx, *lan)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// Transactions created before policy rules did not save the rendered table.
	lan, err := ManagedLAN(m.lanPath())
	if err != nil {
		return err
	}
	if lan == nil {
		return ErrFirewallUnavailable
	}
	return m.installFirewallRules(ctx, *lan)
}
