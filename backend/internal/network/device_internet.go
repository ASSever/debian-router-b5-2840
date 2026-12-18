package network

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// A rule can restrict forwarding to the WAN. It never grants access that the
// zone firewall or a later policy would deny.
type DeviceInternetRule struct {
	Zone     string            `json:"zone"`
	MAC      string            `json:"mac"`
	Action   string            `json:"action"`
	Schedule *InternetSchedule `json:"schedule,omitempty"`
}

type InternetSchedule struct {
	Timezone     string `json:"timezone"`
	Days         []int  `json:"days"` // ISO weekdays, Monday = 1
	Start        string `json:"start"`
	End          string `json:"end"`
	ClockFailure string `json:"clock_failure"`
}

type DeviceInternetState struct {
	Action    string   `json:"action"`
	Reason    string   `json:"reason"`
	Addresses []string `json:"addresses,omitempty"`
}

func validDeviceAction(action string) bool { return action == "block" || action == "allow" }

func (s InternetSchedule) valid() bool {
	if len(s.Timezone) > 64 || s.Timezone == "" || s.Timezone == "Local" || strings.Contains(s.Timezone, "..") ||
		strings.IndexFunc(s.Timezone, func(c rune) bool {
			return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("_+-/", c))
		}) >= 0 ||
		len(s.Days) == 0 || len(s.Days) > 7 || !validDeviceAction(s.ClockFailure) || s.Start == s.End {
		return false
	}
	if _, err := time.LoadLocation(s.Timezone); err != nil {
		return false
	}
	for _, v := range []string{s.Start, s.End} {
		if _, err := time.Parse("15:04", v); len(v) != 5 || err != nil {
			return false
		}
	}
	for i, d := range s.Days {
		if d < 1 || d > 7 || slices.Contains(s.Days[:i], d) {
			return false
		}
	}
	return true
}

func normalizeDevices(input []DeviceInternetRule, zones map[string]policyZone) ([]DeviceInternetRule, error) {
	if len(input) > maxFirewallEntries {
		return nil, ErrInvalidFirewallRules
	}
	result := slices.Clone(input)
	seen := map[[2]string]bool{}
	for i := range result {
		rule := &result[i]
		mac, err := net.ParseMAC(rule.MAC)
		_, known := zones[rule.Zone]
		if !isSegmentZone(rule.Zone) || zones != nil && !known || err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" ||
			!validDeviceAction(rule.Action) || rule.Schedule != nil && !rule.Schedule.valid() {
			return nil, ErrInvalidFirewallRules
		}
		rule.MAC = mac.String()
		key := [2]string{rule.Zone, rule.MAC}
		if seen[key] {
			return nil, ErrInvalidFirewallRules
		}
		seen[key] = true
	}
	return result, nil
}

// Compare local clock readings, not elapsed durations. A skipped minute never
// matches and both instances of a repeated minute have the same policy.
func (rule DeviceInternetRule) decision(now time.Time, synced bool) DeviceInternetState {
	s := rule.Schedule
	if s == nil {
		return DeviceInternetState{Action: rule.Action, Reason: "manual"}
	}
	loc, err := time.LoadLocation(s.Timezone)
	if err != nil || !synced || now.Year() < 2024 || now.Year() > 2099 {
		return DeviceInternetState{Action: s.ClockFailure, Reason: "clock"}
	}
	t := now.In(loc)
	minute := t.Format("15:04")
	day := (int(t.Weekday())+6)%7 + 1
	inside := minute >= s.Start && minute < s.End
	if s.Start > s.End {
		inside = minute >= s.Start || minute < s.End
		if minute < s.End {
			day = (day+5)%7 + 1
		}
	}
	if inside && slices.Contains(s.Days, day) {
		return DeviceInternetState{Action: rule.Action, Reason: "inside"}
	}
	action := "block"
	if rule.Action == "block" {
		action = "allow"
	}
	return DeviceInternetState{Action: action, Reason: "outside"}
}

func (state DeviceInternetState) counter(i int) string {
	return fmt.Sprintf("device_%d_%s_%s", i+1, state.Reason, state.Action)
}

// Read-back can coincide with a minute boundary, so verify the installed
// action against its reason without making a second wall-clock decision.
func (rule DeviceInternetRule) matchesDecision(state DeviceInternetState) bool {
	if rule.Schedule == nil {
		return state.Reason == "manual" && state.Action == rule.Action
	}
	switch state.Reason {
	case "inside":
		return state.Action == rule.Action
	case "outside":
		return state.Action != rule.Action
	case "clock":
		return state.Action == rule.Schedule.ClockFailure
	}
	return false
}

// Observe the installed decision rather than displaying a calculated state
// before the agent applies it. A counter declaration alone is insufficient.
func (m *StaticWANManager) installedDeviceStates(ctx context.Context, lan LANConfig, rules []DeviceInternetRule, counters map[string]RuleCounter) ([]DeviceInternetState, error) {
	count := 0
	for key := range counters {
		if strings.HasPrefix(key, "device_") {
			count++
		}
	}
	if count != len(rules) {
		return nil, ErrFirewallUnavailable
	}
	if count == 0 {
		return nil, nil
	}
	data, err := m.runNetAdmin(ctx, "/usr/sbin/nft", "-j", "list", "chain", "inet", firewallTable, "device_internet")
	if err != nil {
		return nil, err
	}
	return parseDeviceChain(data, policyZones(lan), rules, counters)
}

type deviceExpression struct {
	Match struct {
		Op   string
		Left struct {
			Meta    struct{ Key string }
			Payload struct{ Protocol, Field string }
		}
		Right string
	}
	Counter      string
	Drop, Return json.RawMessage
}

type deviceChainEntry struct {
	Rule *struct {
		Chain string
		Expr  []deviceExpression
	}
}

func parseDeviceChain(data string, zones map[string]policyZone, rules []DeviceInternetRule, counters map[string]RuleCounter) ([]DeviceInternetState, error) {
	var table struct {
		Entries []deviceChainEntry `json:"nftables"`
	}
	if json.Unmarshal([]byte(data), &table) != nil {
		return nil, ErrFirewallUnavailable
	}
	states := make([]DeviceInternetState, len(rules))
	i := 0
	for _, entry := range table.Entries {
		if entry.Rule == nil {
			continue
		}
		expr := entry.Rule.Expr
		if i >= len(rules) || entry.Rule.Chain != "device_internet" || len(expr) != 4 {
			return nil, ErrFirewallUnavailable
		}
		dev, mac := expr[0].Match, expr[1].Match
		if dev.Op != "==" || dev.Left.Meta.Key != "iifname" || dev.Right != zones[rules[i].Zone].device ||
			mac.Op != "==" || mac.Left.Payload.Protocol != "ether" || mac.Left.Payload.Field != "saddr" || mac.Right != rules[i].MAC {
			return nil, ErrFirewallUnavailable
		}
		if _, ok := counters[expr[2].Counter]; !ok {
			return nil, ErrFirewallUnavailable
		}
		action := "allow"
		if expr[3].Drop != nil {
			action = "block"
		} else if expr[3].Return == nil {
			return nil, ErrFirewallUnavailable
		}
		for _, reason := range []string{"manual", "inside", "outside", "clock"} {
			state := DeviceInternetState{Reason: reason, Action: action}
			if expr[2].Counter == state.counter(i) {
				states[i] = state
			}
		}
		if !rules[i].matchesDecision(states[i]) {
			return nil, ErrFirewallUnavailable
		}
		i++
	}
	if i != len(rules) {
		return nil, ErrFirewallUnavailable
	}
	return states, nil
}

// A provisional ruleset may cross a time boundary during the confirmation
// window. Keep the candidate current without confirming it or changing routes.
func (m *StaticWANManager) refreshPendingDeviceSchedule(ctx context.Context) error {
	rules, err := m.readFirewallRules()
	if err != nil {
		return err
	}
	routing, err := m.readRouting()
	if err != nil || !routing.IPv6Auto && !slices.ContainsFunc(rules.Devices, func(r DeviceInternetRule) bool { return r.Schedule != nil }) {
		return err
	}
	lan, err := ManagedLAN(m.lanPath())
	if err != nil || lan == nil {
		return ErrFirewallUnavailable
	}
	content, err := m.firewallContent(ctx, *lan)
	if err != nil {
		return err
	}
	last, _, _, err := readStaticWANFile(m.appliedFirewallPath())
	if err != nil || bytes.Equal(content, last) {
		return err
	}
	return m.applyFirewallContent(ctx, content)
}

func renderDeviceInternet(out *strings.Builder, lan LANConfig, rules []DeviceInternetRule, now time.Time, synced bool) {
	if len(rules) == 0 {
		return
	}
	zones := policyZones(lan)
	var chain strings.Builder
	for i, rule := range rules {
		state := rule.decision(now, synced)
		key := state.counter(i)
		fmt.Fprintf(out, " counter %s {}\n", key)
		verdict := "return"
		if state.Action == "block" {
			verdict = "drop"
		}
		// Match every packet's ingress and Ethernet source, including established
		// flows and the first packet after a DHCP renewal or IPv6 privacy rotation.
		fmt.Fprintf(&chain, "  iifname %q ether saddr %s counter name %s %s\n", zones[rule.Zone].device, rule.MAC, key, verdict)
	}
	fmt.Fprintf(out, " chain device_internet {\n%s }\n", chain.String())
}

// Addresses are evidence from the current kernel neighbour snapshot only.
// Never transfer a restriction to a new owner of a previously observed IP.
func (m *StaticWANManager) deviceAddresses(ctx context.Context, lan LANConfig, ipv6 *RoutedIPv6, rules []DeviceInternetRule, states []DeviceInternetState) {
	if len(rules) == 0 {
		return
	}
	raw, err := m.runNetAdmin(ctx, "/usr/sbin/ip", "-j", "neigh", "show")
	if err != nil || len(raw) > maxNeighborOutput {
		return
	}
	var entries []struct {
		Device  string   `json:"dev"`
		Address string   `json:"dst"`
		MAC     string   `json:"lladdr"`
		State   []string `json:"state"`
	}
	if json.Unmarshal([]byte(raw), &entries) != nil {
		return
	}
	zones := policyZones(lan)
	for i, rule := range rules {
		zone := zones[rule.Zone]
		prefix, err := netip.ParsePrefix(zone.prefix)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.Device != zone.device || e.MAC != rule.MAC {
				continue
			}
			switch neighborState(e.State) {
			case "REACHABLE", "PERMANENT", "DELAY", "PROBE":
			default:
				continue
			}
			addr, err := netip.ParseAddr(e.Address)
			if err != nil || !addr.IsGlobalUnicast() {
				continue
			}
			if addr.Is6() && ipv6 != nil && rule.Zone == "lan" {
				p, err := netip.ParsePrefix(ipv6.LANPrefix)
				if err != nil || !p.Contains(addr) {
					continue
				}
			} else if !prefix.Contains(addr) {
				continue
			}
			states[i].Addresses = append(states[i].Addresses, addr.String())
			if len(states[i].Addresses) == 4 {
				break
			}
		}
	}
}
