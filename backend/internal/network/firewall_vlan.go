package network

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

func renderVLANFirewallSets(out *strings.Builder, lan LANConfig) {
	segments := vlanSegments(lan.Bridge)
	if len(segments) == 0 {
		return
	}
	devices := make([]string, 0, len(segments))
	prefixes := []string{netip.MustParsePrefix(lan.Address).Masked().String()}
	for _, s := range segments {
		devices = append(devices, strconv.Quote(vlanDevice(s.VID)))
		prefixes = append(prefixes, netip.MustParsePrefix(s.Address).Masked().String())
	}
	prefixes = append(prefixes, vlanManagementPrefixes()...)
	fmt.Fprintf(out, " set vlan_devices { type ifname; elements = { %s }; }\n", strings.Join(devices, ", "))
	fmt.Fprintf(out, " set vlan_protected { type ipv4_addr; flags interval; auto-merge; elements = { %s }; }\n", strings.Join(prefixes, ", "))
}

func renderVLANFirewallInput(out *strings.Builder, lan LANConfig) {
	segments := vlanSegments(lan.Bridge)
	if len(segments) == 0 {
		return
	}
	for _, s := range segments {
		prefix := netip.MustParsePrefix(s.Address)
		device := vlanDevice(s.VID)
		fmt.Fprintf(out, "  iifname %q ip protocol udp udp sport 68 udp dport 67 accept\n", device)
		fmt.Fprintf(out, "  iifname %q ip saddr %s ip daddr %s meta l4proto { tcp, udp } th dport 53 accept\n",
			device, prefix.Masked(), prefix.Addr())
		fmt.Fprintf(out, "  iifname != { %q, \"lo\" } ip daddr %s counter drop\n", device, prefix.Addr())
	}
	out.WriteString("  iifname @vlan_devices counter drop\n")
}

func renderVLANFirewallForward(out *strings.Builder, lan LANConfig) {
	segments := vlanSegments(lan.Bridge)
	if len(segments) == 0 {
		return
	}
	out.WriteString("  iifname @vlan_devices ip daddr @vlan_protected counter drop\n")
	// Fail closed if policy routes have not yet installed the local VLAN links.
	fmt.Fprintf(out, "  iifname %q oifname @wan_devices ip daddr @vlan_protected counter drop\n", lanDevice(&lan))
	out.WriteString("  oifname @vlan_devices ct status dnat counter drop\n")
	for _, s := range segments {
		subnet, device := netip.MustParsePrefix(s.Address).Masked(), vlanDevice(s.VID)
		fmt.Fprintf(out, "  iifname %q oifname @wan_devices ip saddr %s ct state new,established,related counter accept\n", device, subnet)
		fmt.Fprintf(out, "  iifname @wan_devices oifname %q ip daddr %s ct state established,related counter accept\n", device, subnet)
	}
	out.WriteString("  iifname @vlan_devices counter drop\n  oifname @vlan_devices counter drop\n")
}

func renderVLANFirewallNAT(out *strings.Builder, lan LANConfig) {
	for _, s := range vlanSegments(lan.Bridge) {
		fmt.Fprintf(out, "  iifname %q oifname @wan_devices ip saddr %s counter masquerade\n",
			vlanDevice(s.VID), netip.MustParsePrefix(s.Address).Masked())
	}
}
