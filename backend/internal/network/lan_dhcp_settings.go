package network

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

const lanDefaultLeaseSeconds = 12 * 60 * 60

// LANDHCPSettings is stored only when explicitly configured. A nil profile
// preserves the legacy DHCP server, router address and 12-hour lease.
type LANDHCPSettings struct {
	Enabled      *bool    `json:"enabled"`
	LeaseSeconds int      `json:"lease_seconds"`
	Gateway      string   `json:"gateway,omitempty"`
	DNS          []string `json:"dns,omitempty"`
	Domain       string   `json:"domain,omitempty"`
	NTP          []string `json:"ntp,omitempty"`
}

var errInvalidLANDHCP = errors.New("invalid_lan_dhcp")
var ErrLANDHCPDisableConfirmation = errors.New("confirm_lan_dhcp_disabled")
var lanDomainLabel = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func (c LANConfig) DHCPDisabled() bool {
	return c.DHCP != nil && c.DHCP.Enabled != nil && !*c.DHCP.Enabled
}

func validateLANDHCP(lan LANConfig, prefix netip.Prefix) error {
	dhcp := lan.DHCP
	if dhcp == nil {
		return nil
	}
	if dhcp.Enabled == nil || dhcp.LeaseSeconds < 120 || dhcp.LeaseSeconds > 7*24*60*60 {
		return errInvalidLANDHCP
	}
	if dhcp.Gateway != "" {
		gateway, err := netip.ParseAddr(dhcp.Gateway)
		if err != nil || !usableLANAddress(prefix.Masked(), gateway) {
			return errInvalidLANDHCP
		}
		first, _ := netip.ParseAddr(lan.PoolStart)
		last, _ := netip.ParseAddr(lan.PoolEnd)
		if gateway.Compare(first) >= 0 && gateway.Compare(last) <= 0 {
			return errInvalidLANDHCP
		}
	}
	for _, list := range [][]string{dhcp.DNS, dhcp.NTP} {
		if len(list) > 3 {
			return errInvalidLANDHCP
		}
		seen := map[netip.Addr]bool{}
		for _, raw := range list {
			address, err := netip.ParseAddr(raw)
			if err != nil || !address.Is4() || !isUsableIPv4(address) || seen[address] {
				return errInvalidLANDHCP
			}
			seen[address] = true
		}
	}
	if len(dhcp.Domain) > 253 {
		return errInvalidLANDHCP
	}
	if dhcp.Domain != "" {
		for _, label := range strings.Split(dhcp.Domain, ".") {
			if !lanDomainLabel.MatchString(label) {
				return errInvalidLANDHCP
			}
		}
	}
	return nil
}

func appendLANDHCP(content []byte, config LANConfig, device, address, hosts string) []byte {
	dhcp := config.DHCP
	if config.DHCPDisabled() {
		return fmt.Appendf(content, "no-dhcp-interface=%s\n", device)
	}
	gateway, dns, lease := address, address, "12h"
	if dhcp != nil {
		if dhcp.Gateway != "" {
			gateway = dhcp.Gateway
		}
		if len(dhcp.DNS) != 0 {
			dns = strings.Join(dhcp.DNS, ",")
		}
		if dhcp.LeaseSeconds != lanDefaultLeaseSeconds {
			lease = fmt.Sprintf("%ds", dhcp.LeaseSeconds)
		}
	}
	content = fmt.Appendf(content, "dhcp-authoritative\ndhcp-range=%s,%s,%s\ndhcp-option=option:router,%s\ndhcp-option=option:dns-server,%s\ndhcp-leasefile=/var/lib/debian-router-lan/leases/dnsmasq.leases\ndhcp-hostsfile=%s\n",
		config.PoolStart, config.PoolEnd, lease, gateway, dns, hosts)
	if dhcp != nil {
		if dhcp.Domain != "" {
			content = fmt.Appendf(content, "dhcp-option=option:domain-name,%s\n", dhcp.Domain)
		}
		if len(dhcp.NTP) != 0 {
			content = fmt.Appendf(content, "dhcp-option=option:ntp-server,%s\n", strings.Join(dhcp.NTP, ","))
		}
	}
	return content
}
