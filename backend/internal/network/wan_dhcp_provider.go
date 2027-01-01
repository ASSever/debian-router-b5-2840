package network

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const dhcpProviderMarker = "# router-wan-dhcp "

var ErrWANProvider = errors.New("invalid_wan_dhcp_provider")
var ErrWANProviderMetric = errors.New("wan_dhcp_metric_conflicts_with_management")

// WANProviderConfig controls the DHCPv4 client and its upstream DNS policy.
// Empty DNSMode preserves the resolver policy of an existing installation.
type WANProviderConfig struct {
	ClientID string   `json:"client_id,omitempty"`
	Hostname string   `json:"hostname,omitempty"`
	Metric   uint32   `json:"route_metric,omitempty"`
	DNSMode  string   `json:"dns_mode,omitempty"`
	DNS      []string `json:"dns,omitempty"`
}

type WANProviderRequest struct {
	WANProviderConfig
	Revision *uint64 `json:"revision"`
}

func ValidateWANProvider(config WANProviderConfig) error {
	if config.ClientID != "" && config.ClientID != "mac" && config.ClientID != "duid" && config.ClientID != "duid-only" {
		return ErrWANProvider
	}
	if config.Hostname != "" {
		name := config.Hostname
		if len(name) > 63 || name[0] == '-' || name[len(name)-1] == '-' {
			return ErrWANProvider
		}
		for _, c := range name {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return ErrWANProvider
			}
		}
	}
	if config.DNSMode != "" && config.DNSMode != "auto" && config.DNSMode != "manual" ||
		config.DNSMode != "manual" && len(config.DNS) != 0 ||
		config.DNSMode == "manual" && (len(config.DNS) == 0 || len(config.DNS) > 3) {
		return ErrWANProvider
	}
	seen := map[netip.Addr]bool{}
	for _, value := range config.DNS {
		ip, err := netip.ParseAddr(value)
		if err != nil || !isUsableIPv4(ip) || ip.String() != value || seen[ip] {
			return ErrWANProvider
		}
		seen[ip] = true
	}
	return nil
}

func (c WANProviderConfig) empty() bool {
	return c.ClientID == "" && c.Hostname == "" && c.Metric == 0 && c.DNSMode == "" && len(c.DNS) == 0
}

func (c WANProviderConfig) render(legacy string, cloned bool) string {
	id := c.ClientID
	if id == "" && cloned {
		id = "mac"
	}
	var network, dhcp strings.Builder
	if c.DNSMode == "manual" {
		for _, address := range c.DNS {
			fmt.Fprintf(&network, "DNS=%s\n", address)
		}
		dhcp.WriteString("UseDNS=no\n")
	} else if c.DNSMode == "auto" {
		dhcp.WriteString("UseDNS=yes\n")
	}
	if id != "" {
		fmt.Fprintf(&dhcp, "ClientIdentifier=%s\n", id)
	}
	if c.Hostname != "" {
		fmt.Fprintf(&dhcp, "SendHostname=yes\nHostname=%s\n", c.Hostname)
	}
	if c.Metric != 0 {
		legacy = strings.Replace(legacy, "RouteMetric=5000\n", fmt.Sprintf("RouteMetric=%d\n", c.Metric), 1)
	}
	return network.String() + legacy + dhcp.String()
}

func renderProviderBase(device string, config WANProviderConfig) []byte {
	if config.empty() {
		return renderBaseDHCP(device)
	}
	metadata, _ := json.Marshal(config)
	base := string(renderBaseDHCP(device))
	head, tail, _ := strings.Cut(base, "[Network]\n")
	return []byte(dhcpProviderMarker + string(metadata) + "\n" + head + "[Network]\n" + config.render(tail, false))
}

func importProviderBase(content []byte, device string) (*WANProviderConfig, bool) {
	header, _, _ := bytes.Cut(content, []byte("\n"))
	raw, found := bytes.CutPrefix(header, []byte(dhcpProviderMarker))
	if !found {
		return nil, false
	}
	var config WANProviderConfig
	if json.Unmarshal(raw, &config) != nil || ValidateWANProvider(config) != nil ||
		!bytes.Equal(content, renderProviderBase(device, config)) {
		return nil, true
	}
	return &config, true
}

func (m *StaticWANManager) ApplyWANProvider(ctx context.Context, request WANProviderRequest) (StaticWANTransaction, error) {
	config := request.WANProviderConfig
	if err := ValidateWANProvider(config); err != nil {
		return StaticWANTransaction{}, err
	}
	if err := m.ensureStateDirectory(); err != nil {
		return StaticWANTransaction{}, err
	}
	var transaction StaticWANTransaction
	err := m.withDHCPMutation(func() error {
		if err := requireStableNetwork(m.statePath); err != nil {
			return err
		}
		if err := m.checkLineRevision(request.Revision); err != nil {
			return err
		}
		input, err := m.wanModeInput(ctx)
		if err != nil {
			return err
		}
		if input.protocol != "dhcp" {
			return ErrDHCPWANMode
		}
		if err := m.validateProviderRoute(ctx, config); err != nil {
			return err
		}
		if err := validateProviderDNSLinks(config); err != nil {
			return err
		}
		if input.line != nil {
			line := *input.line
			line.Provider = &config
			transaction, err = m.startLineChange(ctx, line)
			return err
		}
		_, exists, info, err := readStaticWANFile(m.configPath)
		if err != nil || !exists {
			return ErrWANMode
		}
		record := staticWANRecord{DHCP: true, VerifyWANMode: true, Provider: &config}
		transaction, err = m.startTransaction(ctx, record, m.configPath, func() error {
			if err := m.writeNetworkConfig(renderProviderBase(roles.Active().WAN, config), os.FileMode(info.Mode().Perm())); err != nil {
				return err
			}
			return m.reconfigureWAN(ctx)
		})
		return err
	})
	return transaction, err
}

func validateProviderDNSLinks(config WANProviderConfig) error {
	if len(config.DNS) == 0 {
		return nil
	}
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return err
	}
	for _, address := range addresses {
		prefix, err := netip.ParsePrefix(address.String())
		if err == nil && slices.Contains(config.DNS, prefix.Addr().Unmap().String()) {
			return ErrWANProvider
		}
	}
	return nil
}

func (m *StaticWANManager) validateProviderRoute(ctx context.Context, config WANProviderConfig) error {
	if config.Metric == 0 {
		return nil
	}
	routes, err := m.ipRoutes(ctx, "table", "main", "default")
	if err != nil {
		return err
	}
	for _, route := range routes {
		if route.Device == roles.Active().Management && uint64(config.Metric) <= uint64(route.Metric) {
			return ErrWANProviderMetric
		}
	}
	return nil
}

func sameProvider(a, b WANProviderConfig) bool {
	return a.ClientID == b.ClientID && a.Hostname == b.Hostname && a.Metric == b.Metric &&
		a.DNSMode == b.DNSMode && slices.Equal(a.DNS, b.DNS)
}

func (m *StaticWANManager) providerMatches(ctx context.Context, input wanProfileInput, want *WANProviderConfig) bool {
	if want == nil {
		return true
	}
	actual := WANProviderConfig{}
	if input.provider != nil {
		actual = *input.provider
	}
	if !sameProvider(actual, *want) {
		return false
	}
	if want.Metric != 0 {
		routes, err := m.ipRoutes(ctx, "table", "main", "default")
		if err != nil || !slices.ContainsFunc(routes, func(route firewallRoute) bool {
			return route.Device == input.transportDevice() && route.Destination == "default" &&
				route.Protocol == "dhcp" && route.Metric == int(want.Metric)
		}) {
			return false
		}
	}
	status := input.dhcpStatus()
	switch want.DNSMode {
	case "auto":
		return len(wanDNSAddresses(status, "DHCPv4")) > 0 && m.wanForwardersReady(ctx, input)
	case "manual":
		expected := uniqueSorted(slices.Clone(want.DNS))
		return slices.Equal(wanDNSAddresses(status, "static"), expected) &&
			len(wanDNSAddresses(status, "DHCPv4")) == 0 && m.wanForwardersReady(ctx, input)
	default:
		return m.wanForwardersReady(ctx, input)
	}
}

// ProviderCandidateReady preserves readiness for legacy static transactions and
// uses the same live mode checks as Confirm for profile and provider changes.
func (m *StaticWANManager) ProviderCandidateReady(ctx context.Context, id string) bool {
	if !validStaticWANTransactionID(id) {
		return false
	}
	_, record, err := m.loadTransaction(id)
	if err != nil {
		return false
	}
	return (!record.VerifyWANMode && record.Provider == nil) || m.matchesWANChange(ctx, record)
}
