package network

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

// WanProfile describes the configured mode and the observed state independently.
// It contains no credentials or arbitrary text read from the system.
type WanProfile struct {
	DHCPProvider    *WANProviderConfig `json:"dhcp_provider,omitempty"`
	IPv4Source      string             `json:"ipv4_source,omitempty"`
	DNSSource       string             `json:"dns_source,omitempty"`
	CanSwitchIPv4   bool               `json:"can_switch_ipv4"`
	Revision        uint64             `json:"revision"`
	Protocol        string             `json:"protocol"`
	Source          string             `json:"source"`
	State           string             `json:"state"`
	PhysicalDevice  string             `json:"physical_device"`
	EffectiveDevice string             `json:"effective_device,omitempty"`
	PhysicalCarrier *bool              `json:"physical_carrier"`
	IPv4            wanIPProfile       `json:"ipv4"`
	IPv6            wanIPProfile       `json:"ipv6"`
	MTU             int                `json:"mtu,omitempty"`
	MAC             string             `json:"mac,omitempty"`
	VLAN            *wanVLANProfile    `json:"vlan,omitempty"`
	DHCPLease       *WANLease          `json:"dhcp_lease,omitempty"`
}

type wanIPProfile struct {
	Addresses    []string `json:"addresses"`
	Gateways     []string `json:"gateways"`
	DNS          []string `json:"dns"`
	DefaultRoute bool     `json:"default_route"`
}

type wanVLANProfile struct {
	ID       int `json:"id"`
	Priority int `json:"priority"`
}

type wanProfileInput struct {
	physical       networkctlStatus
	effective      networkctlStatus
	carrier        *bool
	settings       wanLinkSettings
	foreign        bool
	protocol       string
	static         StaticWANConfig
	pppoeConnected bool
	pppoeMTU       int
	peerDNS        []string
	vlan           *wanVLANProfile
	line           *wanLineProfile
	provider       *WANProviderConfig
	routedIPv6     bool
	autoIPv6       bool
}

func (input wanProfileInput) transportDevice() string {
	if input.line != nil {
		return input.line.interfaceName()
	}
	return roles.Active().WAN
}

func observeWANProfile(device string, input wanProfileInput) WanProfile {
	// Linux returns EINVAL for sysfs carrier on an administratively down port.
	if input.carrier == nil && (input.physical.CarrierState == "off" || input.physical.CarrierState == "no-carrier") {
		down := false
		input.carrier = &down
	}
	result := WanProfile{
		Protocol: input.protocol, Source: "managed", State: "waiting",
		PhysicalDevice: device, EffectiveDevice: device, PhysicalCarrier: input.carrier,
		MTU: input.settings.MTU, MAC: input.settings.MAC, VLAN: input.vlan,
	}
	status := input.physical
	switch {
	case input.foreign:
		result.Protocol, result.Source, result.State = "unknown", "external", "unknown"
		result.EffectiveDevice = ""
	case input.protocol == "":
		result.Protocol, result.Source, result.State = "unsupported", "unsupported", "unknown"
		result.EffectiveDevice = ""
	case input.protocol == "pppoe":
		result.EffectiveDevice, status = roles.WANPPP, input.effective
		result.MTU = input.pppoeMTU
	case input.vlan != nil:
		result.EffectiveDevice, status = roles.WANVLAN, input.effective
	}
	result.IPv4 = wanIPSettings(status, 2)
	result.IPv6 = wanIPSettings(status, 10)
	if result.Source != "managed" {
		return result
	}
	result.IPv4Source = input.protocol
	if input.protocol == "dhcp" {
		defaults := WANProviderConfig{}
		result.DHCPProvider = &defaults
		if input.provider != nil {
			result.DHCPProvider = input.provider
		}
		if result.DHCPProvider.DNSMode == "manual" {
			result.DNSSource = "manual"
			result.IPv4.DNS = wanDNSAddresses(status, "static")
		} else {
			result.DNSSource = "dhcp"
			if result.DHCPProvider.DNSMode == "auto" {
				result.IPv4.DNS = wanDNSAddresses(status, "DHCPv4")
			}
		}
	}
	switch {
	case input.carrier == nil:
		result.State = "unknown"
	case !*input.carrier:
		result.State = "link_down"
	case input.protocol == "dhcp":
		if status.DHCPv4Client != nil && status.DHCPv4Client.Lease != nil &&
			status.DHCPv4Client.Lease.LeaseTimestampUSec > 0 &&
			slices.ContainsFunc(status.Addresses, func(a networkctlAddress) bool {
				ip := wanIPAddress(a.Address, 2)
				return a.Family == 2 && a.ConfigSource == "DHCPv4" && ip.IsValid() && isUsableIPv4(ip) &&
					a.PrefixLength >= 0 && a.PrefixLength <= 32
			}) && len(result.IPv4.Addresses) != 0 {
			result.State = "leased"
		}
	case input.protocol == "static":
		if slices.ContainsFunc(status.Addresses, func(a networkctlAddress) bool {
			ip := wanIPAddress(a.Address, 2)
			return a.Family == 2 && a.ConfigSource == "static" && ip.IsValid() &&
				netip.PrefixFrom(ip, a.PrefixLength).String() == input.static.Address
		}) &&
			slices.Contains(result.IPv4.Gateways, input.static.Gateway) {
			result.State = "configured"
		}
	case input.protocol == "pppoe" && input.pppoeConnected && len(result.IPv4.Addresses) > 0:
		result.State = "connected"
	}
	return result
}

func wanIPSettings(status networkctlStatus, family int) wanIPProfile {
	result := wanIPProfile{Addresses: []string{}, Gateways: []string{}, DNS: []string{}}
	for _, address := range status.Addresses {
		if ip := wanIPAddress(address.Address, family); address.Family == family && ip.IsValid() &&
			address.PrefixLength >= 0 && address.PrefixLength <= ip.BitLen() {
			result.Addresses = append(result.Addresses, netip.PrefixFrom(ip, address.PrefixLength).String())
		}
	}
	for _, route := range status.Routes {
		if route.Family != family || route.DestinationPrefixLength != 0 || route.Table != 254 || route.Type != 1 {
			continue
		}
		result.DefaultRoute = true
		if ip := wanIPAddress(route.Gateway, family); ip.IsValid() {
			result.Gateways = append(result.Gateways, ip.String())
		}
	}
	for _, dns := range status.DNS {
		if ip := wanIPAddress(dns.Address, family); dns.Family == family && ip.IsValid() {
			result.DNS = append(result.DNS, ip.String())
		}
	}
	result.Addresses = uniqueSorted(result.Addresses)
	result.Gateways = uniqueSorted(result.Gateways)
	result.DNS = uniqueSorted(result.DNS)
	return result
}

func wanIPAddress(raw []int, family int) netip.Addr {
	var data [net.IPv6len]byte
	size := net.IPv6len
	if family == 2 {
		size = net.IPv4len
	}
	if len(raw) != size {
		return netip.Addr{}
	}
	for i, value := range raw {
		if value < 0 || value > 255 {
			return netip.Addr{}
		}
		data[i] = byte(value)
	}
	address, _ := netip.AddrFromSlice(data[:size])
	return address
}

func (m *StaticWANManager) ReadWANProfile(ctx context.Context) (WanProfile, error) {
	return m.readProfileWithLock(ctx, func(path string, read func() error) error {
		return withNetworkReadLock(ctx, path, read)
	})
}

// ObserveWANProfile never creates a missing lock on behalf of a dashboard read.
func (m *StaticWANManager) ObserveWANProfile(ctx context.Context) (WanProfile, error) {
	return m.readProfileWithLock(ctx, withExistingLock)
}

func (m *StaticWANManager) readProfileWithLock(ctx context.Context, lock func(string, func() error) error) (WanProfile, error) {
	var result WanProfile
	err := lock(wanLockPath(m.statePath), func() error {
		input, err := m.readWANProfileInput(ctx)
		if err != nil {
			return err
		}
		device := roles.Active().WAN
		result = observeWANProfile(device, input)
		result.CanSwitchIPv4 = m.supportsWANModeChange(input) || input.protocol == "pppoe" && !input.foreign && !input.routedIPv6
		j, err := readTransactionJournal(m.statePath)
		if err != nil {
			return err
		}
		result.Revision = roleRevision(j)
		if result.State == "leased" {
			result.DHCPLease = observedWANLease(input.dhcpStatus())
		}
		if result.Protocol == "pppoe" {
			// pppd owns this unmanaged link. networkctl can report its address
			// but omit the default route installed by pppd.
			routes, err := m.ipRoutes(ctx, "table", "main", "default")
			if err != nil {
				return err
			}
			observePPPoEIPv4Default(&result.IPv4, routes)
		}
		if j != nil && j.Kind == dhcpReleaseKind && j.Stage == pending && result.Protocol == "dhcp" {
			result.State = "released"
			result.DHCPLease = nil
		}
		if input.routedIPv6 && result.Source == "managed" {
			// networkctl does not include routes which were installed by the
			// agent in its separate policy table.
			routes, err := m.ipv6Routes(ctx)
			if err != nil {
				return err
			}
			observeWANIPv6Policy(&result.IPv6, m.ipv6Device(), routes)
		}
		return nil
	})
	return result, err
}

func observePPPoEIPv4Default(ipv4 *wanIPProfile, routes []firewallRoute) {
	ipv4.DefaultRoute = false
	ipv4.Gateways = []string{}
	for _, route := range routes {
		if route.Device != roles.WANPPP || route.Destination != "default" ||
			(route.Type != "" && route.Type != "unicast") ||
			slices.Contains(route.Flags, "linkdown") || slices.Contains(route.Flags, "dead") {
			continue
		}
		ipv4.DefaultRoute = true
		if gateway, err := netip.ParseAddr(route.Gateway); err == nil && gateway.Is4() {
			ipv4.Gateways = append(ipv4.Gateways, gateway.String())
		}
	}
	ipv4.Gateways = uniqueSorted(ipv4.Gateways)
}

// Callers hold wan.lock while using the selected configuration and live link.
func (m *StaticWANManager) readWANProfileInput(ctx context.Context) (wanProfileInput, error) {
	device := roles.Active().WAN
	status, err := readWANNetwork(ctx, device)
	if err != nil {
		return wanProfileInput{}, err
	}
	input := wanProfileInput{physical: status, carrier: readCarrier(filepath.Join(sysfsInterfacesDirectory, device, "carrier"))}
	input.settings, _ = interfaceSettings(device)
	if status.NetworkFile != m.configPath && status.NetworkFile != wanLinePath(m.configPath) {
		input.foreign = true
	} else if len(status.NetworkFileDropins) != 0 {
		input.routedIPv6 = m.ownsWANIPv6DropIn(status)
		input.foreign = !input.routedIPv6
		if input.routedIPv6 {
			routing, err := m.readRouting()
			if err != nil {
				return input, err
			}
			input.autoIPv6 = routing.IPv6Auto
		}
	}
	if !input.foreign {
		err = m.importWANProfile(ctx, &input, device)
	}
	return input, err
}

func observeWANIPv6Policy(ipv6 *wanIPProfile, device string, routes []firewallRoute) {
	for _, route := range routes {
		if !usableIPv6Default(route, device) {
			continue
		}
		if gateway, err := netip.ParseAddr(route.Gateway); err == nil && gateway.Is6() {
			ipv6.DefaultRoute = true
			ipv6.Gateways = append(ipv6.Gateways, gateway.String())
		}
	}
	ipv6.Gateways = uniqueSorted(ipv6.Gateways)
}

func (m *StaticWANManager) ownsWANIPv6DropIn(status networkctlStatus) bool {
	if status.NetworkFile != m.configPath && status.NetworkFile != wanLinePath(m.configPath) && status.NetworkFile != m.wanVLANPath(".network") ||
		!slices.Equal(status.NetworkFileDropins, []string{m.ipv6DropIn(status.NetworkFile)}) {
		return false
	}
	config, err := m.readRouting()
	if err == nil && config.IPv6Auto {
		expected, err := autoWANProfile(status.NetworkFile)
		return err == nil && m.loadedIPv6(status, status.NetworkFile, expected)
	}
	if err != nil || config.IPv6 == nil {
		return false
	}
	dropIn, err := readWANProfileFile(m.ipv6DropIn(status.NetworkFile))
	return err == nil && bytes.Equal(dropIn, renderWANIPv6(*config.IPv6))
}

func readWANNetwork(ctx context.Context, device string) (networkctlStatus, error) {
	var status networkctlStatus
	output, err := runNetworkctl(ctx, device)
	if err != nil || json.Unmarshal(output, &status) != nil {
		return status, errors.New("read WAN network status")
	}
	return status, nil
}

func readWANProfileFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("invalid WAN network file")
	}
	const limit = 16 * 1024
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(data) > limit {
		return nil, errors.New("read WAN network file")
	}
	return data, nil
}

func (m *StaticWANManager) importWANProfile(ctx context.Context, input *wanProfileInput, device string) error {
	content, err := readWANProfileFile(input.physical.NetworkFile)
	if err != nil {
		input.foreign = true
		return nil
	}
	// Only inspect metadata. PPP credentials never enter the profile reader.
	options := filepath.Join(filepath.Dir(m.statePath), filepath.Base(pppoeActivePath), "options")
	info, err := os.Lstat(options)
	pppoe := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if pppoe && (!info.Mode().IsRegular() || info.Mode().Perm() != 0600) {
		return nil
	}
	if input.physical.NetworkFile == wanLinePath(m.configPath) {
		m.importWANLine(ctx, input, content)
		if !input.foreign && input.protocol != "" && (input.protocol == "pppoe") != pppoe {
			input.protocol, input.foreign = "", true
		}
		if input.protocol == "pppoe" {
			m.observePPPoELink(ctx, input)
		}
		return nil
	}
	if pppoe {
		if input.routedIPv6 || !bytes.Equal(content, renderPPPoEPhysicalProfile(device)) {
			return nil
		}
		input.protocol = "pppoe"
		m.observePPPoELink(ctx, input)
		return nil
	}
	if _, err := net.InterfaceByName(roles.WANPPP); err == nil {
		input.foreign = true
		return nil
	}
	if provider, found := importProviderBase(content, device); found {
		if provider != nil {
			input.protocol, input.provider = "dhcp", provider
		}
		return nil
	}
	input.protocol, input.static = importBaseWANProfile(content, device)
	return nil
}

func (m *StaticWANManager) observePPPoELink(ctx context.Context, input *wanProfileInput) {
	input.effective = networkctlStatus{}
	if runtime, err := m.readIPv6Runtime(); err == nil && runtime != nil && runtime.device() == roles.WANPPP {
		input.routedIPv6 = true
		input.autoIPv6 = runtime.Auto
	}
	if input.carrier == nil || !*input.carrier {
		return
	}
	input.effective, _ = readWANNetwork(ctx, roles.WANPPP)
	if input.routedIPv6 && len(input.effective.Addresses) > 0 {
		if content, err := readWANProfileFile("/etc/ppp/resolv.conf"); err == nil {
			for _, line := range strings.Split(string(content), "\n") {
				fields := strings.Fields(line)
				if len(fields) == 2 && fields[0] == "nameserver" {
					input.peerDNS = append(input.peerDNS, fields[1])
				}
			}
		}
	}
	service, err := m.run(ctx, "/usr/bin/systemctl", "--system", "is-active", pppoeService)
	input.pppoeConnected = err == nil && strings.TrimSpace(service) == "active"
	if settings, err := interfaceSettings(roles.WANPPP); err == nil {
		input.pppoeMTU = settings.MTU
	}
}

func importBaseWANProfile(content []byte, device string) (string, StaticWANConfig) {
	var config StaticWANConfig
	// The shipped legacy DHCP file contains no owner marker. Accept its supported
	// fields only, including older files without the explicit IPv6 defaults.
	section := ""
	dhcp := ""
	seen := map[string]bool{}
	for _, raw := range strings.Split(string(content), "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";"):
			continue
		case strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]"):
			section = line
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		entry := section + key
		if !ok || (seen[entry] && entry != "[Network]DNS") {
			return "", StaticWANConfig{}
		}
		seen[entry] = true
		switch {
		case entry == "[Match]Name" && value == device:
		case entry == "[Network]DHCP" && (value == "ipv4" || value == "no"):
			dhcp = value
		case (entry == "[Network]LinkLocalAddressing" || entry == "[Network]IPv6AcceptRA" ||
			entry == "[Link]RequiredForOnline") && value == "no":
		case entry == "[DHCPv4]UseDNS" || entry == "[DHCPv4]UseMTU":
			if value != "yes" && value != "no" {
				return "", StaticWANConfig{}
			}
		case entry == "[DHCPv4]RouteMetric":
			if _, err := strconv.ParseUint(value, 10, 32); err != nil {
				return "", StaticWANConfig{}
			}
		case (entry == "[Address]RouteMetric" || entry == "[Route]Metric") && value == fmt.Sprint(staticWANRouteMetric):
		case entry == "[Network]DNS":
			config.DNS = append(config.DNS, value)
		case entry == "[Address]Address":
			config.Address = value
		case entry == "[Route]Gateway":
			config.Gateway = value
		default:
			return "", StaticWANConfig{}
		}
	}
	if !seen["[Match]Name"] {
		return "", StaticWANConfig{}
	}
	if dhcp == "ipv4" && config.Address == "" && config.Gateway == "" && len(config.DNS) == 0 &&
		!seen["[Address]RouteMetric"] && !seen["[Route]Metric"] {
		return "dhcp", config
	}
	if dhcp == "no" && !seen["[DHCPv4]RouteMetric"] && !seen["[DHCPv4]UseDNS"] &&
		!seen["[DHCPv4]UseMTU"] && ValidateStaticWAN(config) == nil {
		return "static", config
	}
	return "", StaticWANConfig{}
}

func (m *StaticWANManager) importWANLine(ctx context.Context, input *wanProfileInput, content []byte) {
	profile, err := decodeWANLine(content)
	if err != nil {
		return
	}
	parent, child, netdev := renderWANLine(profile)
	if !bytes.Equal(content, parent) {
		return
	}
	if profile.Config.VLANID != 0 {
		childFile := m.wanVLANPath(".network")
		childConfig, childErr := readWANProfileFile(childFile)
		netdevConfig, netdevErr := readWANProfileFile(m.wanVLANPath(".netdev"))
		if childErr != nil || netdevErr != nil || !bytes.Equal(childConfig, child) || !bytes.Equal(netdevConfig, netdev) {
			return
		}
		status, err := readWANNetwork(ctx, roles.WANVLAN)
		if err == nil && len(status.NetworkFileDropins) != 0 && m.ownsWANIPv6DropIn(status) {
			input.routedIPv6 = true
			routing, err := m.readRouting()
			input.autoIPv6 = err == nil && routing.IPv6Auto
		}
		if err == nil && (status.NetworkFile != childFile || len(status.NetworkFileDropins) != 0 && !input.routedIPv6 || !m.vlanMatches(ctx, profile.Config)) {
			input.foreign = true
			return
		}
		if err == nil {
			input.effective = status
		}
		input.vlan = &wanVLANProfile{ID: profile.Config.VLANID, Priority: profile.Config.Priority}
		if settings, err := interfaceSettings(roles.WANVLAN); err == nil {
			input.settings = settings
		}
	}
	input.line = &profile
	input.protocol = profile.mode()
	input.provider = profile.Provider
	if profile.Static != nil {
		input.static = *profile.Static
	}
}
