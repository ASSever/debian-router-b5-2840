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
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const (
	LANHostname    = "router.home.arpa"
	LANPort        = "8443"
	LANProfilePath = "/etc/systemd/network/20-lan.network"
	lanMarker      = "# router-lan "
	lanDNSUnit     = "debian-router-lan-dnsmasq.service"
	lanTable       = "debian_router_lan"
)

type LANConfig struct {
	Address   string           `json:"address"`
	PoolStart string           `json:"pool_start"`
	PoolEnd   string           `json:"pool_end"`
	DHCP      *LANDHCPSettings `json:"dhcp,omitempty"`
	Bridge    *LANBridge       `json:"bridge,omitempty"`
}

type LANStatus struct {
	APPorts    []ExternalAPPort      `json:"external_ap_ports,omitempty"`
	Bridges    []ObservedLANBridge   `json:"bridges,omitempty"`
	Interface  string                `json:"interface"`
	Endpoint   *LANEndpoint          `json:"endpoint,omitempty"`
	Ready      bool                  `json:"ready"`
	Transition *NetworkTransaction   `json:"transition,omitempty"`
	Config     LANConfig             `json:"config"`
	Addresses  []string              `json:"addresses"`
	Managed    bool                  `json:"managed"`
	WANOnline  bool                  `json:"wan_online"`
	Pending    *StaticWANTransaction `json:"pending,omitempty"`
	VLANReady  bool                  `json:"vlan_ready,omitempty"`
}

type LANConflict struct {
	Interfaces []string   `json:"interfaces"`
	Prefix     string     `json:"prefix"`
	Suggestion *LANConfig `json:"suggestion,omitempty"`
}

func (*LANConflict) Error() string { return "lan_overlap" }

var defaultLAN = LANConfig{Address: "192.168.10.1/24", PoolStart: "192.168.10.100", PoolEnd: "192.168.10.200"}

func ValidateLAN(config LANConfig) error {
	return validateLANFor(config, roles.Active())
}

func validateLANFor(config LANConfig, names roles.Resolver) error {
	if err := validateLANBridge(config.Bridge, names); err != nil {
		return err
	}
	prefix, err := netip.ParsePrefix(config.Address)
	if err != nil || !prefix.Addr().Is4() || prefix.Bits() < 1 || prefix.Bits() > 30 ||
		!usableLANAddress(prefix.Masked(), prefix.Addr()) {
		return errors.New("invalid_lan_address")
	}
	first, firstErr := netip.ParseAddr(config.PoolStart)
	last, lastErr := netip.ParseAddr(config.PoolEnd)
	if firstErr != nil || lastErr != nil || !usableLANAddress(prefix.Masked(), first) ||
		!usableLANAddress(prefix.Masked(), last) || first.Compare(last) > 0 ||
		first.Compare(prefix.Addr()) <= 0 && last.Compare(prefix.Addr()) >= 0 {
		return errors.New("invalid_lan_pool")
	}
	if err := validateLANDHCP(config, prefix); err != nil {
		return err
	}
	return validateLANVLAN(config)
}

func usableLANAddress(subnet netip.Prefix, address netip.Addr) bool {
	return address.Is4() && isUsableIPv4(address) && subnet.Contains(address) &&
		address != subnet.Addr() && !isBroadcastAddress(subnet, address)
}

type upstreamPrefix struct {
	name   string
	subnet netip.Prefix
}

func (m *StaticWANManager) upstreamLANPrefixes(ctx context.Context) ([]upstreamPrefix, error) {
	links, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var result []upstreamPrefix
	config, err := ManagedLAN(m.lanPath())
	if err != nil {
		return nil, err
	}
	isLAN := func(name string) bool {
		return name == lanDevice(config) || name == roles.Active().LAN ||
			slices.ContainsFunc(vlanSegments(bridgeOf(config)), func(segment LANVLANSegment) bool { return name == vlanDevice(segment.VID) })
	}
	for _, link := range links {
		if isLAN(link.Name) || link.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := link.Addrs()
		if err != nil {
			return nil, err
		}
		for _, addr := range addrs {
			if prefix, err := netip.ParsePrefix(addr.String()); err == nil && prefix.Addr().Is4() {
				result = append(result, upstreamPrefix{link.Name, prefix.Masked()})
			}
		}
	}
	// Point-to-point peers and configured link routes may have no matching
	// local address prefix. Ignore default and gateway-routed networks.
	output, err := m.run(ctx, "/usr/sbin/ip", "-4", "-json", "route", "show", "scope", "link")
	if err != nil {
		return nil, err
	}
	var routes []struct {
		Destination string `json:"dst"`
		Device      string `json:"dev"`
	}
	if err := json.Unmarshal([]byte(output), &routes); err != nil {
		return nil, err
	}
	for _, route := range routes {
		if isLAN(route.Device) || route.Device == "lo" || route.Device == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(route.Destination)
		if err != nil {
			if addr, err := netip.ParseAddr(route.Destination); err == nil && addr.Is4() {
				prefix = netip.PrefixFrom(addr, 32)
			}
		}
		if prefix.IsValid() && prefix.Addr().Is4() && prefix.Bits() > 0 {
			result = append(result, upstreamPrefix{route.Device, prefix.Masked()})
		}
	}
	return result, nil
}

func overlappingLAN(config LANConfig, upstream []upstreamPrefix) *LANConflict {
	prefix := netip.MustParsePrefix(config.Address).Masked()
	var conflict *LANConflict
	seen := make(map[string]bool)
	for _, route := range upstream {
		if !prefix.Overlaps(route.subnet) {
			continue
		}
		if conflict == nil {
			conflict = &LANConflict{Prefix: route.subnet.String()}
		}
		if !seen[route.name] && len(conflict.Interfaces) < 12 {
			conflict.Interfaces = append(conflict.Interfaces, route.name)
			seen[route.name] = true
		}
	}
	if conflict != nil {
		for _, candidate := range []LANConfig{
			defaultLAN,
			{Address: "192.168.50.1/24", PoolStart: "192.168.50.100", PoolEnd: "192.168.50.200"},
			{Address: "172.23.50.1/24", PoolStart: "172.23.50.100", PoolEnd: "172.23.50.200"},
			{Address: "10.77.50.1/24", PoolStart: "10.77.50.100", PoolEnd: "10.77.50.200"},
		} {
			candidatePrefix := netip.MustParsePrefix(candidate.Address).Masked()
			safe := true
			for _, route := range upstream {
				safe = safe && !candidatePrefix.Overlaps(route.subnet)
			}
			if safe {
				conflict.Suggestion = &candidate
				break
			}
		}
	}
	return conflict
}

func renderLANNetwork(config LANConfig) []byte {
	return renderLANFor(config, lanDevice(&config))
}

func renderLANFor(config LANConfig, device string) []byte {
	data, _ := json.Marshal(config)
	out := fmt.Appendf(nil, "%s%s\n[Match]\nName=%s\n\n[Link]\nRequiredForOnline=no\n\n[Network]\nAddress=%s\nDHCP=no\nConfigureWithoutCarrier=yes\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n",
		lanMarker, data, device, config.Address)
	return renderBridgeVLANDevices(config, out)
}

// ParseManagedLAN recognizes the exact profile generated by the LAN manager.
func ParseManagedLAN(data []byte) (*LANConfig, error) {
	return parseLANFor(data, roles.Active())
}

func parseLANFor(data []byte, names roles.Resolver) (*LANConfig, error) {
	first, _, _ := bytes.Cut(data, []byte("\n"))
	payload, managed := bytes.CutPrefix(first, []byte(lanMarker))
	if !managed {
		return nil, nil
	}
	var config LANConfig
	if json.Unmarshal(payload, &config) != nil || validateLANFor(config, names) != nil {
		return nil, errors.New("invalid managed LAN profile")
	}
	device := names.LAN
	if config.Bridge != nil {
		device = lanBridgeName
	}
	if !bytes.Equal(data, renderLANFor(config, device)) {
		return nil, errors.New("invalid managed LAN profile")
	}
	return &config, nil
}

// ManagedLAN reads the exact profile consumed by the agent and the HTTPS listener.
func ManagedLAN(path string) (*LANConfig, error) {
	data, exists, _, err := readStaticWANFile(path)
	if err != nil || !exists {
		return nil, err
	}
	return ParseManagedLAN(data)
}

func (m *StaticWANManager) lanPath() string {
	return filepath.Join(filepath.Dir(m.configPath), filepath.Base(LANProfilePath))
}

func (m *StaticWANManager) ApplyLAN(ctx context.Context, config LANConfig, revision string, confirmDHCPDisabled bool) (StaticWANTransaction, error) {
	config, err := NormalizeLAN(config)
	if err != nil {
		return StaticWANTransaction{}, err
	}
	if config.DHCPDisabled() && !confirmDHCPDisabled {
		return StaticWANTransaction{}, ErrLANDHCPDisableConfirmation
	}
	if err := m.ensureStateDirectory(); err != nil {
		return StaticWANTransaction{}, err
	}
	var transaction StaticWANTransaction
	err = withFileLock(wanLockPath(m.statePath), func() error {
		for _, path := range []string{m.statePath, filepath.Join(filepath.Dir(m.statePath), "wan-pppoe")} {
			pending, err := (&StaticWANManager{statePath: path}).hasPendingTransaction()
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if pending {
				return ErrStaticWANPending
			}
		}
		preview, err := m.planLAN(ctx, config)
		if err != nil {
			return err
		}
		if revision != preview.Revision {
			return ErrLANRevision
		}
		if len(preview.Blocked) != 0 {
			switch preview.Blocked[0].Code {
			case "lan_reservation_conflict":
				return ErrReservationConflict
			case "lan_dns_address_conflict":
				return ErrInvalidLANDNS
			case "lan_firewall_target_conflict":
				return ErrInvalidFirewallRules
			case "lan_routing_conflict":
				return ErrRoutingOverlap
			}
		}
		transaction, err = m.startTransaction(ctx, staticWANRecord{LAN: &config}, m.lanPath(), func() error {
			return m.installLANProfile(ctx, preview.Current, config, 0644)
		})
		return err
	})
	return transaction, err
}

// installLANProfile is the shared owner operation. The caller has already
// validated dependencies and armed its one independent recovery decision.
func (m *StaticWANManager) installLANProfile(ctx context.Context, current *LANConfig, config LANConfig, mode os.FileMode) error {
	previous := bridgeOf(current)
	vlanChanged := vlanPlan(previous) != nil || vlanPlan(config.Bridge) != nil
	if !sameLANBridge(previous, config.Bridge) {
		if err := m.fenceVLANTransition(ctx, previous, config.Bridge); err != nil {
			return err
		}
		if err := m.prepareLANDeviceChange(ctx, current, &config); err != nil {
			return err
		}
	}
	if err := writeAtomicFile(m.lanPath(), renderLANNetwork(config), mode); err != nil {
		return err
	}
	if !sameLANBridge(previous, config.Bridge) {
		if err := m.reconfigureBridge(ctx, previous, config.Bridge); err != nil {
			return err
		}
		return m.syncLANAndFirewall(ctx, &config, vlanChanged)
	}
	return m.syncLAN(ctx, &config, current == nil || current.Address != config.Address)
}

func (m *StaticWANManager) LANStatus(ctx context.Context) (LANStatus, error) {
	result := LANStatus{Config: defaultLAN, Addresses: []string{}, Interface: roles.Active().LAN}
	err := withNetworkReadLock(ctx, wanLockPath(m.statePath), func() error {
		config, err := ManagedLAN(m.lanPath())
		if err != nil {
			return err
		}
		if config != nil {
			result.Config, result.Managed = *config, true
			endpoint := lanEndpoint(*config)
			result.Endpoint = &endpoint
		}
		result.Interface = lanDevice(config)
		result.Bridges = observedLANBridges(config != nil && config.Bridge != nil && bridgeOwned())
		if vlanPlan(bridgeOf(config)) != nil {
			result.VLANReady = !m.vlanFenced() && m.vlanReady(ctx, config)
		}
		if status, err := m.readStatus(result.Interface); err == nil {
			result.Addresses = status.Addresses
			if config != nil && status.LinkState == "carrier" && slices.Contains(result.Addresses, config.Address) {
				_, err := m.run(ctx, "/usr/bin/systemctl", "--system", "is-active", lanDNSUnit)
				result.Ready = err == nil && (vlanPlan(config.Bridge) == nil || result.VLANReady)
			}
		}
		upstream, err := m.upstreamLANPrefixes(ctx)
		if err != nil {
			return err
		}
		for _, p := range upstream {
			if p.name == roles.Active().WAN || p.name == roles.WANVLAN || p.name == roles.WANPPP {
				result.WANOnline = true
			}
		}
		transaction, err := m.TransactionStatus()
		if err != nil {
			return err
		}
		if transaction.Transaction != nil && transaction.Transaction.Kind == "lan" {
			result.Transition = transaction.Transaction
		}
		entries, err := os.ReadDir(m.statePath)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if !entry.IsDir() || !validStaticWANTransactionID(entry.Name()) {
				continue
			}
			_, record, err := m.loadTransaction(entry.Name())
			if err == nil && record.LAN != nil && record.LANExpiry != nil {
				result.Pending = &StaticWANTransaction{ID: entry.Name(), ExpiresAt: *record.LANExpiry}
				break
			}
		}
		if config != nil && (config.Bridge == nil || bridgeMatches(config.Bridge)) {
			result.APPorts = externalAPPorts(result, portForwarding)
		}
		return nil
	})
	return result, err
}

func (m *StaticWANManager) lanMatches(ctx context.Context, config LANConfig, destination string) bool {
	if destination != netip.MustParsePrefix(config.Address).Addr().String() {
		return false
	}
	data, err := os.ReadFile(m.lanPath())
	if err != nil || !bytes.Equal(data, renderLANNetwork(config)) {
		return false
	}
	upstream, err := m.upstreamLANPrefixes(ctx)
	if err != nil || overlappingLAN(config, upstream) != nil {
		return false
	}
	if config.Bridge != nil && !bridgeMatches(config.Bridge) {
		return false
	}
	if vlanPlan(config.Bridge) != nil && !m.vlanReady(ctx, &config) {
		return false
	}
	status, err := m.readStatus(lanDevice(&config))
	if err != nil || status.LinkState != "carrier" {
		return false
	}
	for _, address := range status.Addresses {
		if address == config.Address {
			_, err := m.run(ctx, "/usr/bin/systemctl", "--system", "is-active", lanDNSUnit)
			return err == nil
		}
	}
	return false
}

func (m *StaticWANManager) restoreLAN(ctx context.Context, directory string, backup staticWANBackup) error {
	if ValidateLAN(*backup.LAN) != nil {
		return errors.New("invalid LAN rollback metadata")
	}
	current, err := ManagedLAN(m.lanPath())
	if err != nil {
		return err
	}
	var config *LANConfig
	var data []byte
	if backup.OriginalExists {
		data, err = os.ReadFile(filepath.Join(directory, "original"))
		if err != nil {
			return err
		}
		config, err = ParseManagedLAN(data)
		if err != nil {
			return err
		}
	}
	topologyChanged := !sameLANBridge(bridgeOf(backup.LAN), bridgeOf(config))
	vlanChanged := vlanPlan(bridgeOf(backup.LAN)) != nil || vlanPlan(bridgeOf(config)) != nil
	if topologyChanged {
		if err := m.fenceVLANTransition(ctx, bridgeOf(backup.LAN), bridgeOf(config)); err != nil {
			return err
		}
		if err := m.prepareLANDeviceChange(ctx, current, config); err != nil {
			return err
		}
		if err := m.writeBridgeFiles(bridgeOf(backup.LAN), bridgeOf(config)); err != nil {
			return err
		}
	}
	if backup.OriginalExists {
		if err := writeAtomicFile(m.lanPath(), data, os.FileMode(backup.OriginalMode)); err != nil {
			return err
		}
	} else if err := removeRegularFile(m.lanPath()); err != nil {
		return err
	}
	if topologyChanged {
		if err := m.reconfigureBridge(ctx, bridgeOf(backup.LAN), bridgeOf(config)); err != nil {
			return err
		}
	}
	if topologyChanged {
		err = m.syncLANAndFirewall(ctx, config, vlanChanged)
	} else {
		err = m.syncLAN(ctx, config, config == nil || config.Address != backup.LAN.Address)
	}
	if err != nil {
		return err
	}
	// Older snapshots have no evidence that the candidate introduced this address.
	if backup.OriginalExists || backup.LANAddressExisted == nil || *backup.LANAddressExisted {
		return nil
	}
	status, err := m.readStatus(roles.Active().LAN)
	if err != nil {
		return err
	}
	for _, address := range status.Addresses {
		if address == backup.LAN.Address {
			return m.lanNetAdmin(ctx, "/usr/sbin/ip", "address", "del", address, "dev", roles.Active().LAN)
		}
	}
	return nil
}

func (m *StaticWANManager) RecoverLAN(ctx context.Context) error {
	config, err := ManagedLAN(m.lanPath())
	if err != nil || config == nil {
		return err
	}
	return withFileLock(wanLockPath(m.statePath), func() error {
		return m.batchWriter().recoverBatch(ctx, "", func() error {
			if vlanPlan(config.Bridge) != nil {
				if err := m.fenceVLANTransition(ctx, nil, config.Bridge); err != nil {
					return err
				}
				if err := m.activateVLANDevices(ctx, config.Bridge); err != nil {
					return err
				}
				return m.syncLANAndFirewall(ctx, config, true)
			}
			return m.syncLAN(ctx, config, false)
		})
	})
}

func (m *StaticWANManager) lanNetAdmin(ctx context.Context, argv ...string) error {
	_, err := m.runNetAdmin(ctx, argv...)
	return err
}

func (m *StaticWANManager) runNetAdmin(ctx context.Context, argv ...string) (string, error) {
	return m.runNetAdminWithProperties(ctx, nil, argv...)
}

func (m *StaticWANManager) runNetAdminWithProperties(ctx context.Context, properties []string, argv ...string) (string, error) {
	args := []string{"--system", "--quiet", "--wait", "--pipe", "--collect", "--property=Type=oneshot",
		"--property=CapabilityBoundingSet=CAP_NET_ADMIN", "--property=NoNewPrivileges=yes",
		"--property=ProtectSystem=strict", "--property=ProtectHome=yes",
		"--property=RestrictAddressFamilies=AF_UNIX AF_NETLINK"}
	args = append(args, properties...)
	args = append(args, "--")
	return m.run(ctx, "/usr/bin/systemd-run", append(args, argv...)...)
}

func renderLANFirewall(config LANConfig, routerOnly bool) []byte {
	return renderLANAccess(config, LANDNSConfig{RouterOnly: routerOnly})
}

func renderLANAccess(config LANConfig, dns LANDNSConfig) []byte {
	prefix := netip.MustParsePrefix(config.Address)
	address, subnet := prefix.Addr(), prefix.Masked()
	var probe string
	if dns.Resolver != nil && dns.Resolver.DNSSEC {
		probe = fmt.Sprintf("  iifname \"lo\" ip saddr %s ip daddr %s tcp dport 53 counter accept\n", address, address)
	}
	rules := fmt.Appendf(nil, `destroy table inet %s
table inet %s {
 chain input {
  type filter hook input priority -10; policy accept;
%s  ip daddr %s tcp dport { 53, %s } iifname "%s" ip saddr %s counter accept
  ip daddr %s udp dport 53 iifname "%s" ip saddr %s counter accept
  ip daddr %s tcp dport { 53, %s } counter drop
  ip daddr %s udp dport 53 counter drop
 }
`, lanTable, lanTable, probe, address, LANPort, lanDevice(&config), subnet, address, lanDevice(&config), subnet, address, LANPort, address)
	if dns.RouterOnly {
		rules = fmt.Appendf(rules, " chain forward {\n  type filter hook forward priority -10; policy accept;\n  iifname \"%s\" meta l4proto { tcp, udp } th dport 53 counter drop\n }\n", lanDevice(&config))
	}
	return append(rules, "}\n"...)
}

func renderLANService(config LANConfig, hosts string, dns LANDNSConfig, forwarders []byte) []byte {
	address := netip.MustParsePrefix(config.Address).Addr()
	device := lanDevice(&config)
	content := fmt.Appendf(nil, "interface=%s\nexcept-interface=lo\nbind-dynamic\nuser=nobody\ngroup=nogroup\nlocal=/%s/\nhost-record=%s,%s\n",
		device, LANHostname, LANHostname, address)
	content = appendLANDHCP(content, config, device, address.String(), hosts)
	return appendLANDNS(content, dns, forwarders)
}

func (m *StaticWANManager) syncLAN(ctx context.Context, config *LANConfig, reconfigure bool) error {
	var dnsConfig LANDNSConfig
	if config != nil {
		held, err := m.RoleLANHeld()
		if err != nil {
			return err
		}
		if held {
			return nil
		}
	}
	if config != nil {
		var err error
		dnsConfig, err = m.readLANDNS()
		if err != nil {
			return err
		}
		if lanUsesDNSAddress(*config, dnsConfig) {
			return ErrInvalidLANDNS
		}
	}
	load, err := m.run(ctx, "/usr/bin/systemctl", "--system", "show", "--property=LoadState", "--value", lanDNSUnit)
	if err != nil {
		return err
	}
	if strings.TrimSpace(load) == "loaded" {
		if _, err := m.run(ctx, "/usr/bin/systemctl", "--system", "stop", lanDNSUnit); err != nil {
			return err
		}
	}
	if config != nil {
		if err := m.waitLANUnitCollected(ctx, lanDNSUnit); err != nil {
			return err
		}
	}
	if err := m.syncResolver(ctx, dnsConfig); err != nil {
		return err
	}
	state := filepath.Dir(m.statePath)
	rules := filepath.Join(state, "lan-nftables.conf")
	if config == nil {
		if err := m.lanNetAdmin(ctx, "/usr/sbin/nft", "destroy", "table", "inet", lanTable); err != nil {
			return err
		}
	} else {
		if err := writeAtomicFile(rules, renderLANAccess(*config, dnsConfig), 0600); err != nil {
			return err
		}
		if err := m.lanNetAdmin(ctx, "/usr/sbin/nft", "-f", rules); err != nil {
			return err
		}
	}
	if reconfigure {
		if _, err := m.run(ctx, "/usr/bin/networkctl", "reload"); err != nil {
			return err
		}
		if _, err := m.run(ctx, "/usr/bin/networkctl", "reconfigure", lanDevice(config)); err != nil {
			return err
		}
	}
	if config != nil {
		state, err := m.readFirewall()
		if err != nil {
			return err
		}
		if state != nil {
			if err := m.installFirewallRules(ctx, *config); err != nil {
				return err
			}
		}
	}
	dns := filepath.Join(state, "lan-dnsmasq.conf")
	if config == nil {
		return errors.Join(removeRegularFile(rules), removeRegularFile(dns))
	}
	hosts := m.reservationPath()
	if _, exists, _, err := readStaticWANFile(hosts); err != nil {
		return err
	} else if !exists {
		if err := writeAtomicFile(hosts, nil, 0644); err != nil {
			return err
		}
	}
	var forwarders []byte
	if input, err := m.clientDNSInput(ctx); err == nil {
		forwarders = m.clientForwarders(input, dnsConfig)
	}
	content := renderLANService(*config, hosts, dnsConfig, forwarders)
	if err := writeAtomicFile(dns, content, 0600); err != nil {
		return err
	}
	_, err = m.run(ctx, "/usr/bin/systemd-run", "--system", "--quiet", "--collect", "--unit="+lanDNSUnit,
		"--property=Type=forking", "--property=PIDFile=/run/debian-router-lan/dnsmasq.pid",
		"--property=Restart=on-failure", "--property=RestartSec=2s",
		"--property=StartLimitIntervalSec=60s", "--property=StartLimitBurst=4",
		"--property=RuntimeDirectory=debian-router-lan", "--property=StateDirectory=debian-router-lan",
		"--property=ProtectSystem=strict",
		"--property=ProtectHome=yes", "--property=PrivateTmp=yes",
		"--property=ExecStartPre=/usr/bin/install -d -o nobody -g nogroup -m 0700 /var/lib/debian-router-lan/leases",
		"--", "/usr/sbin/dnsmasq", "--pid-file=/run/debian-router-lan/dnsmasq.pid", "--conf-file="+dns)
	if err != nil || vlanPlan(config.Bridge) == nil {
		return err
	}
	return m.syncVLANDNS(ctx, config)
}

func (m *StaticWANManager) waitLANUnitCollected(ctx context.Context, unit string) error {
	deadline, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		state, err := m.run(deadline, "/usr/bin/systemctl", "--system", "show", "--property=LoadState", "--value", unit)
		if err != nil {
			return err
		}
		if strings.TrimSpace(state) == "not-found" {
			return nil
		}
		select {
		case <-deadline.Done():
			return errors.New("LAN DHCP unit was not collected")
		case <-ticker.C:
		}
	}
}
