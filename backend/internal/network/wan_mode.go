package network

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

var (
	ErrWANMode          = errors.New("wan_mode_requires_managed_base")
	ErrStaticWANOverlap = errors.New("static_wan_lan_overlap")
)

// ApplyStaticProfile changes the IPv4 mode of the selected base WAN profile.
// The revision is optional for clients of the original Static WAN endpoint.
func (m *StaticWANManager) ApplyStaticProfile(ctx context.Context, config StaticWANConfig, revision *uint64) (StaticWANTransaction, error) {
	content, err := RenderStaticWAN(config)
	if err != nil {
		return StaticWANTransaction{}, err
	}
	var result StaticWANTransaction
	err = withInstalledNetworkLock(func() error {
		var applyErr error
		result, applyErr = m.applyWANChange(func() (StaticWANTransaction, error) {
			if err := requireStableNetwork(m.statePath); err != nil {
				return StaticWANTransaction{}, err
			}
			journal, err := readTransactionJournal(m.statePath)
			if err != nil {
				return StaticWANTransaction{}, err
			}
			if revision != nil && *revision != roleRevision(journal) {
				return StaticWANTransaction{}, ErrDHCPWANRevision
			}
			if !managementLinkReady() {
				return StaticWANTransaction{}, ErrDHCPWANControl
			}
			input, err := m.wanModeInput(ctx)
			if err != nil {
				return StaticWANTransaction{}, err
			}
			if err := m.checkWANLANOverlap([]string{config.Address}); err != nil {
				return StaticWANTransaction{}, err
			}
			return m.startWANModeChange(ctx, input, staticWANRecord{Config: config, VerifyWANMode: true}, content)
		})
		return applyErr
	})
	return result, err
}

// The caller holds the WAN lock. PPPoE transitions use the PPPoE manager.
func (m *StaticWANManager) wanModeInput(ctx context.Context) (wanProfileInput, error) {
	input, err := m.readWANProfileInput(ctx)
	if err != nil {
		return input, err
	}
	if !m.supportsWANModeChange(input) {
		return input, ErrWANMode
	}
	if input.carrier == nil || !*input.carrier {
		return input, ErrStaticWANLinkDown
	}
	return input, nil
}

func (m *StaticWANManager) supportsWANModeChange(input wanProfileInput) bool {
	return !input.autoIPv6 && !(input.routedIPv6 && input.vlan != nil) && !input.foreign && (input.physical.NetworkFile == m.configPath || input.line != nil) &&
		(input.protocol == "dhcp" || input.protocol == "static")
}

func renderBaseDHCP(device string) []byte {
	return []byte("[Match]\nName=" + device + "\n\n[Network]\nDHCP=ipv4\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n\n[DHCPv4]\nRouteMetric=5000\n")
}

func (m *StaticWANManager) startWANModeChange(ctx context.Context, input wanProfileInput, record staticWANRecord, content []byte) (StaticWANTransaction, error) {
	if input.line != nil {
		profile := *input.line
		profile.Protocol, profile.Static = "dhcp", nil
		if !record.DHCP {
			profile.Protocol, profile.Static = "static", &record.Config
		}
		return m.startLineChange(ctx, profile)
	}
	_, exists, info, err := readStaticWANFile(m.configPath)
	if err != nil || !exists {
		return StaticWANTransaction{}, ErrWANMode
	}
	return m.startTransaction(ctx, record, m.configPath, func() error {
		if err := m.writeNetworkConfig(content, info.Mode().Perm()); err != nil {
			return err
		}
		return m.reconfigureWAN(ctx)
	})
}

func (m *StaticWANManager) checkWANLANOverlap(wanAddresses []string) error {
	lan, err := net.InterfaceByName(LANDevice())
	if err != nil {
		return err
	}
	addresses, err := lan.Addrs()
	if err != nil {
		return err
	}
	lanAddresses := make([]string, 0, len(addresses)+1)
	for _, address := range addresses {
		lanAddresses = append(lanAddresses, address.String())
	}
	saved, err := ManagedLAN(m.lanPath())
	if err != nil {
		return err
	}
	if saved != nil {
		lanAddresses = append(lanAddresses, saved.Address)
	}
	for _, rawWAN := range wanAddresses {
		wan, err := netip.ParsePrefix(rawWAN)
		if err != nil || !wan.Addr().Is4() {
			continue
		}
		for _, rawLAN := range lanAddresses {
			lan, err := netip.ParsePrefix(rawLAN)
			if err == nil && lan.Overlaps(wan) {
				return ErrStaticWANOverlap
			}
		}
	}
	return nil
}

func (m *StaticWANManager) wanModeMatches(ctx context.Context, record staticWANRecord) bool {
	input, err := m.wanModeInput(ctx)
	if err != nil {
		return false
	}
	profile := observeWANProfile(roles.Active().WAN, input)
	if !profile.IPv4.DefaultRoute || m.checkWANLANOverlap(profile.IPv4.Addresses) != nil {
		return false
	}
	if firewall, err := m.readFirewall(); err != nil || (firewall != nil && !m.firewallReady(ctx)) {
		return false
	}
	if record.DHCP {
		return profile.Protocol == "dhcp" && profile.State == "leased" &&
			len(profile.IPv4.Addresses) == 1 && len(profile.IPv4.Gateways) > 0 &&
			m.providerMatches(ctx, input, record.Provider)
	}
	if profile.Protocol != "static" || profile.State != "configured" {
		return false
	}
	if input.line != nil && input.line.Config.VLANID != 0 && !m.staticVLANGatewayPresent(ctx, *input.line) {
		return false
	}
	status, err := m.readStatus(input.transportDevice())
	return err == nil && staticStatusMatches(status, record.Config)
}

// Keep managed forwarding current while the operator checks candidate traffic.
// The route reconciler takes the WAN lock and restores routing from live state
// after rollback, using the same path it uses for subsequent DHCP changes.
func (m *StaticWANManager) pendingWANModeChange(journal *transactionJournal) (bool, error) {
	if journal.Kind != "static-wan" && journal.Kind != "wan-line" || !m.now().Before(journal.Deadline) {
		return false, nil
	}
	_, record, err := m.loadTransaction(journal.ID)
	return record.VerifyWANMode || record.Line != nil, err
}
