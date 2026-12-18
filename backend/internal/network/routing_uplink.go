package network

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

// Resolve from the managed carrier, never from a competing management default.
// The PPP options outlive the interface during a reconnect.
func (m *StaticWANManager) ipv6Device() string {
	if _, err := os.Lstat(filepath.Join(filepath.Dir(m.statePath), filepath.Base(pppoeActivePath), "options")); !os.IsNotExist(err) {
		return roles.WANPPP
	}
	if data, err := readWANProfileFile(wanLinePath(m.configPath)); err == nil {
		if line, err := decodeWANLine(data); err == nil {
			return line.interfaceName()
		}
	}
	return roles.Active().WAN
}

func (s ipv6Runtime) device() string {
	// r99 snapshots only supported the physical port.
	if s.WAN == "" {
		return roles.Active().WAN
	}
	return s.WAN
}

func (c RoutedIPv6) output(physical string) string {
	if c.device == roles.WANVLAN || c.device == roles.WANPPP {
		return c.device
	}
	return physical
}

// Keep IPCP and the negotiated IPv6CP endpoints under pppd's control.
const pppBase = ipv6Marker + `[Match]
Name=` + roles.WANPPP + `
Type=ppp

[Link]
ActivationPolicy=manual
RequiredForOnline=no

[Network]
KeepConfiguration=yes
IPv6AcceptRA=no
LinkLocalAddressing=ipv6
`

func (m *StaticWANManager) checkPPPBase() error {
	data, exists, _, err := readStaticWANFile(m.pppNetwork())
	if err != nil || exists && !bytes.Equal(data, []byte(pppBase)) {
		return ErrRoutingResources
	}
	return nil
}

func (m *StaticWANManager) pppNetwork() string {
	return filepath.Join(filepath.Dir(m.configPath), "09-router-ppp.network")
}

func (m *StaticWANManager) validIPv6Profile(device, path string) bool {
	switch device {
	case roles.WANVLAN:
		return path == m.wanVLANPath(".network")
	case roles.WANPPP:
		return path == "" || path == m.pppNetwork()
	default:
		return path == m.configPath || path == wanLinePath(m.configPath)
	}
}

func (m *StaticWANManager) checkIPv6WAN(ctx context.Context, device string, config RoutingConfig) error {
	auto := config.IPv6Auto
	if device == "" || device != m.ipv6Device() || auto && LANDevice() != roles.Active().LAN {
		return ErrRoutingWAN
	}
	if !auto && device == roles.Active().WAN {
		return nil
	}
	input, err := m.readWANProfileInput(ctx)
	if err != nil {
		return err
	}
	if input.foreign {
		return ErrRoutingWAN
	}
	if device == roles.WANPPP {
		if input.protocol != "pppoe" || !input.pppoeConnected || !hasIPv6CP(input.effective) || input.pppoeMTU < 1280 || !m.validIPv6Profile(device, input.effective.NetworkFile) {
			return ErrRoutingWAN
		}
		if config.IPv6 != nil && !slices.ContainsFunc(input.effective.Addresses, func(a networkctlAddress) bool {
			return a.Family == 10 && wanIPAddress(a.Peer, 10).String() == config.IPv6.WANGateway
		}) {
			return ErrRoutingGateway
		}
		if err := m.checkPPPBase(); err != nil {
			return err
		}
		if err := m.checkAutoLinks(ctx); err != nil {
			return err
		}
		ips, err := m.usableIPv6Addresses(ctx, device)
		if err != nil || !slices.ContainsFunc(ips, linkLocal) {
			return ErrRoutingWAN
		}
	} else if input.transportDevice() != device || (input.protocol != "dhcp" && input.protocol != "static") {
		return ErrRoutingWAN
	}
	link, err := net.InterfaceByName(device)
	if err != nil || link.MTU < 1280 {
		return ErrRoutingWAN
	}
	return nil
}

// A kernel-generated local address alone does not prove that the peer
// negotiated IPv6CP. pppd installs both endpoints on the same address.
func hasIPv6CP(link networkctlStatus) bool {
	for _, a := range link.Addresses {
		if a.Family == 10 && wanIPAddress(a.Address, 10).IsLinkLocalUnicast() && wanIPAddress(a.Peer, 10).IsLinkLocalUnicast() {
			return true
		}
	}
	return false
}

// The unmanaged PPP link may already have accepted a kernel SLAAC address
// before networkd starts. KeepConfiguration preserves it across activation.
func pppSLAAC(dev string, a networkctlAddress) bool {
	const manageTemporaryAddress = 0x100
	return dev == roles.WANPPP && a.Family == 10 && a.PrefixLength == 64 && a.ValidLifetimeUSec != 0 && a.Flags&manageTemporaryAddress != 0
}
