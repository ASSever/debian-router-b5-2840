package network

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"slices"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/hostmetrics"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const (
	dhcpReleaseKind   = "wan-dhcp-release"
	dhcpReleaseWindow = 25 * time.Second
	dhcpObserveWindow = 8 * time.Second
)

var (
	ErrDHCPWANMode     = errors.New("dhcp_wan_requires_managed_dhcp")
	ErrDHCPWANRevision = errors.New("dhcp_wan_revision_conflict")
	ErrDHCPWANControl  = errors.New("dhcp_wan_management_required")
	ErrDHCPWANAction   = errors.New("invalid_dhcp_wan_action")
	ErrDHCPWANReadback = errors.New("dhcp_wan_readback_failed")
)

type WANLease struct {
	Server           string  `json:"server,omitempty"`
	RemainingSeconds *uint64 `json:"remaining_seconds,omitempty"`
	AgeSeconds       *uint64 `json:"age_seconds,omitempty"`
}

type WANDHCPResult struct {
	Status      string                `json:"status"`
	Transaction *StaticWANTransaction `json:"transaction,omitempty"`
}

type WANDHCPAction struct {
	Revision   *uint64 `json:"revision"`
	Confirmed  bool    `json:"confirmed,omitempty"`
	SwitchMode bool    `json:"switch_mode,omitempty"`
}

func ValidateWANDHCPAction(operation string, action WANDHCPAction) error {
	if !slices.Contains([]string{"select", "renew", "release"}, operation) ||
		action.Revision == nil || action.Confirmed != (operation == "release") ||
		(action.SwitchMode && operation != "select") {
		return ErrDHCPWANAction
	}
	return nil
}

func (input wanProfileInput) dhcpStatus() networkctlStatus {
	if input.vlan != nil {
		return input.effective
	}
	return input.physical
}

func (status networkctlStatus) leaseStamp() uint64 {
	if status.DHCPv4Client == nil || status.DHCPv4Client.Lease == nil {
		return 0
	}
	return status.DHCPv4Client.Lease.LeaseTimestampUSec
}

func observedWANLease(status networkctlStatus) *WANLease {
	uptime := hostmetrics.UptimeSeconds()
	var now uint64
	if uptime != nil && *uptime > 0 {
		now = uint64(*uptime * 1_000_000)
	}
	return wanLeaseDetails(status, now)
}

func wanLeaseDetails(status networkctlStatus, uptimeUSec uint64) *WANLease {
	if status.leaseStamp() == 0 {
		return nil
	}
	for _, address := range status.Addresses {
		if address.Family != 2 || address.ConfigSource != "DHCPv4" {
			continue
		}
		lease := &WANLease{}
		if stamp := status.leaseStamp(); uptimeUSec >= stamp {
			seconds := (uptimeUSec - stamp) / 1_000_000
			lease.AgeSeconds = &seconds
		}
		if server := wanIPAddress(address.ConfigProvider, 2); server.IsValid() && isUsableIPv4(server) {
			lease.Server = server.String()
		}
		// Networkd exports a CLOCK_BOOTTIME deadline, including an infinity
		// sentinel. A finite IPv4 lease cannot exceed the DHCP 32-bit lifetime.
		if until := address.ValidLifetimeUSec; uptimeUSec > 0 && until > uptimeUSec &&
			until-uptimeUSec <= 0xffffffff*1_000_000 {
			seconds := (until - uptimeUSec + 999_999) / 1_000_000
			lease.RemainingSeconds = &seconds
		}
		if lease.Server != "" || lease.RemainingSeconds != nil || lease.AgeSeconds != nil {
			return lease
		}
	}
	return nil
}

func (m *StaticWANManager) dhcpWAN(ctx context.Context) (WanProfile, networkctlStatus, error) {
	input, err := m.readWANProfileInput(ctx)
	if err != nil {
		return WanProfile{}, networkctlStatus{}, err
	}
	assignment := roles.Active()
	profile := observeWANProfile(assignment.WAN, input)
	status := input.dhcpStatus()
	device := profile.EffectiveDevice
	if profile.Protocol != "dhcp" || profile.Source != "managed" || status.NetworkFile == "" ||
		!ValidInterfaceName(device) || device == assignment.LAN || device == assignment.Management {
		return WanProfile{}, networkctlStatus{}, ErrDHCPWANMode
	}
	return profile, status, nil
}

func managementLinkReady() bool {
	device := roles.Active().Management
	carrier := readCarrier(filepath.Join(sysfsInterfacesDirectory, device, "carrier"))
	if carrier == nil || !*carrier {
		return false
	}
	link, err := net.InterfaceByName(device)
	if err != nil || link.Flags&net.FlagUp == 0 || link.Flags&net.FlagLoopback != 0 {
		return false
	}
	addresses, err := link.Addrs()
	if err != nil {
		return false
	}
	return slices.ContainsFunc(addresses, func(address net.Addr) bool {
		ip, _, err := net.ParseCIDR(address.String())
		return err == nil && ip.IsGlobalUnicast()
	})
}

func (m *StaticWANManager) WANDHCP(ctx context.Context, operation string, action WANDHCPAction) (WANDHCPResult, error) {
	var result WANDHCPResult
	if err := ValidateWANDHCPAction(operation, action); err != nil {
		return result, err
	}
	err := m.withDHCPMutation(func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := requireStableNetwork(m.statePath); err != nil {
			return err
		}
		j, err := readTransactionJournal(m.statePath)
		if err != nil {
			return err
		}
		if *action.Revision != roleRevision(j) {
			return ErrDHCPWANRevision
		}
		if !managementLinkReady() {
			return ErrDHCPWANControl
		}
		profile, status, err := m.dhcpWAN(ctx)
		if err != nil {
			if action.SwitchMode && errors.Is(err, ErrDHCPWANMode) {
				tx, err := m.switchStaticToDHCP(ctx)
				if err == nil {
					result = WANDHCPResult{Status: "pending", Transaction: &tx}
				}
				return err
			}
			return err
		}
		switch operation {
		case "release":
			tx, err := m.releaseDHCP(ctx, profile, status)
			if err == nil {
				result = WANDHCPResult{Status: "released", Transaction: &tx}
			}
			return err
		case "select":
			// Networkd already starts and retries DHCP on an enabled link.
			// Repeated selection must not discard an active or pending lease.
			if status.administrativelyUp() {
				result.Status = profile.State
				return nil
			}
			if err := m.enableDHCPLink(ctx, profile.EffectiveDevice); err != nil {
				return err
			}
			result.Status, err = m.observeDHCPAction(ctx, profile.EffectiveDevice, 0)
			return err
		default:
			if !status.administrativelyUp() || profile.PhysicalCarrier == nil || !*profile.PhysicalCarrier {
				result.Status = profile.State
				return nil
			}
			if _, err := m.run(ctx, "/usr/bin/networkctl", "renew", profile.EffectiveDevice); err != nil {
				return err
			}
			result.Status, err = m.observeDHCPAction(ctx, profile.EffectiveDevice, status.leaseStamp())
			return err
		}
	})
	return result, err
}

func (m *StaticWANManager) switchStaticToDHCP(ctx context.Context) (StaticWANTransaction, error) {
	input, err := m.wanModeInput(ctx)
	if err != nil {
		return StaticWANTransaction{}, err
	}
	if input.protocol != "static" {
		return StaticWANTransaction{}, ErrWANMode
	}
	return m.startWANModeChange(ctx, input, staticWANRecord{DHCP: true, VerifyWANMode: true}, renderBaseDHCP(roles.Active().WAN))
}

func (m *StaticWANManager) withDHCPMutation(operation func() error) error {
	return withInstalledNetworkLock(func() error {
		return withFileLock(wanLockPath(m.statePath), operation)
	})
}

func (m *StaticWANManager) enableDHCPLink(ctx context.Context, device string) error {
	if _, err := m.runNetAdmin(ctx, "/usr/bin/networkctl", "up", device); err != nil {
		return err
	}
	_, err := m.run(ctx, "/usr/bin/networkctl", "reconfigure", device)
	return err
}

func (m *StaticWANManager) observeDHCPAction(ctx context.Context, device string, previous uint64) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, dhcpObserveWindow)
	defer cancel()
	ticker := time.NewTicker(400 * time.Millisecond)
	defer ticker.Stop()
	for {
		profile, status, err := m.dhcpWAN(ctx)
		if err != nil && ctx.Err() == nil {
			return "", err
		}
		if err == nil && profile.EffectiveDevice != device {
			return "", ErrDHCPWANMode
		}
		if profile.State == "link_down" {
			return "link_down", nil
		}
		if profile.State == "leased" && status.leaseStamp() > previous {
			return "leased", nil
		}
		select {
		case <-ctx.Done():
			return "waiting", nil
		case <-ticker.C:
		}
	}
}
