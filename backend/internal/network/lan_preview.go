package network

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

var ErrLANRevision = errors.New("lan_preview_conflict")

// NormalizeLAN accepts the existing CIDR input and an IPv4 gateway followed
// by a dotted, contiguous mask. Persistent profiles always use CIDR.
func NormalizeLAN(config LANConfig) (LANConfig, error) {
	if config.Bridge != nil {
		bridge := *config.Bridge
		bridge.Members = slices.Clone(bridge.Members)
		slices.Sort(bridge.Members)
		if bridge.VLAN != nil {
			plan := normalizeLANVLAN(*bridge.VLAN)
			bridge.VLAN = &plan
		}
		config.Bridge = &bridge
	}
	config.Address = strings.TrimSpace(config.Address)
	config.PoolStart = strings.TrimSpace(config.PoolStart)
	config.PoolEnd = strings.TrimSpace(config.PoolEnd)
	gateway, mask, _ := strings.Cut(config.Address, "/")
	if ip, err := netip.ParseAddr(strings.TrimSpace(mask)); err == nil && ip.Is4() {
		octets := ip.As4()
		if bits, size := net.IPMask(octets[:]).Size(); size == 32 {
			config.Address = fmt.Sprintf("%s/%d", strings.TrimSpace(gateway), bits)
		}
	} else {
		config.Address = strings.TrimSpace(gateway) + "/" + strings.TrimSpace(mask)
	}
	return config, ValidateLAN(config)
}

type LANEndpoint struct {
	Gateway string `json:"gateway"`
	Subnet  string `json:"subnet"`
	Prefix  int    `json:"prefix"`
	URL     string `json:"url"`
}

func lanEndpoint(config LANConfig) LANEndpoint {
	prefix := netip.MustParsePrefix(config.Address)
	return LANEndpoint{prefix.Addr().String(), prefix.Masked().String(), prefix.Bits(),
		"https://" + LANHostname + ":" + LANPort + "/lan"}
}

type LANPreview struct {
	Revision     string      `json:"revision"`
	Interface    string      `json:"interface"`
	Current      *LANConfig  `json:"current"`
	Candidate    LANConfig   `json:"candidate"`
	Endpoint     LANEndpoint `json:"endpoint"`
	Reservations int         `json:"reservations"`
	PortForwards int         `json:"port_forwards"`
	BlockedCount int         `json:"blocked_count"`
	Blocked      []LANImpact `json:"blocked"`
}

type LANImpact struct {
	Code    string `json:"code"`
	Address string `json:"address,omitempty"`
}

func ValidLANRevision(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func (m *StaticWANManager) PreviewLAN(ctx context.Context, config LANConfig) (LANPreview, error) {
	var preview LANPreview
	config, err := NormalizeLAN(config)
	if err != nil {
		return preview, err
	}
	err = withSharedFileLock(wanLockPath(m.statePath), func() error {
		preview, err = m.planLAN(ctx, config)
		return err
	})
	return preview, err
}

// planLAN is shared by preview and apply. Apply repeats every dependency
// check under the write lock before arming rollback or writing a profile.
func (m *StaticWANManager) planLAN(ctx context.Context, config LANConfig) (LANPreview, error) {
	return m.planLANWithOwners(ctx, config, nil)
}

// Under the coordinator lock, validate the prospective owner values
// instead of applying old client addresses to the new subnet.
func (m *StaticWANManager) planLANWithOwners(ctx context.Context, config LANConfig, next *ConfirmedNetwork) (LANPreview, error) {
	device := roles.Active().LAN
	preview := LANPreview{Interface: device, Candidate: config, Endpoint: lanEndpoint(config), Blocked: []LANImpact{}}
	if _, err := net.InterfaceByName(device); err != nil {
		return preview, err
	}
	upstream, err := m.upstreamLANPrefixes(ctx)
	if err != nil {
		return preview, err
	}
	if conflict := overlappingLAN(config, upstream); conflict != nil {
		return preview, conflict
	}
	data, exists, _, err := readStaticWANFile(m.lanPath())
	if err != nil {
		return preview, err
	}
	if exists {
		preview.Current, err = ParseManagedLAN(data)
		if err != nil {
			return preview, err
		}
		if preview.Current == nil && !bytes.HasPrefix(data, []byte("[Match]\nName="+device+"\n\n")) {
			return preview, errors.New("existing LAN profile is not scoped to the LAN port")
		}
	}
	if err := m.validateBridgeTransition(ctx, bridgeOf(preview.Current), config.Bridge); err != nil {
		return preview, err
	}
	if config.Bridge != nil && preview.Current == nil {
		return preview, ErrLANBridgeConflict
	}
	if err := m.validateVLANTransition(ctx, bridgeOf(preview.Current), config.Bridge, upstream); err != nil {
		return preview, err
	}
	preview.Interface = lanDevice(&config)
	_, reservations, err := m.readReservations()
	if err != nil {
		return preview, err
	}
	dns, err := m.readLANDNS()
	if err != nil {
		return preview, err
	}
	rules, err := m.readFirewallRules()
	if err != nil {
		return preview, err
	}
	routing, err := m.readRouting()
	if err != nil {
		return preview, err
	}
	if next != nil {
		reservations, dns, rules, routing = next.Reservations, next.DNS, next.Rules, next.Routing
	}
	if (routing.IPv6 != nil || routing.IPv6Auto || len(routing.Paths) > 0 || routing.Backup != nil) && !sameLANBridge(bridgeOf(preview.Current), config.Bridge) {
		return preview, ErrLANBridgeConflict
	}
	preview.Reservations, preview.PortForwards = len(reservations), len(rules.Forwards)
	for _, reservation := range reservations {
		if !validReservationAddress(config, reservation.Address) {
			preview.Blocked = append(preview.Blocked, LANImpact{"lan_reservation_conflict", reservation.Address})
		}
	}
	if lanUsesDNSAddress(config, dns) {
		preview.Blocked = append(preview.Blocked, LANImpact{"lan_dns_address_conflict", preview.Endpoint.Gateway})
	}
	if _, err := normalizeFirewallRules(config, rules); err != nil {
		before := len(preview.Blocked)
		for _, rule := range rules.Forwards {
			if !validReservationAddress(config, rule.LANAddress) {
				preview.Blocked = append(preview.Blocked, LANImpact{"lan_firewall_target_conflict", rule.LANAddress})
			}
		}
		if len(preview.Blocked) == before {
			preview.Blocked = append(preview.Blocked, LANImpact{Code: "lan_firewall_target_conflict"})
		}
	}
	if _, err := normalizeRouting(config, routing); err != nil {
		if !errors.Is(err, ErrRoutingOverlap) && !errors.Is(err, ErrInvalidRouting) {
			return preview, err
		}
		preview.Blocked = append(preview.Blocked, LANImpact{Code: "lan_routing_conflict"})
	}
	preview.BlockedCount = len(preview.Blocked)
	preview.Blocked = preview.Blocked[:min(preview.BlockedCount, 24)]
	journal, err := readTransactionJournal(m.statePath)
	if err != nil {
		return preview, err
	}
	revision, err := json.Marshal([]any{device, config, data, reservations, dns, rules, routing, journal})
	if err != nil {
		return preview, err
	}
	preview.Revision = fmt.Sprintf("%x", sha256.Sum256(revision))
	return preview, nil
}
