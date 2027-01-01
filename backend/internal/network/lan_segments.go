package network

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const legacyLANSegmentID = "legacy-lan"

type LANSegmentDraft struct {
	ID     string `json:"id"`
	CIDR   string `json:"cidr"`
	L2     string `json:"l2"`
	Active bool   `json:"active"`
}

type LANSegmentDHCP struct {
	LANDHCPSettings
	PoolStart string `json:"pool_start"`
	PoolEnd   string `json:"pool_end"`
}

type LANSegment struct {
	LANSegmentDraft
	Role         string                 `json:"role"`
	Gateway      string                 `json:"gateway"`
	Managed      bool                   `json:"managed"`
	DHCP         *LANSegmentDHCP        `json:"dhcp"`
	DNS          *LANDNSConfig          `json:"dns"`
	VLANID       int                    `json:"vlan_id,omitempty"`
	Dependencies []LANSegmentDependency `json:"dependencies"`
}

type LANSegmentDependency struct {
	Kind  string `json:"kind"`
	Count int    `json:"count"`
}

type LANSegmentInventory struct {
	Schema     int          `json:"schema"`
	Management string       `json:"management_interface"`
	Segments   []LANSegment `json:"segments"`
}

type LANSegmentPlan struct {
	Segments []LANSegmentDraft `json:"segments"`
}

var lanSegmentID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
var (
	ErrLANSegmentInvalid       = errors.New("invalid_lan_segment")
	ErrLANSegmentReference     = errors.New("lan_segment_reference")
	ErrLANSegmentOverlap       = errors.New("lan_segment_overlap")
	ErrLANSegmentActiveLimit   = errors.New("lan_segment_active_limit")
	ErrLANSegmentDeleteBlocked = errors.New("lan_segment_delete_blocked")
)

func ValidateLANSegmentDraft(plan LANSegmentPlan) error {
	if plan.Segments == nil || len(plan.Segments) > 16 {
		return ErrLANSegmentInvalid
	}
	ids := make(map[string]bool)
	prefixes := make([]netip.Prefix, 0, len(plan.Segments))
	for _, segment := range plan.Segments {
		prefix, err := netip.ParsePrefix(segment.CIDR)
		if !lanSegmentID.MatchString(segment.ID) || ids[segment.ID] ||
			err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() ||
			prefix.Bits() < 1 || prefix.Bits() > 30 || len(segment.L2) < 1 || len(segment.L2) > 15 {
			return ErrLANSegmentInvalid
		}
		for _, other := range prefixes {
			if prefix.Overlaps(other) {
				return ErrLANSegmentOverlap
			}
		}
		prefixes = append(prefixes, prefix)
		ids[segment.ID] = true
	}
	return nil
}

func (m *StaticWANManager) InspectLANSegments(ctx context.Context, plan *LANSegmentPlan) (LANSegmentInventory, error) {
	result := LANSegmentInventory{Schema: 1, Segments: []LANSegment{}}
	lock := withSharedFileLock
	if plan == nil {
		lock = func(path string, read func() error) error {
			return withNetworkReadLock(ctx, path, read)
		}
	}
	err := lock(wanLockPath(m.statePath), func() error {
		r := roles.Active()
		result.Management = r.Management
		segment, err := m.importLANSegment(r.LAN)
		if err != nil {
			return err
		}
		if segment != nil {
			r.LAN = segment.L2
			result.Segments = append(result.Segments, *segment)
		}
		config, err := ManagedLAN(m.lanPath())
		if err != nil {
			return err
		}
		for _, vlan := range vlanSegments(bridgeOf(config)) {
			gateway := netip.MustParsePrefix(vlan.Address)
			enabled := true
			result.Segments = append(result.Segments, LANSegment{
				LANSegmentDraft: LANSegmentDraft{ID: fmt.Sprintf("vlan-%d", vlan.VID), L2: vlanDevice(vlan.VID),
					CIDR: gateway.Masked().String(), Active: true},
				Role: vlan.Role, Gateway: gateway.Addr().String(), Managed: true, VLANID: vlan.VID,
				DHCP:         &LANSegmentDHCP{LANDHCPSettings{Enabled: &enabled, LeaseSeconds: lanDefaultLeaseSeconds}, vlan.PoolStart, vlan.PoolEnd},
				Dependencies: []LANSegmentDependency{},
			})
		}
		if plan == nil {
			return nil
		}
		if err := ValidateLANSegmentDraft(*plan); err != nil {
			return err
		}
		upstream, err := m.upstreamLANPrefixes(ctx)
		if err != nil {
			return err
		}
		return validateLANSegmentReferences(*plan, r.LAN, segment, upstream)
	})
	return result, err
}

func validateLANSegmentReferences(plan LANSegmentPlan, lan string, current *LANSegment, upstream []upstreamPrefix) error {
	active := 0
	keepsCurrent := current == nil
	for _, draft := range plan.Segments {
		if draft.L2 != lan {
			return ErrLANSegmentReference
		}
		prefix := netip.MustParsePrefix(draft.CIDR)
		for _, other := range upstream {
			if prefix.Overlaps(other.subnet) {
				return ErrLANSegmentOverlap
			}
		}
		if draft.Active {
			active++
			keepsCurrent = keepsCurrent || current != nil && draft.ID == current.ID
		}
	}
	if active > 1 {
		return ErrLANSegmentActiveLimit
	}
	if !keepsCurrent {
		if len(current.Dependencies) != 0 {
			return ErrLANSegmentReference
		}
		return ErrLANSegmentDeleteBlocked
	}
	return nil
}

func (m *StaticWANManager) importLANSegment(lan string) (*LANSegment, error) {
	config, err := ManagedLAN(m.lanPath())
	if err != nil {
		return nil, err
	}
	segment := &LANSegment{
		LANSegmentDraft: LANSegmentDraft{ID: legacyLANSegmentID, L2: lan, Active: true},
		Role:            "lan", Managed: config != nil, Dependencies: []LANSegmentDependency{},
	}
	var address netip.Prefix
	if config != nil {
		segment.L2 = lanDevice(config)
		address = netip.MustParsePrefix(config.Address)
		enabled := true
		options := LANDHCPSettings{Enabled: &enabled, LeaseSeconds: lanDefaultLeaseSeconds}
		if config.DHCP != nil {
			options = *config.DHCP
		}
		segment.DHCP = &LANSegmentDHCP{options, config.PoolStart, config.PoolEnd}
		dns, err := m.readLANDNS()
		if err != nil {
			return nil, err
		}
		segment.DNS = &dns
	} else {
		link, err := net.InterfaceByName(lan)
		if err != nil {
			return nil, err
		}
		addresses, err := link.Addrs()
		if err != nil {
			return nil, err
		}
		for _, addr := range addresses {
			prefix, err := netip.ParsePrefix(addr.String())
			if err != nil || !prefix.Addr().Is4() || !prefix.Addr().IsGlobalUnicast() || prefix.Addr().IsLinkLocalUnicast() {
				continue
			}
			if address.IsValid() && address != prefix {
				return nil, ErrLANSegmentInvalid
			}
			address = prefix
		}
		if !address.IsValid() {
			return nil, nil
		}
	}
	segment.CIDR, segment.Gateway = address.Masked().String(), address.Addr().String()
	segment.Dependencies, err = m.lanSegmentDependencies()
	return segment, err
}

func (m *StaticWANManager) lanSegmentDependencies() ([]LANSegmentDependency, error) {
	_, reservations, err := m.readReservations()
	if err != nil {
		return nil, err
	}
	dns, err := m.readLANDNS()
	if err != nil {
		return nil, err
	}
	firewall, err := m.readFirewallRules()
	if err != nil {
		return nil, err
	}
	firewallState, err := m.readFirewall()
	if err != nil {
		return nil, err
	}
	firewallCount := len(firewall.Forwards) + len(firewall.Allow) + len(firewall.Block)
	if firewallState != nil {
		firewallCount++
	}
	routing, err := m.readRouting()
	if err != nil {
		return nil, err
	}
	routes := len(routing.Routes)
	if routing.IPv6 != nil || routing.IPv6Auto {
		routes++
	}
	policy := 0
	if dns.Primary != "" || dns.Backup != "" || dns.RouterOnly {
		policy = 1
	}
	result := []LANSegmentDependency{}
	for _, item := range []LANSegmentDependency{
		{"reservations", len(reservations)}, {"dns_records", len(dns.Records)}, {"dns_policy", policy},
		{"firewall", firewallCount}, {"routing", routes},
	} {
		if item.Count > 0 {
			result = append(result, item)
		}
	}
	return result, nil
}
