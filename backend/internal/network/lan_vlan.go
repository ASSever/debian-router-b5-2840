package network

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	lanVLANNative   = 1
	lanVLANPriority = 26000
	lanVLANDNSUnit  = "debian-router-lan-vlans-dnsmasq"
	lanVLANGuard    = "debian_router_vlan_guard"
)

var ErrLANVLAN = errors.New("invalid_lan_vlan")
var ErrLANVLANConflict = errors.New("lan_vlan_conflict")

type LANVLANPlan struct {
	Segments []LANVLANSegment `json:"segments"`
	Ports    []LANVLANPort    `json:"ports"`
}

type LANVLANSegment struct {
	VID       int    `json:"vid"`
	Role      string `json:"role"`
	Address   string `json:"address"`
	PoolStart string `json:"pool_start"`
	PoolEnd   string `json:"pool_end"`
}

type LANVLANPort struct {
	Name   string `json:"name"`
	PVID   int    `json:"pvid"`
	Tagged []int  `json:"tagged"`
}

func vlanDevice(vid int) string { return fmt.Sprintf("router-lan.%d", vid) }

func vlanPlan(b *LANBridge) *LANVLANPlan {
	if b != nil {
		return b.VLAN
	}
	return nil
}

func vlanSegments(b *LANBridge) []LANVLANSegment {
	if plan := vlanPlan(b); plan != nil {
		return plan.Segments
	}
	return nil
}

func vlanPortIDs(port LANVLANPort) []int {
	if port.PVID == 0 {
		return port.Tagged
	}
	return append([]int{port.PVID}, port.Tagged...)
}

func normalizeLANVLAN(plan LANVLANPlan) LANVLANPlan {
	plan.Segments = slices.Clone(plan.Segments)
	slices.SortFunc(plan.Segments, func(a, b LANVLANSegment) int { return a.VID - b.VID })
	plan.Ports = slices.Clone(plan.Ports)
	for i := range plan.Ports {
		plan.Ports[i].Tagged = append([]int{}, plan.Ports[i].Tagged...)
		slices.Sort(plan.Ports[i].Tagged)
	}
	slices.SortFunc(plan.Ports, func(a, b LANVLANPort) int { return strings.Compare(a.Name, b.Name) })
	return plan
}

func validateLANVLAN(config LANConfig) error {
	plan := vlanPlan(config.Bridge)
	if plan == nil {
		return nil
	}
	if len(plan.Segments) < 1 || len(plan.Segments) > 8 || len(plan.Ports) != len(config.Bridge.Members) {
		return ErrLANVLAN
	}
	native, _ := netip.ParsePrefix(config.Address)
	prefixes := []netip.Prefix{native.Masked()}
	ids := map[int]bool{lanVLANNative: true}
	for _, s := range plan.Segments {
		prefix, err := netip.ParsePrefix(s.Address)
		first, firstErr := netip.ParseAddr(s.PoolStart)
		last, lastErr := netip.ParseAddr(s.PoolEnd)
		if err != nil || !prefix.Addr().Is4() || prefix.Bits() < 1 || prefix.Bits() > 30 ||
			firstErr != nil || lastErr != nil || !first.Is4() || !last.Is4() || first.Compare(last) > 0 ||
			!usableLANAddress(prefix.Masked(), first) || !usableLANAddress(prefix.Masked(), last) ||
			!usableLANAddress(prefix.Masked(), prefix.Addr()) ||
			first.Compare(prefix.Addr()) <= 0 && last.Compare(prefix.Addr()) >= 0 ||
			s.VID < 2 || s.VID > 4094 || ids[s.VID] || s.Role != "guest" && s.Role != "iot" {
			return ErrLANVLAN
		}
		for _, other := range prefixes {
			if prefix.Overlaps(other) {
				return ErrLANSegmentOverlap
			}
		}
		prefixes = append(prefixes, prefix.Masked())
		ids[s.VID] = true
	}
	used, ports := map[int]bool{}, map[string]bool{}
	for _, p := range plan.Ports {
		allowed := vlanPortIDs(p)
		if len(allowed) == 0 || len(allowed) > len(ids) || ports[p.Name] || !slices.Contains(config.Bridge.Members, p.Name) {
			return ErrLANVLAN
		}
		ports[p.Name] = true
		seen := map[int]bool{}
		for _, vid := range allowed {
			if !ids[vid] || seen[vid] || vid == lanVLANNative && p.PVID != vid {
				return ErrLANVLAN
			}
			seen[vid], used[vid] = true, true
		}
	}
	if len(used) != len(ids) {
		return ErrLANVLAN
	}
	return nil
}

func renderBridgeVLANs(port LANVLANPort) []byte {
	out := []byte("\n[BridgeVLAN]\n")
	for _, vid := range vlanPortIDs(port) {
		out = fmt.Appendf(out, "VLAN=%d\n", vid)
	}
	if port.PVID != 0 {
		out = fmt.Appendf(out, "PVID=%d\nEgressUntagged=%d\n", port.PVID, port.PVID)
	} else {
		// An omitted PVID preserves the previous access VLAN on a live
		// networkd port. Explicitly drop it before checking membership.
		out = append(out, "PVID=no\n"...)
	}
	return out
}

func renderBridgeVLANDevices(config LANConfig, out []byte) []byte {
	if plan := vlanPlan(config.Bridge); plan != nil {
		self := LANVLANPort{PVID: lanVLANNative}
		for _, s := range plan.Segments {
			out = fmt.Appendf(out, "VLAN=%s\n", vlanDevice(s.VID))
			self.Tagged = append(self.Tagged, s.VID)
		}
		return append(out, renderBridgeVLANs(self)...)
	}
	return out
}

func (m *StaticWANManager) vlanLink(ctx context.Context, s LANVLANSegment) bool {
	parent, err := net.InterfaceByName(lanBridgeName)
	if err != nil || !bridgeOwned() {
		return false
	}
	output, err := m.run(ctx, ipBinary, "-details", "-json", "link", "show", "dev", vlanDevice(s.VID))
	var links []struct {
		Index int    `json:"link_index"`
		Link  string `json:"link"`
		Info  struct {
			Kind string `json:"info_kind"`
			Data struct {
				VID      int    `json:"id"`
				Protocol string `json:"protocol"`
			} `json:"info_data"`
		} `json:"linkinfo"`
	}
	if err != nil || json.Unmarshal([]byte(output), &links) != nil || len(links) != 1 {
		return false
	}
	link := links[0]
	return (link.Index == parent.Index || link.Link == lanBridgeName) &&
		link.Info.Kind == "vlan" && link.Info.Data.Protocol == "802.1Q" && link.Info.Data.VID == s.VID
}

func (m *StaticWANManager) vlanMembership(ctx context.Context, b *LANBridge) bool {
	plan := vlanPlan(b)
	if plan == nil {
		return true
	}
	filtering, err := os.ReadFile(filepath.Join(bridgeLink(lanBridgeName), "bridge", "vlan_filtering"))
	if err != nil || strings.TrimSpace(string(filtering)) != "1" {
		return false
	}
	var links []struct {
		Name  string `json:"ifname"`
		VLANs []struct {
			VID   int      `json:"vlan"`
			Flags []string `json:"flags"`
		} `json:"vlans"`
	}
	output, err := m.run(ctx, "/usr/sbin/bridge", "-json", "vlan", "show")
	if err != nil || json.Unmarshal([]byte(output), &links) != nil {
		return false
	}
	self := LANVLANPort{Name: lanBridgeName, PVID: lanVLANNative}
	for _, s := range plan.Segments {
		self.Tagged = append(self.Tagged, s.VID)
	}
	for _, port := range append([]LANVLANPort{self}, plan.Ports...) {
		found := false
		for _, link := range links {
			if link.Name != port.Name {
				continue
			}
			want := vlanPortIDs(port)
			if len(link.VLANs) != len(want) {
				return false
			}
			for _, entry := range link.VLANs {
				untagged := entry.VID == port.PVID
				if !slices.Contains(want, entry.VID) || slices.Contains(entry.Flags, "PVID") != untagged ||
					slices.Contains(entry.Flags, "Egress Untagged") != untagged {
					return false
				}
			}
			found = true
		}
		if !found {
			return false
		}
	}
	return true
}

func (m *StaticWANManager) waitVLANDevices(ctx context.Context, b *LANBridge) error {
	if vlanPlan(b) == nil {
		return nil
	}
	for attempt := 0; attempt < 30; attempt++ {
		if m.vlanMembership(ctx, b) {
			ready := true
			for _, s := range vlanSegments(b) {
				status, err := m.readStatus(vlanDevice(s.VID))
				ready = ready && err == nil && slices.Contains(status.Addresses, s.Address) && m.vlanLink(ctx, s)
			}
			if ready {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	return ErrLANVLANConflict
}

// Only the LAN transaction and recovery bring VLAN L3 links up. The
// transition guard is already installed on both paths.
func (m *StaticWANManager) activateVLANDevices(ctx context.Context, b *LANBridge) error {
	if vlanPlan(b) == nil {
		return nil
	}
	for _, s := range vlanSegments(b) {
		for attempt := 0; !m.vlanLink(ctx, s); attempt++ {
			if attempt == 30 {
				return ErrLANVLANConflict
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(150 * time.Millisecond):
			}
		}
		if err := m.lanNetAdmin(ctx, ipBinary, "link", "set", "dev", vlanDevice(s.VID), "up"); err != nil {
			return err
		}
	}
	return m.waitVLANDevices(ctx, b)
}

func vlanPriority(vid int) string { return strconv.Itoa(lanVLANPriority + vid) }
