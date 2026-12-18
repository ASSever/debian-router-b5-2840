package network

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Only the server allocates IDs and the local /48. Native LAN always uses
// zero. Retain the assignment of existing VLANs when the plan changes.
type subnetPlan struct {
	IDs   map[int]int
	Local string
}

func (p *subnetPlan) allocate(segments []LANVLANSegment, local bool) error {
	used := map[int]bool{0: true}
	ids := map[int]int{}
	for _, s := range segments {
		id := p.IDs[s.VID]
		if id >= 1 && id <= 8 && !used[id] {
			ids[s.VID] = id
			used[id] = true
		}
	}
	for _, s := range segments {
		if ids[s.VID] != 0 {
			continue
		}
		for i := 1; i <= 8; i++ {
			if !used[i] {
				ids[s.VID] = i
				used[i] = true
				break
			}
		}
	}
	p.IDs = ids
	if local && p.Local == "" {
		var addr [16]byte
		addr[0] = 0xfd
		if _, err := rand.Read(addr[1:6]); err != nil {
			return err
		}
		p.Local = netip.PrefixFrom(netip.AddrFrom16(addr), 48).String()
	}
	if p.Local != "" {
		prefix, err := netip.ParsePrefix(p.Local)
		if err != nil || !prefix.Addr().Is6() || prefix.Addr().As16()[0] != 0xfd || prefix.Bits() != 48 || prefix != prefix.Masked() {
			return ErrRoutingResources
		}
	}
	return nil
}

func segmentPrefix(pool string, id int) string {
	p, err := netip.ParsePrefix(pool)
	if err != nil || !routableIPv6(p.Addr()) || p.Bits() > 64 || id < 0 || id > 65535 {
		return ""
	}
	// Check the width before writing any bits of the subnet ID.
	if p.Bits() > 48 && id >= 1<<(64-p.Bits()) {
		return ""
	}
	ip := p.Masked().Addr().As16()
	ip[6] |= byte(id >> 8)
	ip[7] |= byte(id)
	return netip.PrefixFrom(netip.AddrFrom16(ip), 64).String()
}

type ipv6Segment struct {
	VID        int
	ID         int
	Prefix     string
	Old        string
	Until      int64
	Local      string
	OldLocal   string
	LocalUntil int64
}

func validSegments(segments []ipv6Segment) bool {
	if len(segments) > 9 {
		return false
	}
	seen := map[int]bool{}
	for i, s := range segments {
		if i == 0 && (s.VID != 0 || s.ID != 0) || i > 0 && (s.VID < 2 || s.VID > 4094 || s.ID < 1 || s.ID > 8 || s.VID <= segments[i-1].VID) || seen[s.ID] {
			return false
		}
		seen[s.ID] = true
		for _, value := range []string{s.Prefix, s.Local, s.Old, s.OldLocal} {
			if value != "" && segmentPrefix(value, 0) != value {
				return false
			}
		}
	}
	return true
}

func (s ipv6Segment) device() string {
	if s.VID == 0 {
		return LANDevice()
	}
	return vlanDevice(s.VID)
}
func (m *StaticWANManager) segmentFile(vid int) string {
	if vid == 0 {
		return m.lanPath()
	}
	return filepath.Join(filepath.Dir(m.configPath), "19-"+vlanDevice(vid)+".network")
}

func (m *StaticWANManager) loadSubnetPlan(local bool) (subnetPlan, error) {
	var plan subnetPlan
	lan, err := ManagedLAN(m.lanPath())
	if err != nil || lan == nil {
		return plan, ErrRoutingResources
	}
	path := filepath.Join(filepath.Dir(m.statePath), "ipv6-subnets.json")
	data, exists, _, err := readStaticWANFile(path)
	if err != nil || exists && json.Unmarshal(data, &plan) != nil {
		return plan, ErrRoutingResources
	}
	if err = plan.allocate(vlanSegments(lan.Bridge), local); err != nil {
		return plan, err
	}
	encoded, _ := json.Marshal(plan)
	if !bytes.Equal(bytes.TrimSpace(data), encoded) {
		err = writeJSONFile(path, plan)
	}
	return plan, err
}

func (s *ipv6Runtime) updateSegments(plan subnetPlan, lease *IPv6Lease, local bool, now int64) bool {
	var pool string
	if lease.preferred() {
		pool = lease.Prefix
	}
	var next []ipv6Segment
	for vid, id := range plan.IDs {
		next = append(next, ipv6Segment{VID: vid, ID: id})
	}
	slices.SortFunc(next, func(a, b ipv6Segment) int { return a.VID - b.VID })
	next = append([]ipv6Segment{{}}, next...)
	for i := range next {
		seg := &next[i]
		seg.Prefix = segmentPrefix(pool, seg.ID)
		if local {
			seg.Local = segmentPrefix(plan.Local, seg.ID)
		}
		for _, prev := range s.Segments {
			if prev.VID != seg.VID {
				continue
			}
			seg.Old, seg.Until = retiredPrefix(now, seg.Prefix, prev.Prefix, prev.Old, prev.Until)
			seg.OldLocal, seg.LocalUntil = retiredPrefix(now, seg.Local, prev.Local, prev.OldLocal, prev.LocalUntil)
		}
	}
	if slices.Equal(next, s.Segments) {
		return false
	}
	s.Segments = next
	return true
}

func retiredPrefix(now int64, current, previous, retired string, until int64) (string, int64) {
	if previous != "" && current != previous {
		return previous, now + 30
	}
	if current == retired || now >= until {
		return "", 0
	}
	return retired, until
}

func segmentProfile(state *ipv6Runtime, s ipv6Segment, withdraw bool) []byte {
	lifetime := 0
	if !withdraw && state.DefaultRoute && s.Prefix != "" {
		lifetime = 180
	}
	dnsLifetime := 1800
	if withdraw {
		dnsLifetime = 0
	}
	content := []byte(ipv6Marker + "[Network]\nLinkLocalAddressing=ipv6\nIPv6AcceptRA=no\nIPv6SendRA=yes\n")
	if !withdraw && (s.VID == 0 || s.Prefix != "") {
		content = fmt.Appendf(content, "DHCPPrefixDelegation=yes\n\n[DHCPPrefixDelegation]\nUplinkInterface=%s\nSubnetId=%d\nAssign=yes\nToken=::1\nManageTemporaryAddress=no\nAnnounce=yes\n", state.device(), s.ID)
	}
	content = fmt.Appendf(content, "\n[IPv6SendRA]\nEmitDNS=yes\nDNS=_link_local\nDNSLifetimeSec=%d\nEmitDomains=no\nRouterLifetimeSec=%d\n", dnsLifetime, lifetime)
	if !withdraw && s.Local != "" {
		address := RoutedIPv6{LANPrefix: s.Local}.lanAddress()
		content = fmt.Appendf(content, "\n[Address]\nAddress=%s\n\n[IPv6Prefix]\nPrefix=%s\nPreferredLifetimeSec=300\nValidLifetimeSec=600\n", address, s.Local)
	}
	old := []string{s.Old, s.OldLocal}
	if withdraw {
		old = append(old, s.Prefix, s.Local)
	}
	for _, prefix := range old {
		if p, err := netip.ParsePrefix(prefix); err == nil && p.Bits() == 64 && p.Masked() == p && routableIPv6(p.Addr()) {
			content = fmt.Appendf(content, "\n[IPv6Prefix]\nPrefix=%s\nPreferredLifetimeSec=0\nValidLifetimeSec=1\n", p)
		}
	}
	return content
}

func (m *StaticWANManager) segmentRules(ctx context.Context, segments []ipv6Segment) (map[int]bool, error) {
	installed := map[int]bool{}
	if len(segments) == 0 || len(segments) == 1 && segments[0].VID == 0 {
		return installed, nil
	}
	output, err := m.run(ctx, ipBinary, "-6", "-json", "rule", "show")
	if err != nil {
		return nil, err
	}
	var rules []struct {
		Priority int
		IIF      string
		Src      string
		Table    json.RawMessage
	}
	if err = json.Unmarshal([]byte(output), &rules); err != nil {
		return nil, err
	}
	for _, s := range segments {
		if s.VID == 0 {
			continue
		}
		found := false
		priority := lanVLANPriority + s.VID
		for _, r := range rules {
			if r.Priority != priority {
				continue
			}
			if found || r.IIF != s.device() || r.Src != "all" || strings.Trim(string(r.Table), "\"") != ipv6PolicyTable {
				return nil, ErrRoutingResources
			}
			found = true
		}
		if found {
			installed[s.VID] = true
		}
	}
	return installed, nil
}

func (m *StaticWANManager) syncSegmentRules(ctx context.Context, segments []ipv6Segment, enable bool) error {
	installed, err := m.segmentRules(ctx, segments)
	if err != nil {
		return err
	}
	for _, s := range segments {
		if s.VID == 0 {
			continue
		}
		priority := lanVLANPriority + s.VID
		found := installed[s.VID]
		if enable == found {
			continue
		}
		op := "del"
		if enable {
			op = "add"
		}
		if err = m.lanNetAdmin(ctx, ipBinary, "-6", "rule", op, "priority", strconv.Itoa(priority), "iif", s.device(), "lookup", ipv6PolicyTable); err != nil {
			return err
		}
	}
	return nil
}

// Reload once for the complete set of downstream profiles.
func (m *StaticWANManager) syncSegments(ctx context.Context, state *ipv6Runtime, withdraw bool) error {
	if !withdraw {
		if err := m.syncSegmentRules(ctx, state.Segments, true); err != nil {
			return err
		}
	}
	changed := false
	for _, s := range state.Segments {
		wrote, err := syncIPv6File(m.ipv6DropIn(m.segmentFile(s.VID)), segmentProfile(state, s, withdraw))
		if err != nil {
			return err
		}
		changed = changed || wrote
	}
	if changed {
		if _, err := m.run(ctx, "/usr/bin/networkctl", "reload"); err != nil {
			return err
		}
	}
	if !withdraw {
		return nil
	}
	// Allow networkd to advertise preferred lifetime zero before unlinking.
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(4 * time.Second):
	}
	for _, s := range state.Segments {
		if s.VID == 0 {
			continue
		}
		if err := m.syncIPv6Link(ctx, m.segmentFile(s.VID), s.device(), nil, netip.Prefix{}); err != nil {
			return err
		}
	}
	return m.syncSegmentRules(ctx, state.Segments, false)
}

type IPv6SegmentStatus struct {
	Device   string `json:"device"`
	SubnetID int    `json:"subnet_id"`
	Prefix   string `json:"prefix,omitempty"`
	Local    string `json:"local,omitempty"`
	Ready    bool   `json:"ready"`
}

func (m *StaticWANManager) observedSegments(ctx context.Context, state *ipv6Runtime, lease *IPv6Lease) []IPv6SegmentStatus {
	var result []IPv6SegmentStatus
	installed, ruleErr := m.segmentRules(ctx, state.Segments)
	fenced := m.vlanFenced()
	for _, s := range state.Segments {
		device := s.device()
		entry := IPv6SegmentStatus{Device: device, SubnetID: s.ID}
		link, err := readWANNetwork(ctx, device)
		if err == nil && m.loadedIPv6(link, m.segmentFile(s.VID), segmentProfile(state, s, false)) {
			ips, err := m.usableIPv6Addresses(ctx, device)
			entry.Ready = err == nil && slices.ContainsFunc(ips, linkLocal) && (s.VID == 0 || ruleErr == nil && installed[s.VID] && !fenced)
			if s.Local != "" && slices.Contains(ips, RoutedIPv6{LANPrefix: s.Local}.lanAddress()) {
				entry.Local = s.Local
			}
			if s.Prefix != "" && lease.preferred() && segmentPrefix(lease.Prefix, s.ID) == s.Prefix {
				address := RoutedIPv6{LANPrefix: s.Prefix}.lanAddress()
				if slices.Contains(ips, address) && slices.ContainsFunc(link.Addresses, func(a networkctlAddress) bool {
					return a.Family == 10 && a.ConfigSource == "DHCP-PD" && a.PrefixLength == 64 && wanIPAddress(a.Address, 10) == address.Addr()
				}) {
					entry.Prefix = s.Prefix
				}
			}
			entry.Ready = entry.Ready && entry.Local == s.Local && entry.Prefix == s.Prefix
		}
		result = append(result, entry)
	}
	return result
}

func segmentsReady(segments []IPv6SegmentStatus) bool {
	return len(segments) > 0 && !slices.ContainsFunc(segments, func(s IPv6SegmentStatus) bool { return !s.Ready })
}

func renderSegmentGuards(out *strings.Builder, c *RoutedIPv6) {
	if c == nil || len(c.segments) == 0 {
		return
	}
	// Block ULA in either direction and keep local destinations off the uplink,
	// including when policy lookup selects a default route.
	out.WriteString("  oifname @wan_devices ip6 saddr fc00::/7 counter drop\n  oifname @wan_devices ip6 daddr fc00::/7 counter drop\n")
	for _, s := range c.segments {
		if s.Prefix != "" {
			fmt.Fprintf(out, "  oifname @wan_devices ip6 daddr %s counter drop\n", s.Prefix)
		}
	}
}

func renderSegmentIPv6(out *strings.Builder, lan LANConfig, c *RoutedIPv6, wan string) {
	for _, s := range c.segments {
		if !s.Ready || s.Prefix == "" || s.Device == lanDevice(&lan) {
			continue
		}
		fmt.Fprintf(out, "  iifname %q oifname %q ip6 saddr %s ct state new,established,related counter accept\n", s.Device, wan, s.Prefix)
		fmt.Fprintf(out, "  iifname %q oifname %q ip6 daddr %s ct state established,related counter accept\n", wan, s.Device, s.Prefix)
	}
}
