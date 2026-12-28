package network

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/coordgate"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

// Foundation is private recovery material, never a request. Only the owner
// constructs profile bytes. The coordinator stores these before arming.
type Foundation struct {
	Linked           bool                     `json:",omitempty"`
	Profiles         []linkedProfile          `json:",omitempty"`
	Access           map[string]profileAccess `json:",omitempty"`
	Binding          RoleBinding
	Revision         uint64
	WAN, NextWAN     []byte
	WANMode, LANMode os.FileMode
	LAN, NextLAN     LANConfig
	Forwarding       bool
}

var ErrFoundation = errors.New("network foundation not ready")

// WithFoundationRecovery bypasses only our own pending marker. No parallel
// installer, agent transaction or independent restore may enter here.
func (m *StaticWANManager) WithFoundationRecovery(fn func() error) error {
	return m.withMaintenanceLocks(func() error {
		held, err := m.RoleLANHeld()
		if err != nil || held || !coordgate.Blocked() || restoredNetworkHeld(filepath.Dir(m.statePath)) || requireIdleTransactions(m.statePath) != nil {
			return ErrStaticWANPending
		}
		return fn()
	})
}

func foundationPorts(names roles.Resolver, links []Interface) (RoleBinding, error) {
	w, l := findRoleInterface(links, names.WAN), findRoleInterface(links, names.LAN)
	if !roleInterfacePresent(w) || !roleInterfacePresent(l) || !roleInterfacePresent(findRoleInterface(links, names.Management)) {
		return RoleBinding{}, ErrRoleDeviceChanged
	}
	b := RoleBinding{WAN: names.WAN, LAN: names.LAN, WANDeviceID: w.Hardware.DeviceID, LANDeviceID: l.Hardware.DeviceID}
	if !matchesRoleEthernet(w, b.WANDeviceID) || !matchesRoleEthernet(l, b.LANDeviceID) || b.WANDeviceID == b.LANDeviceID {
		return RoleBinding{}, ErrRoleDeviceChanged
	}
	return b, nil
}

func FoundationPorts() (RoleBinding, error) {
	links, err := ReadHardwareInterfaces()
	if err != nil {
		return RoleBinding{}, err
	}
	return foundationPorts(roles.Active(), links)
}

func (m *StaticWANManager) FoundationAccess(ctx context.Context) error {
	if !managementLinkReady() {
		return ErrRoleManagement
	}
	return m.managementGuard(ctx, "verify-access")
}

// The outer coordinator holds both locks. Keep the compatibility checks of
// the interactive owners, including the prohibition on bridging routed IPv6.
func (m *StaticWANManager) PrepareFoundation(ctx context.Context, c ConfirmedNetwork, b RoleBinding, next ConfirmedNetwork, linked bool) (Foundation, error) {
	return m.prepareFoundation(ctx, c, b, next, linked, false)
}

// A services-only operation checks the same management and traffic guards
// without writing any network profiles or publishing a network revision.
func (m *StaticWANManager) ObserveFoundation(ctx context.Context, c ConfirmedNetwork, b RoleBinding) (Foundation, error) {
	return m.prepareFoundation(ctx, c, b, c, true, true)
}
func (m *StaticWANManager) prepareFoundation(ctx context.Context, c ConfirmedNetwork, b RoleBinding, next ConfirmedNetwork, linked, observe bool) (Foundation, error) {
	wan, lan := next.Static, next.LAN
	var f Foundation
	live, err := FoundationPorts()
	if err != nil || live != b || c.Roles != roles.Active() {
		return f, ErrRoleDeviceChanged
	}
	f.Binding = b
	if f.Revision, err = strconv.ParseUint(c.Revision, 10, 64); err != nil || f.Revision == ^uint64(0) {
		return f, ErrRoleRevision
	}
	if c.Line != nil || c.Provider != nil || c.PPP != nil || c.Routing.Backup != nil || c.Routing.IPv6Auto || c.Mode != "dhcp" && c.Mode != "static" {
		return f, ErrWANMode
	}
	if err = m.FoundationAccess(ctx); err != nil {
		return f, err
	}
	f.Forwarding = c.Enabled
	if err = m.CheckFoundation(ctx, c); err != nil {
		return f, err
	}
	normalized, err := NormalizeLAN(lan)
	if err != nil {
		return f, err
	}
	next.LAN = normalized
	f.Linked = linked
	if !linked && !sameLinkedOwners(c, next) {
		return f, ErrFoundation
	}
	preview, err := m.planLANWithOwners(ctx, normalized, &next)
	if err != nil {
		return f, err
	}
	if preview.Current == nil || !reflect.DeepEqual(*preview.Current, c.LAN) || len(preview.Blocked) > 0 {
		return f, ErrLANRevision
	}
	f.LAN, f.NextLAN = c.LAN, normalized
	original, exists, wi, err := readStaticWANFile(m.configPath)
	if err != nil || !exists || len(original) > 65536 {
		return f, ErrWANMode
	}
	_, exists, li, err := readStaticWANFile(m.lanPath())
	if err != nil || !exists {
		return f, ErrLANRevision
	}
	f.WAN, f.NextWAN = original, original
	f.WANMode, f.LANMode = wi.Mode().Perm(), li.Mode().Perm()
	if !reflect.DeepEqual(wan, c.Static) {
		// Reject a baseline we could not re-establish through the same
		// on-link neighbour check during recovery (e.g. off-link DHCP).
		current, ready := m.foundationUplink(ctx, c.Mode, c.Static, c.LAN)
		if !ready || !foundationOnLink(current) {
			return f, ErrFoundation
		}
		if _, err = m.wanModeInput(ctx); err != nil {
			return f, err
		}
		f.NextWAN = renderBaseDHCP(b.WAN)
		if wan != nil {
			if f.NextWAN, err = RenderStaticWAN(*wan); err != nil {
				return f, err
			}
			if err = m.checkWANLANOverlap([]string{wan.Address}); err != nil {
				return f, err
			}
			prefix := netip.MustParsePrefix(wan.Address)
			if prefix.Overlaps(netip.MustParsePrefix(f.NextLAN.Address)) {
				return f, ErrStaticWANOverlap
			}
			for _, s := range vlanSegments(f.NextLAN.Bridge) {
				if prefix.Overlaps(netip.MustParsePrefix(s.Address)) {
					return f, ErrStaticWANOverlap
				}
			}
			upstream, err := m.upstreamLANPrefixes(ctx)
			if err != nil {
				return f, err
			}
			for _, u := range upstream {
				if u.name != b.WAN && prefix.Overlaps(u.subnet) {
					return f, ErrStaticWANOverlap
				}
			}
			if ValidateRoutingPreview(normalized, next.Routing, []string{wan.Address}) != nil {
				return f, ErrRoutingGateway
			}
		}
	}
	if linked {
		if err = m.prepareLinked(ctx, &f, c, next); err != nil {
			return f, err
		}
	}
	if observe != (!f.changesWAN() && !f.changesLAN() && len(f.Profiles) == 0) {
		return f, ErrFoundation
	}
	f.Access, err = m.profileSnapshot(f.LAN.Bridge, f.Forwarding)
	if err != nil {
		return f, ErrFoundation
	}
	return f, nil
}

func (f Foundation) changesWAN() bool { return !bytes.Equal(f.WAN, f.NextWAN) }
func (f Foundation) changesLAN() bool { return !reflect.DeepEqual(f.LAN, f.NextLAN) }

// An active unit alone is insufficient. Verify the selected profiles (in
// InspectProjection), carrier, route on this WAN, service and client policy.
func (m *StaticWANManager) CheckFoundation(ctx context.Context, c ConfirmedNetwork) error {
	o := c.Observed
	if !o.WANAddress || !o.LANAddress || !o.Topology || !o.DHCPDNS || c.Enabled && (!o.Forwarding || !o.Routing || c.Zoned && !o.Zones) {
		return ErrFoundation
	}
	if _, ready := m.foundationUplink(ctx, c.Mode, c.Static, c.LAN); !ready || !m.lanMatches(ctx, c.LAN, lanEndpoint(c.LAN).Gateway) {
		return ErrFoundation
	}
	if !c.Enabled {
		v6, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/forwarding")
		if err != nil || strings.TrimSpace(string(v6)) != "0" {
			return ErrFirewallUnavailable
		}
		for _, name := range []string{lanDevice(&c.LAN), c.Roles.WAN} {
			value, err := readInterfaceSetting(name, "forwarding")
			if err != nil || value != "0" {
				return ErrFirewallUnavailable
			}
		}
	}
	return m.managementGuard(ctx, "verify")
}

func (m *StaticWANManager) foundationUplink(ctx context.Context, mode string, want *StaticWANConfig, lan LANConfig) (WanProfile, bool) {
	input, err := m.readWANProfileInput(ctx)
	if err != nil {
		return WanProfile{}, false
	}
	p := observeWANProfile(roles.Active().WAN, input)
	if p.Protocol != mode || p.Source != "managed" || p.PhysicalCarrier == nil || !*p.PhysicalCarrier || !p.IPv4.DefaultRoute || len(p.IPv4.Addresses) != 1 || len(p.IPv4.Gateways) != 1 {
		return WanProfile{}, false
	}
	prefix, err := netip.ParsePrefix(p.IPv4.Addresses[0])
	if err != nil || prefix.Overlaps(netip.MustParsePrefix(lan.Address)) {
		return WanProfile{}, false
	}
	for _, s := range vlanSegments(lan.Bridge) {
		if prefix.Overlaps(netip.MustParsePrefix(s.Address)) {
			return WanProfile{}, false
		}
	}
	if mode == "dhcp" {
		return p, p.State == "leased" && want == nil
	}
	return p, mode == "static" && want != nil && p.State == "configured" && p.IPv4.Addresses[0] == want.Address && p.IPv4.Gateways[0] == want.Gateway
}

// Never substitute a route through management for the route of this WAN.
func (m *StaticWANManager) waitFoundationWAN(ctx context.Context, data []byte, lan LANConfig) (WanProfile, error) {
	mode, config := importBaseWANProfile(data, roles.Active().WAN)
	var want *StaticWANConfig
	if mode == "static" {
		want = &config
	}
	for {
		if p, ok := m.foundationUplink(ctx, mode, want, lan); ok {
			return p, nil
		}
		select {
		case <-ctx.Done():
			return WanProfile{}, ErrFoundation
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// Create and remove both fences in one nftables transaction. Only a WAN
// profile transition needs the additional ARP output chain.
// Its unique name and chain marker are verified before removal on retry.
func (m *StaticWANManager) FoundationFence(ctx context.Context, id string, f Foundation, on bool) error {
	if !validStaticWANTransactionID(id) {
		return ErrFoundation
	}
	table := "debian_router_move_" + id
	list, err := m.runNetAdmin(ctx, "/usr/sbin/nft", "list", "tables")
	if err != nil {
		return err
	}
	present := slices.Contains(strings.Split(strings.TrimSpace(list), "\n"), "table inet "+table)
	arp := slices.Contains(strings.Split(strings.TrimSpace(list), "\n"), "table arp "+table)
	if arp != (present && f.changesWAN()) {
		return ErrFoundation
	}
	if !on && !present {
		return nil
	}
	if on && !present {
		names := roles.Active()
		devices := []string{names.WAN, names.LAN, lanBridgeName}
		for _, lan := range []LANConfig{f.LAN, f.NextLAN} {
			for _, segment := range vlanSegments(lan.Bridge) {
				devices = append(devices, vlanDevice(segment.VID))
			}
		}
		slices.Sort(devices)
		ports := `{ "` + strings.Join(slices.Compact(devices), `", "`) + `" }`
		program := "create table inet " + table + "; add chain inet " + table + " transit { type filter hook forward priority -250; policy accept; }; "
		for _, dir := range []string{"iifname", "oifname"} {
			program += "add rule inet " + table + " transit " + dir + " " + ports + " drop comment \"b5-" + id + "\"; "
		}
		if f.changesWAN() {
			program += foundationARPCreate(id, names.WAN)
		}
		if err = m.lanNetAdmin(ctx, "/usr/sbin/nft", program); err != nil {
			return err
		}
	}
	body, err := m.runNetAdmin(ctx, "/usr/sbin/nft", "list", "table", "inet", table)
	if err != nil || strings.Count(body, "drop comment \"b5-"+id+"\"") != 2 || strings.Count(body, "chain ") != 1 || !strings.Contains(body, "hook forward") {
		return ErrFoundation
	}
	if on {
		if f.changesWAN() {
			return m.foundationARPAllow(ctx, id, netip.Addr{})
		}
		return nil
	}
	program := "delete table inet " + table + ";"
	if f.changesWAN() {
		if _, err = m.foundationARPRead(ctx, id); err != nil {
			return err
		}
		program += " delete table arp " + table + ";"
	}
	return m.lanNetAdmin(ctx, "/usr/sbin/nft", program)
}

func (m *StaticWANManager) installFoundationWAN(ctx context.Context, raw []byte, mode os.FileMode) error {
	if err := m.writeNetworkConfig(raw, mode); err != nil {
		return err
	}
	return m.reconfigureWAN(ctx)
}

func (m *StaticWANManager) InstallFoundation(ctx context.Context, f Foundation, undo bool) error {
	b, err := FoundationPorts()
	if err != nil || b != f.Binding {
		return ErrRoleDeviceChanged
	}
	wan, prev, next := f.NextWAN, f.LAN, f.NextLAN
	if undo {
		wan, prev, next = f.WAN, f.NextLAN, f.LAN
	}
	// Refuse to overwrite an unrelated administrator change, even on a retry.
	for _, file := range []struct {
		path      string
		old, next []byte
	}{
		{m.configPath, f.WAN, f.NextWAN}, {m.lanPath(), renderLANNetwork(f.LAN), renderLANNetwork(f.NextLAN)},
	} {
		got, exists, _, err := readStaticWANFile(file.path)
		if err != nil || !exists || !bytes.Equal(got, file.old) && !bytes.Equal(got, file.next) {
			return ErrFoundation
		}
	}
	if f.changesWAN() && !undo {
		if err = m.installFoundationWAN(ctx, wan, f.WANMode); err != nil {
			return err
		}
		if _, err = m.waitFoundationWAN(ctx, wan, next); err != nil {
			return err
		}
	}
	if f.Linked {
		if err = m.installLinked(ctx, f, undo); err != nil {
			return err
		}
	}
	if f.changesLAN() {
		if err = m.installLANProfile(ctx, &prev, next, f.LANMode); err != nil {
			return err
		}
	}
	if !f.changesLAN() && f.restartLAN() {
		if err = m.syncLAN(ctx, &next, false); err != nil {
			return err
		}
	}
	if f.changesWAN() && undo {
		if err = m.installFoundationWAN(ctx, wan, f.WANMode); err != nil {
			return err
		}
	}
	return nil
}

func (m *StaticWANManager) SettleFoundation(ctx context.Context, id string, f Foundation, undo bool) error {
	wan, lan := f.NextWAN, f.NextLAN
	if undo {
		wan, lan = f.WAN, f.LAN
	}
	uplink, err := m.waitFoundationWAN(ctx, wan, lan)
	if err != nil {
		return err
	}
	if f.changesWAN() {
		if err = m.resolveFoundationWAN(ctx, id, uplink); err != nil {
			return err
		}
	}
	state, err := m.readFirewall()
	if err != nil || (state != nil) != f.Forwarding {
		return ErrFirewallUnavailable
	}
	if state != nil {
		if err = m.installFirewallRules(ctx, lan); err != nil {
			return err
		}
		if f.Linked {
			routing, err := m.routingConfig(lan)
			if err != nil {
				return err
			}
			if len(routing.Paths) == 0 {
				if err = m.syncPaths(ctx, nil, "", true); err != nil {
					return err
				}
			}
		}
		if err = m.syncFirewallRoute(ctx, state); err != nil {
			return err
		}
	}
	if err = m.syncWANForwarders(ctx); err != nil {
		return err
	}
	return m.matchProfileAccess(f.Access, lan.Bridge, f.Forwarding, true)
}

// Announce an already validated LAN address after a change of L2
// identity. This is only an aid to neighbour convergence. The client
// still has to verify TLS and the gateway on the new path.
func (m *StaticWANManager) AnnounceFoundation(ctx context.Context, f Foundation, undo bool) {
	if lanDevice(&f.LAN) == lanDevice(&f.NextLAN) {
		return
	}
	lan := f.NextLAN
	if undo {
		lan = f.LAN
	}
	address := lanEndpoint(lan).Gateway
	if _, err := os.Stat("/usr/bin/busybox"); err != nil {
		return
	}
	_, _ = m.run(ctx, "/usr/bin/systemd-run", "--system", "--quiet", "--wait", "--pipe", "--collect", "--property=Type=oneshot",
		"--property=CapabilityBoundingSet=CAP_NET_RAW", "--property=NoNewPrivileges=yes", "--property=ProtectSystem=strict", "--property=ProtectHome=yes",
		"--property=RestrictAddressFamilies=AF_UNIX AF_PACKET AF_NETLINK AF_INET", "--property=TimeoutStartSec=5s",
		"--", "/usr/bin/busybox", "arping", "-q", "-U", "-c", "2", "-I", lanDevice(&lan), "-s", address, address)
}

// ExchangeFoundation is the disconnected-ports variant. It is called
// under the same installer and WAN locks as PrepareFoundation. The normal
// role worker remains the sole owner of the release snapshot and guard.
func (m *StaticWANManager) ExchangeFoundation(ctx context.Context, b RoleBinding, token string) (string, StaticWANTransaction, error) {
	var empty StaticWANTransaction
	j, err := readTransactionJournal(m.statePath)
	if err != nil {
		return "", empty, err
	}
	record, err := m.buildRoleChange(ctx, b, roleRevision(j))
	if err != nil {
		return "", empty, err
	}
	if err = m.FoundationAccess(ctx); err != nil {
		return "", empty, err
	}
	// A port swap is exclusive. Never carry a dynamic provider or dependent
	// service profile to an unverified uplink.
	mode, _ := importBaseWANProfile(record.WAN, record.Plan.Current.WAN)
	lan, err := ParseManagedLAN(record.LAN)
	routing, rerr := m.readRouting()
	if err != nil || lan == nil || mode != "dhcp" || record.Firewall || rerr != nil || routing.IPv6 != nil || routing.IPv6Auto || len(routing.Paths) != 0 || len(routing.Routes) != 0 {
		return "", empty, ErrRoleExternalProfile
	}
	record.Access, err = m.profileSnapshot(nil, false)
	if err != nil {
		return "", empty, ErrFoundation
	}
	data, err := json.Marshal([]any{"foundation-exchange-v1", record, j})
	if err != nil {
		return "", empty, ErrRoleExternalProfile
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	if token == "" {
		return digest, empty, nil
	}
	if token != digest {
		return "", empty, ErrRoleRevision
	}
	record.Foundation = true
	agent, err := NewStaticWANManager()
	if err != nil {
		return "", empty, ErrRoleExternalProfile
	}
	agent.executable = filepath.Join(filepath.Dir(m.executable), "router-agent")
	if st, err := os.Lstat(agent.executable); err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 {
		return "", empty, ErrRoleExternalProfile
	}
	var tx StaticWANTransaction
	err = agent.startRolePlan(ctx, record, digest[:32], &tx)
	return digest, tx, err
}

// Publish only a terminal generation in the legacy journal. There is no
// nested pending decision or second timer for an owner in this operation.
func (m *StaticWANManager) PublishFoundation(id string, base uint64) error {
	j, err := readTransactionJournal(m.statePath)
	if err != nil || !validStaticWANTransactionID(id) || base == ^uint64(0) {
		return ErrRoleRevision
	}
	if j != nil && j.ID == id && j.Stage == confirmed && j.BaseRevision == base {
		return nil
	}
	if roleRevision(j) != base || j != nil && !j.terminal() {
		return ErrRoleRevision
	}
	j = &transactionJournal{Version: 1, ID: id, Kind: "lan", BaseRevision: base, CandidateRevision: base + 1, Deadline: m.now().UTC()}
	return j.set(m.statePath, confirmed)
}
