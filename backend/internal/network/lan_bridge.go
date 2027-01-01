package network

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const lanBridgeName = "br-router-lan"
const lanBridgeMarker = "# debian-router LAN bridge\n"

type LANBridge struct {
	Members []string     `json:"members"`
	STP     bool         `json:"stp"`
	VLAN    *LANVLANPlan `json:"vlan,omitempty"`
}

type ObservedLANBridge struct {
	Name    string   `json:"name"`
	Members []string `json:"members"`
	STP     bool     `json:"stp"`
	Managed bool     `json:"managed"`
}

var ErrLANBridge = errors.New("invalid_lan_bridge")
var ErrLANBridgeConflict = errors.New("lan_bridge_conflict")

func validateLANBridge(b *LANBridge, names roles.Resolver) error {
	if b == nil {
		return nil
	}
	if len(b.Members) == 0 || len(b.Members) > 8 || !slices.Contains(b.Members, names.LAN) {
		return ErrLANBridge
	}
	seen := map[string]bool{}
	for _, name := range b.Members {
		if !roles.ValidInterfaceName(name) || name == "." || name == ".." || strings.HasPrefix(name, "-") ||
			name == "lo" || name == lanBridgeName || name == names.Management ||
			names.IsWAN(name) || seen[name] {
			return ErrLANBridge
		}
		seen[name] = true
	}
	return nil
}

func lanDevice(config *LANConfig) string {
	if config != nil && config.Bridge != nil {
		return lanBridgeName
	}
	return roles.Active().LAN
}

// LANDevice returns the L3 device of the published LAN profile.
func LANDevice() string {
	config, _ := ManagedLAN(LANProfilePath)
	return lanDevice(config)
}

func bridgeLink(name string) string { return filepath.Join("/sys/class/net", name) }

func bridgeExists(name string) bool {
	info, err := os.Stat(filepath.Join(bridgeLink(name), "bridge"))
	return err == nil && info.IsDir()
}

func bridgeMAC() net.HardwareAddr {
	machine, _ := os.ReadFile("/etc/machine-id")
	sum := sha256.Sum256(append([]byte(lanBridgeMarker), machine...))
	return net.HardwareAddr{0x02, sum[0], sum[1], sum[2], sum[3], sum[4]}
}

func bridgeOwned() bool {
	link, err := net.InterfaceByName(lanBridgeName)
	return err == nil && bridgeExists(lanBridgeName) && bytes.Equal(link.HardwareAddr, bridgeMAC())
}

func bridgeOf(config *LANConfig) *LANBridge {
	if config == nil {
		return nil
	}
	return config.Bridge
}

func bridgeMatches(config *LANBridge) bool {
	if !bridgeOwned() {
		return false
	}
	for _, bridge := range observedLANBridges(true) {
		if bridge.Managed {
			return bridge.STP == config.STP && slices.Equal(bridge.Members, config.Members)
		}
	}
	return false
}

func observedLANBridges(managed bool) []ObservedLANBridge {
	var result []ObservedLANBridge
	devices, _ := os.ReadDir("/sys/class/net")
	for _, device := range devices {
		name := device.Name()
		if !bridgeExists(name) {
			continue
		}
		members, _ := os.ReadDir(filepath.Join(bridgeLink(name), "brif"))
		names := make([]string, 0, len(members))
		for _, member := range members {
			names = append(names, member.Name())
		}
		stp, _ := os.ReadFile(filepath.Join(bridgeLink(name), "bridge", "stp_state"))
		result = append(result, ObservedLANBridge{name, names, len(stp) != 0 && strings.TrimSpace(string(stp)) != "0", managed && name == lanBridgeName})
	}
	return result
}

func bridgeFiles(b *LANBridge) map[string][]byte {
	if b == nil {
		return map[string][]byte{}
	}
	return bridgeFilesFor(b, bridgeMAC())
}

func bridgeFilesFor(b *LANBridge, mac net.HardwareAddr) map[string][]byte {
	files := map[string][]byte{}
	if b == nil {
		return files
	}
	stp := "no"
	if b.STP {
		stp = "yes"
	}
	files["19-router-lan-bridge.netdev"] = fmt.Appendf(nil,
		"%s[NetDev]\nName=%s\nKind=bridge\nMACAddress=%s\n\n[Bridge]\nSTP=%s\n", lanBridgeMarker, lanBridgeName, mac, stp)
	if b.VLAN != nil {
		files["19-router-lan-bridge.netdev"] = append(files["19-router-lan-bridge.netdev"], "VLANFiltering=yes\nDefaultPVID=none\n"...)
		for _, segment := range b.VLAN.Segments {
			name := vlanDevice(segment.VID)
			files["19-"+name+".netdev"] = fmt.Appendf(nil, "%s[NetDev]\nName=%s\nKind=vlan\n\n[VLAN]\nId=%d\n", lanBridgeMarker, name, segment.VID)
			files["19-"+name+".network"] = fmt.Appendf(nil,
				"%s[Match]\nName=%s\n\n[Link]\nRequiredForOnline=no\nActivationPolicy=manual\n\n[Network]\nAddress=%s\nDHCP=no\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nIPv4Forwarding=no\nConfigureWithoutCarrier=yes\n",
				lanBridgeMarker, name, segment.Address)
		}
	}
	for _, name := range b.Members {
		files["19-router-lan-member-"+name+".network"] = fmt.Appendf(nil,
			"%s[Match]\nName=%s\n\n[Link]\nRequiredForOnline=no\n\n[Network]\nBridge=%s\nDHCP=no\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n",
			lanBridgeMarker, name, lanBridgeName)
	}
	if b.VLAN != nil {
		for _, port := range b.VLAN.Ports {
			name := "19-router-lan-member-" + port.Name + ".network"
			files[name] = append(files[name], renderBridgeVLANs(port)...)
		}
	}
	return files
}

// Earlier tagged-only member files ended directly after the VLAN list.
// Only accept that exact rendering of the expected, owned file. New
// writes always use the explicit PVID reset, including during recovery.
func matchesBridgeFile(name string, raw, expected []byte) bool {
	if bytes.Equal(raw, expected) {
		return true
	}
	const reset = "PVID=no\n"
	return strings.HasPrefix(name, "19-router-lan-member-") && strings.HasSuffix(name, ".network") &&
		bytes.HasSuffix(expected, []byte("\n"+reset)) &&
		bytes.Equal(raw, expected[:len(expected)-len(reset)])
}

func sameLANBridge(a, b *LANBridge) bool {
	return a == nil && b == nil || a != nil && b != nil && a.STP == b.STP &&
		slices.Equal(a.Members, b.Members) && reflect.DeepEqual(a.VLAN, b.VLAN)
}

func (m *StaticWANManager) validateBridgeTransition(ctx context.Context, old, next *LANBridge) error {
	if old == nil && next == nil {
		return nil
	}
	if _, err := net.InterfaceByName(lanBridgeName); err == nil {
		if old == nil || !bridgeOwned() {
			return ErrLANBridgeConflict
		}
	}
	previous := bridgeFiles(old)
	for name, content := range previous {
		raw, exists, _, err := readStaticWANFile(filepath.Join(filepath.Dir(m.configPath), name))
		if err != nil || !exists || !matchesBridgeFile(name, raw, content) {
			return ErrLANBridgeConflict
		}
	}
	for name := range bridgeFiles(next) {
		if _, prior := previous[name]; prior {
			continue
		}
		if _, err := os.Lstat(filepath.Join(filepath.Dir(m.configPath), name)); !errors.Is(err, os.ErrNotExist) {
			return ErrLANBridgeConflict
		}
	}
	if next != nil {
		for _, name := range next.Members {
			link, err := net.InterfaceByName(name)
			if err != nil || len(link.HardwareAddr) != 6 || link.Flags&net.FlagLoopback != 0 || bridgeExists(name) {
				return ErrLANBridgeConflict
			}
			master, err := os.Readlink(filepath.Join(bridgeLink(name), "master"))
			if !errors.Is(err, os.ErrNotExist) && (err != nil || old == nil ||
				!slices.Contains(old.Members, name) || filepath.Base(master) != lanBridgeName) {
				return ErrLANBridgeConflict
			}
			if _, err := os.Stat(filepath.Join(bridgeLink(name), "wireless")); !errors.Is(err, os.ErrNotExist) {
				return ErrLANBridgeConflict
			}
			if name != roles.Active().LAN && (old == nil || !slices.Contains(old.Members, name)) {
				output, err := m.run(ctx, "/usr/bin/networkctl", "--json=short", "status", name)
				var status networkctlStatus
				if err != nil || json.Unmarshal([]byte(output), &status) != nil ||
					status.NetworkFile != "" || len(status.NetworkFileDropins) != 0 {
					return ErrLANBridgeConflict
				}
				addrs, err := link.Addrs()
				if err != nil {
					return ErrLANBridgeConflict
				}
				for _, addr := range addrs {
					prefix, err := netip.ParsePrefix(addr.String())
					if err != nil || !prefix.Addr().Is6() || !prefix.Addr().IsLinkLocalUnicast() {
						return ErrLANBridgeConflict
					}
				}
			}
		}
	}
	return nil
}

func (m *StaticWANManager) writeBridgeFiles(old, next *LANBridge) error {
	before, after := bridgeFiles(old), bridgeFiles(next)
	for name, content := range after {
		path := filepath.Join(filepath.Dir(m.configPath), name)
		raw, exists, _, err := readStaticWANFile(path)
		if err != nil {
			return err
		}
		if exists && !bytes.Equal(raw, content) && !matchesBridgeFile(name, raw, before[name]) {
			return ErrLANBridgeConflict
		}
		if !exists || !bytes.Equal(raw, content) {
			if err := writeAtomicFile(path, content, 0644); err != nil {
				return err
			}
		}
	}
	for name, content := range before {
		if _, kept := after[name]; kept {
			continue
		}
		path := filepath.Join(filepath.Dir(m.configPath), name)
		raw, exists, _, err := readStaticWANFile(path)
		if err != nil {
			return err
		}
		if exists && !matchesBridgeFile(name, raw, content) {
			return ErrLANBridgeConflict
		}
		if exists {
			if err := removeRegularFile(path); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *StaticWANManager) reconfigureBridge(ctx context.Context, old, next *LANBridge) error {
	if _, err := m.run(ctx, "/usr/bin/networkctl", "reload"); err != nil {
		return err
	}
	if err := m.removeVLANDevices(ctx, old, next); err != nil {
		return err
	}
	members := []string{roles.Active().LAN}
	if old != nil && bridgeOwned() {
		for _, name := range old.Members {
			if next != nil && slices.Contains(next.Members, name) {
				continue
			}
			master, err := os.Readlink(filepath.Join(bridgeLink(name), "master"))
			if err == nil && filepath.Base(master) == lanBridgeName {
				if err := m.lanNetAdmin(ctx, ipBinary, "link", "set", "dev", name, "nomaster"); err != nil {
					return err
				}
			}
		}
	}
	if next != nil {
		for i := 0; !bridgeExists(lanBridgeName); i++ {
			if i == 30 {
				return ErrLANBridgeConflict
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(100 * time.Millisecond):
			}
		}
		if !bridgeOwned() {
			return ErrLANBridgeConflict
		}
		stp := "0"
		if next.STP {
			stp = "1"
		}
		if err := m.lanNetAdmin(ctx, ipBinary, "link", "set", "dev", lanBridgeName, "type", "bridge", "stp_state", stp); err != nil {
			return err
		}
		if vlanPlan(old) != nil || vlanPlan(next) != nil {
			pvid, enabled := "1", "0"
			if vlanPlan(next) != nil {
				pvid, enabled = "0", "1"
			}
			if err := m.lanNetAdmin(ctx, ipBinary, "link", "set", "dev", lanBridgeName, "type", "bridge",
				"vlan_default_pvid", pvid, "vlan_filtering", enabled); err != nil {
				return err
			}
		}
		members = append(slices.Clone(next.Members), lanBridgeName)
	} else if old != nil && bridgeExists(lanBridgeName) {
		if !bridgeOwned() {
			return ErrLANBridgeConflict
		}
		if err := m.lanNetAdmin(ctx, ipBinary, "link", "delete", "dev", lanBridgeName, "type", "bridge"); err != nil {
			return err
		}
	}
	if _, err := m.run(ctx, "/usr/bin/networkctl", append([]string{"reconfigure"}, members...)...); err != nil {
		return err
	}
	return m.activateVLANDevices(ctx, next)
}

func (m *StaticWANManager) prepareLANDeviceChange(ctx context.Context, from, to *LANConfig) error {
	if from != nil && lanDevice(from) != lanDevice(to) {
		active, err := m.run(ctx, "/usr/bin/systemctl", "--system", "show", "--property=LoadState", "--value", lanDNSUnit)
		if err != nil {
			return err
		}
		if strings.TrimSpace(active) == "loaded" {
			if _, err := m.run(ctx, "/usr/bin/systemctl", "--system", "stop", lanDNSUnit); err != nil {
				return err
			}
		}
		old := lanDevice(from)
		rule, _, err := m.policyRuleStatus(ctx)
		if err != nil {
			return err
		}
		if rule {
			if err := m.lanNetAdmin(ctx, ipBinary, "-4", "rule", "del", "priority", fmt.Sprint(wanPolicyPriority),
				"iif", old, "lookup", wanRouteTable); err != nil {
				return err
			}
		}
		if status, err := m.readStatus(old); err == nil && slices.Contains(status.Addresses, from.Address) {
			if err := m.lanNetAdmin(ctx, ipBinary, "address", "del", from.Address, "dev", old); err != nil {
				return err
			}
		}
	}
	return m.writeBridgeFiles(bridgeOf(from), bridgeOf(to))
}

func (m *StaticWANManager) syncLANAndFirewall(ctx context.Context, config *LANConfig, vlanChanged bool) error {
	if vlanChanged {
		held, err := m.RoleLANHeld()
		if err != nil {
			return err
		}
		if held {
			return ErrLANVLANConflict
		}
	}
	if err := m.syncLAN(ctx, config, false); err != nil {
		return err
	}
	state, err := m.readFirewall()
	if err != nil {
		return err
	}
	if state != nil {
		if err := m.syncFirewallRoute(ctx, state); err != nil {
			return err
		}
	}
	if vlanChanged {
		// networkd may reset IPv4Forwarding=no while reloading a changed
		// IPv6 profile at startup. Keep the fence until both families settle.
		if vlanPlan(bridgeOf(config)) != nil {
			for attempt := 0; !m.vlanReady(ctx, config); attempt++ {
				if attempt >= 8 || state == nil {
					return ErrLANVLANConflict
				}
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(200 * time.Millisecond):
				}
				if err := m.syncVLANRules(ctx, config.Bridge); err != nil {
					return err
				}
			}
		}
		if state != nil && vlanPlan(bridgeOf(config)) == nil && !m.vlanFirewallReady(ctx, nil) {
			return ErrLANVLANConflict
		}
		return m.finishVLANTransition(ctx, config)
	}
	return nil
}
