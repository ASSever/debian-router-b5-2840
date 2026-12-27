package network

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const (
	wanLineFile  = "09-router-wan.network"
	wanVLANFiles = "09-router-wan-vlan"

	wanLineMarker = "# router-wan-line "
)

// WANLineConfig customizes the Ethernet transport of the managed WAN.
// Zero VLAN ID means untagged; zero MTU and an empty MAC retain the defaults.
type WANLineConfig struct {
	VLANID   int     `json:"vlan_id"`
	Priority int     `json:"priority"`
	MTU      int     `json:"mtu"`
	MAC      string  `json:"mac"`
	Revision *uint64 `json:"revision,omitempty"`
}

type wanLinkSettings struct {
	MAC string `json:"mac"`
	MTU int    `json:"mtu"`
}

type wanLineProfile struct {
	Provider *WANProviderConfig `json:"dhcp_provider,omitempty"`
	Config   WANLineConfig      `json:"config"`
	Baseline wanLinkSettings    `json:"baseline"`
	Protocol string             `json:"protocol,omitempty"`
	Static   *StaticWANConfig   `json:"static,omitempty"`
}

type WANLineStatus struct {
	Revision  uint64        `json:"revision"`
	Protocol  string        `json:"protocol"`
	CanApply  bool          `json:"can_apply"`
	Config    WANLineConfig `json:"config"`
	Interface string        `json:"interface"`
	Lease     string        `json:"lease_state"`
	Addresses []string      `json:"addresses"`
	Gateway   string        `json:"gateway"`
}

func ValidateWANLine(config WANLineConfig) error {
	switch {
	case config.VLANID < 0 || config.VLANID > 4094:
		return errors.New("invalid_vlan_id")
	case config.Priority < 0 || config.Priority > 7 || config.VLANID == 0 && config.Priority != 0:
		return errors.New("invalid_vlan_priority")
	case config.MTU != 0 && (config.MTU < 1280 || config.MTU > 1500):
		return errors.New("invalid_wan_mtu")
	case config.MAC != "" && !validWANMAC(config.MAC):
		return errors.New("invalid_wan_mac")
	}
	return nil
}

func validWANMAC(value string) bool {
	mac, err := net.ParseMAC(value)
	return err == nil && len(mac) == 6 && mac[0]&1 == 0 && mac.String() != "00:00:00:00:00:00"
}

func (p wanLineProfile) valid() bool {
	if p.Provider != nil && ValidateWANProvider(*p.Provider) != nil {
		return false
	}
	if ValidateWANLine(p.Config) != nil || p.Config.Revision != nil ||
		!validWANMAC(p.Baseline.MAC) || p.Baseline.MTU < 1280 ||
		p.Baseline.MTU > 65535 || p.settings().MTU > p.Baseline.MTU {
		return false
	}
	switch p.mode() {
	case "dhcp", "pppoe":
		return p.Static == nil
	case "static":
		return p.Static != nil && ValidateStaticWAN(*p.Static) == nil
	default:
		return false
	}
}

func (p wanLineProfile) mode() string {
	if p.Protocol == "" { // Profiles written before step 73 are DHCP.
		return "dhcp"
	}
	return p.Protocol
}

func (p wanLineProfile) interfaceName() string {
	if p.Config.VLANID != 0 {
		return roles.WANVLAN
	}
	return roles.Active().WAN
}

func (p wanLineProfile) settings() wanLinkSettings {
	settings := p.Baseline
	if p.Config.MAC != "" {
		mac, _ := net.ParseMAC(p.Config.MAC)
		settings.MAC = mac.String()
	}
	if p.Config.MTU != 0 {
		settings.MTU = p.Config.MTU
	}
	return settings
}

func interfaceSettings(name string) (wanLinkSettings, error) {
	link, err := net.InterfaceByName(name)
	if err != nil {
		return wanLinkSettings{}, err
	}
	return wanLinkSettings{MAC: link.HardwareAddr.String(), MTU: link.MTU}, nil
}

func wanLinePath(basePath string) string {
	return filepath.Join(filepath.Dir(basePath), wanLineFile)
}

func wanLineActive(basePath string) (bool, error) {
	_, exists, _, err := readStaticWANFile(wanLinePath(basePath))
	return exists, err
}

func decodeWANLine(content []byte) (wanLineProfile, error) {
	var profile wanLineProfile
	header, _, _ := bytes.Cut(content, []byte("\n"))
	metadata, ok := bytes.CutPrefix(header, []byte(wanLineMarker))
	if !ok || json.Unmarshal(metadata, &profile) != nil || !profile.valid() {
		return profile, errors.New("unrecognized WAN line profile")
	}
	return profile, nil
}

func renderWANLink(name string, settings wanLinkSettings) string {
	return fmt.Sprintf("[Match]\nName=%s\n\n[Link]\nMACAddress=%s\nMTUBytes=%d\n\n[Network]\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n", name, settings.MAC, settings.MTU)
}

func renderLineDHCP(cloned bool) string {
	profile := "DHCP=ipv4\n\n[DHCPv4]\nRouteMetric=5000\nUseMTU=no\n"
	if cloned {
		profile += "ClientIdentifier=mac\n"
	}
	return profile
}

func renderWANLine(profile wanLineProfile) (parent, child, netdev []byte) {
	return renderWANLineFor(profile, roles.Active().WAN)
}

func renderWANLineFor(profile wanLineProfile, wan string) (parent, child, netdev []byte) {
	metadata, _ := json.Marshal(profile)
	header := wanLineMarker + string(metadata) + "\n"
	network := "DHCP=no\n"
	switch profile.mode() {
	case "dhcp":
		if profile.Provider != nil {
			network = profile.Provider.render(renderLineDHCP(false), profile.Config.MAC != "")
		} else {
			network = renderLineDHCP(profile.Config.MAC != "")
		}
	case "static":
		network += staticWANAddresses(*profile.Static)
	}
	if profile.Config.VLANID == 0 {
		return []byte(header + renderWANLink(wan, profile.settings()) + network), nil, nil
	}
	parent = []byte(header + renderWANLink(wan, profile.Baseline) + "DHCP=no\nVLAN=" + roles.WANVLAN + "\n")
	child = []byte(renderWANLink(roles.WANVLAN, profile.settings()) + network)
	netdev = []byte(fmt.Sprintf("[NetDev]\nName=%s\nKind=vlan\nMACAddress=%s\n\n[VLAN]\nId=%d\nEgressQOSMaps=0-%d\n",
		roles.WANVLAN, profile.settings().MAC, profile.Config.VLANID, profile.Config.Priority))
	return
}

// ApplyWANLine shares the WAN lock, backup and independent timer with Static WAN.
func (m *StaticWANManager) ApplyWANLine(ctx context.Context, config WANLineConfig) (StaticWANTransaction, error) {
	if err := ValidateWANLine(config); err != nil {
		return StaticWANTransaction{}, err
	}
	var result StaticWANTransaction
	err := withInstalledNetworkLock(func() error {
		var err error
		result, err = m.applyWANChange(func() (StaticWANTransaction, error) {
			if err := m.checkLineRevision(config.Revision); err != nil {
				return StaticWANTransaction{}, err
			}
			input, err := m.wanModeInput(ctx)
			if err != nil {
				return StaticWANTransaction{}, err
			}
			profile, err := m.lineCandidate(input, config)
			if err != nil {
				return StaticWANTransaction{}, err
			}
			return m.startLineChange(ctx, profile)
		})
		return err
	})
	return result, err
}

func (m *StaticWANManager) checkLineRevision(revision *uint64) error {
	journal, err := readTransactionJournal(m.statePath)
	if err != nil {
		return err
	}
	if revision == nil || *revision != roleRevision(journal) {
		return ErrDHCPWANRevision
	}
	if !managementLinkReady() {
		return ErrDHCPWANControl
	}
	return nil
}

func (m *StaticWANManager) lineCandidate(input wanProfileInput, config WANLineConfig) (wanLineProfile, error) {
	if input.routedIPv6 {
		return wanLineProfile{}, ErrWANMode
	}
	previous := wanLineProfile{Baseline: input.settings}
	if input.line != nil {
		previous = *input.line
	}
	if err := m.checkWANLineFiles(previous); err != nil {
		return wanLineProfile{}, err
	}
	config.Revision = nil
	profile := wanLineProfile{Config: config, Baseline: previous.Baseline, Protocol: input.protocol, Provider: input.provider}
	if input.protocol == "static" {
		profile.Static = &input.static
	}
	if !profile.valid() {
		return wanLineProfile{}, errors.New("unsupported WAN link settings")
	}
	return profile, nil
}

func (m *StaticWANManager) startLineChange(ctx context.Context, profile wanLineProfile) (StaticWANTransaction, error) {
	return m.startTransaction(ctx, staticWANRecord{Line: &profile}, wanLinePath(m.configPath), func() error {
		return m.installWANLine(ctx, profile, 0644, m.canRemoveLineOverride(profile))
	})
}

func (m *StaticWANManager) canRemoveLineOverride(profile wanLineProfile) bool {
	if profile.Config != (WANLineConfig{}) {
		return false
	}
	content, err := readWANProfileFile(m.configPath)
	if err != nil {
		return false
	}
	device := roles.Active().WAN
	if profile.Provider != nil {
		base, _ := importProviderBase(content, device)
		return profile.mode() == "dhcp" && base != nil && sameProvider(*base, *profile.Provider)
	}
	if profile.mode() == "pppoe" {
		return bytes.Equal(content, renderPPPoEPhysicalProfile(device))
	}
	protocol, static := importBaseWANProfile(content, device)
	return protocol == profile.mode() && (profile.Static == nil ||
		profile.Static.Address == static.Address && profile.Static.Gateway == static.Gateway &&
			slices.Equal(profile.Static.DNS, static.DNS))
}

func (m *StaticWANManager) checkWANLineFiles(previous wanLineProfile) error {
	_, child, netdev := renderWANLine(previous)
	for _, file := range []struct {
		suffix string
		data   []byte
	}{{".network", child}, {".netdev", netdev}} {
		current, exists, mode, err := readStaticWANFile(m.wanVLANPath(file.suffix))
		if err != nil || exists != (file.data != nil) || exists && (mode.Mode().Perm() != 0644 || !bytes.Equal(file.data, current)) {
			return errors.New("WAN VLAN configuration files have unexpected contents")
		}
	}
	if _, err := net.InterfaceByName(roles.WANVLAN); err == nil && previous.Config.VLANID == 0 {
		return errors.New("WAN VLAN device name is already in use")
	}
	return nil
}

func (m *StaticWANManager) wanVLANPath(suffix string) string {
	return filepath.Join(filepath.Dir(m.configPath), wanVLANFiles+suffix)
}

func (m *StaticWANManager) installWANLine(ctx context.Context, p wanLineProfile, mode os.FileMode, reset bool) error {
	parent, child, netdev := renderWANLine(p)
	// VLAN ID and priority changes require a new link; networkd reload does
	// not remove an existing netdev when its configuration changes.
	if p.Config.VLANID == 0 || !m.vlanMatches(ctx, p.Config) {
		if err := m.deleteWANVLAN(ctx); err != nil {
			return err
		}
	}
	for _, file := range []struct {
		path string
		data []byte
		mode os.FileMode
	}{
		{m.wanVLANPath(".netdev"), netdev, 0644},
		{m.wanVLANPath(".network"), child, 0644},
		{wanLinePath(m.configPath), parent, mode},
	} {
		if file.data == nil {
			if err := removeRegularFile(file.path); err != nil {
				return err
			}
		} else if err := writeAtomicFile(file.path, file.data, file.mode); err != nil {
			return err
		}
	}
	if err := m.reconfigureWAN(ctx); err != nil {
		return err
	}
	if p.Config.VLANID != 0 {
		if err := waitWANLink(ctx, roles.WANVLAN, p.settings()); err != nil {
			return err
		}
		if _, err := m.run(ctx, "/usr/bin/networkctl", "reconfigure", roles.WANVLAN); err != nil {
			return errors.New("reconfigure WAN VLAN")
		}
	}
	if !reset {
		return nil
	}
	// networkd leaves configured MAC/MTU in place when a profile is removed.
	// Apply the baseline first, then let the original DHCP file take over.
	if err := waitWANLink(ctx, roles.Active().WAN, p.Baseline); err != nil {
		return err
	}
	if err := removeRegularFile(wanLinePath(m.configPath)); err != nil {
		return err
	}
	return m.reconfigureWAN(ctx)
}

func (m *StaticWANManager) deleteWANVLAN(ctx context.Context) error {
	if _, err := net.InterfaceByName(roles.WANVLAN); err != nil {
		return nil
	}
	content, err := readWANProfileFile(wanLinePath(m.configPath))
	if err != nil {
		return errors.New("refuse to delete a WAN VLAN without a managed profile")
	}
	profile, err := decodeWANLine(content)
	if err != nil || profile.Config.VLANID == 0 || !m.vlanMatches(ctx, profile.Config) {
		return errors.New("refuse to delete an unmanaged WAN VLAN device")
	}
	parent, _, _ := renderWANLine(profile)
	if !bytes.Equal(content, parent) {
		return errors.New("refuse to delete a WAN VLAN with an external profile")
	}
	// networkctl delete uses netlink directly. Grant CAP_NET_ADMIN only to
	// the system-manager command that deletes this fixed virtual link.
	_, err = m.run(ctx, "/usr/bin/systemd-run", "--system", "--quiet", "--wait", "--collect",
		"--property=Type=oneshot", "--property=CapabilityBoundingSet=CAP_NET_ADMIN",
		"--property=NoNewPrivileges=yes", "--property=ProtectSystem=strict",
		"--property=ProtectHome=yes", "--property=RestrictAddressFamilies=AF_NETLINK",
		"--", "/usr/sbin/ip", "link", "delete", "dev", roles.WANVLAN)
	return err
}

func waitWANLink(ctx context.Context, name string, expected wanLinkSettings) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if current, err := interfaceSettings(name); err == nil && current == expected {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.New("WAN MAC or MTU did not reach requested value")
		case <-ticker.C:
		}
	}
}

func (m *StaticWANManager) restoreWANLine(ctx context.Context, directory string, backup staticWANBackup, applied wanLineProfile) error {
	if !backup.OriginalExists {
		content, err := readWANProfileFile(m.configPath)
		if err != nil {
			return err
		}
		device := roles.Active().WAN
		protocol, static := importBaseWANProfile(content, device)
		if bytes.Equal(content, renderPPPoEPhysicalProfile(device)) {
			protocol = "pppoe"
		}
		original := wanLineProfile{Baseline: applied.Baseline, Protocol: protocol}
		if provider, _ := importProviderBase(content, device); provider != nil {
			protocol, original.Protocol, original.Provider = "dhcp", "dhcp", provider
		}
		if protocol == "static" {
			original.Static = &static
		}
		if protocol == "" || !original.valid() {
			return ErrWANMode
		}
		return m.installWANLine(ctx, original, 0644, true)
	}
	original, err := os.ReadFile(filepath.Join(directory, "original"))
	if err != nil {
		return err
	}
	prior, err := decodeWANLine(original)
	if err != nil {
		return err
	}
	return m.installWANLine(ctx, prior, os.FileMode(backup.OriginalMode), false)
}

func (m *StaticWANManager) WANLineStatus() (WANLineStatus, error) {
	var status WANLineStatus
	err := withFileLock(wanLockPath(m.statePath), func() error {
		input, err := m.readWANProfileInput(context.Background())
		if err != nil {
			return err
		}
		journal, err := readTransactionJournal(m.statePath)
		if err != nil {
			return err
		}
		profile := observeWANProfile(roles.Active().WAN, input)
		status.Revision, status.Protocol = roleRevision(journal), profile.Protocol
		status.CanApply = !input.foreign && !input.routedIPv6 &&
			(m.supportsWANModeChange(input) || input.protocol == "pppoe")
		if input.line != nil {
			status.Config = input.line.Config
		}
		status.Interface = input.transportDevice()
		status.Lease, status.Addresses = profile.State, profile.IPv4.Addresses
		if len(profile.IPv4.Gateways) != 0 {
			status.Gateway = profile.IPv4.Gateways[0]
		}
		return nil
	})
	return status, err
}

func (m *StaticWANManager) lineMatches(ctx context.Context, p wanLineProfile) bool {
	if !m.wanLineMatches(ctx, p) {
		return false
	}
	return m.wanModeMatches(ctx, staticWANRecord{DHCP: p.mode() == "dhcp", Config: lineStatic(p), Provider: p.Provider})
}

// LineCandidateReady reports actual connectivity without deciding the transaction.
func (m *StaticWANManager) LineCandidateReady(ctx context.Context, id string) bool {
	if !validStaticWANTransactionID(id) {
		return false
	}
	_, record, err := m.loadTransaction(id)
	return err == nil && record.Line != nil && m.lineMatches(ctx, *record.Line)
}

func (m *StaticWANManager) staticVLANGatewayPresent(ctx context.Context, p wanLineProfile) bool {
	out, err := m.run(ctx, "/usr/sbin/ip", "-4", "-json", "neigh", "show", "to", p.Static.Gateway, "dev", p.interfaceName())
	type neighbor struct {
		MAC   string   `json:"lladdr"`
		State []string `json:"state"`
	}
	var neighbors []neighbor
	return err == nil && json.Unmarshal([]byte(out), &neighbors) == nil &&
		slices.ContainsFunc(neighbors, func(n neighbor) bool {
			return validWANMAC(n.MAC) && (slices.Contains(n.State, "REACHABLE") ||
				slices.Contains(n.State, "STALE") || slices.Contains(n.State, "DELAY"))
		})
}

func lineStatic(p wanLineProfile) StaticWANConfig {
	if p.Static != nil {
		return *p.Static
	}
	return StaticWANConfig{}
}

func (m *StaticWANManager) wanLineMatches(ctx context.Context, p wanLineProfile) bool {
	name := p.interfaceName()
	settings, err := interfaceSettings(name)
	if err != nil || settings != p.settings() {
		return false
	}
	if p.Config.VLANID != 0 && !m.vlanMatches(ctx, p.Config) {
		return false
	}
	return true
}

type wanVLANLink struct {
	Link     string `json:"link"`
	LinkInfo struct {
		Kind string `json:"info_kind"`
		Data struct {
			ID       int `json:"id"`
			Priority []struct {
				From int `json:"from"`
				To   int `json:"to"`
			} `json:"egress_qos"`
		} `json:"info_data"`
	} `json:"linkinfo"`
}

func (m *StaticWANManager) readWANVLAN(ctx context.Context) (wanVLANLink, error) {
	output, err := m.run(ctx, "/usr/sbin/ip", "-details", "-json", "link", "show", "dev", roles.WANVLAN)
	if err != nil {
		return wanVLANLink{}, err
	}
	var links []wanVLANLink
	if json.Unmarshal([]byte(output), &links) != nil || len(links) != 1 {
		return wanVLANLink{}, errors.New("invalid WAN VLAN link details")
	}
	return links[0], nil
}

func (m *StaticWANManager) vlanMatches(ctx context.Context, config WANLineConfig) bool {
	link, err := m.readWANVLAN(ctx)
	if err != nil || link.Link != roles.Active().WAN || link.LinkInfo.Kind != "vlan" || link.LinkInfo.Data.ID != config.VLANID {
		return false
	}
	for _, mapping := range link.LinkInfo.Data.Priority {
		if mapping.From == 0 {
			return mapping.To == config.Priority
		}
	}
	return config.Priority == 0
}
