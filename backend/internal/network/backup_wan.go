package network

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

// The primary is the existing physical DHCP WAN. The spare's gateway
// also provides DNS, so health checks never need a second host default.
type BackupWAN struct {
	Device   string `json:"device"`
	DeviceID string `json:"device_id"`
	Address  string `json:"address"`
	Gateway  string `json:"gateway"`
}
type BackupPort struct {
	Device   string `json:"device"`
	DeviceID string `json:"device_id"`
}
type BackupStatus struct {
	Active    string `json:"active"`
	Primary   string `json:"primary"`
	Secondary string `json:"secondary"`
	Recovery  int    `json:"recovery"`
}
type backupRuntime struct {
	Prepared                  bool
	Profile                   BackupWAN
	Boot                      string
	Index                     int
	Forward, Filter, AcceptRA string
	Status                    BackupStatus
	Resolver                  string
	Last                      time.Time
}

func backupDevice(name string) bool {
	r := roles.Active()
	return roles.ValidInterfaceName(name) && !strings.ContainsAny(name, ".") && name != "lo" && name != "all" && name != "default" && name != r.LAN && name != r.Management && !r.IsWAN(name) && name != lanBridgeName
}

func (c RoutingConfig) validBackup() bool {
	b := c.Backup
	if b == nil {
		return true
	}
	if c.IPv6 != nil || c.IPv6Auto || len(c.Paths) != 0 || len(c.Routes) != 0 || !backupDevice(b.Device) || !strings.HasPrefix(b.DeviceID, "port-") || len(b.DeviceID) != 37 || len(b.Address) > 18 || len(b.Gateway) > 15 {
		return false
	}
	if _, err := hex.DecodeString(b.DeviceID[5:]); err != nil {
		return false
	}
	return ValidBackupAddress(b.Address, b.Gateway)
}

// ValidBackupAddress checks a portable address pair without selecting hardware.
func ValidBackupAddress(address, gateway string) bool {
	p, err := netip.ParsePrefix(address)
	g, e := netip.ParseAddr(gateway)
	return err == nil && e == nil && p.Addr().Is4() && p.Bits() >= 8 && p.Bits() <= 30 && usableLANAddress(p.Masked(), p.Addr()) && usableLANAddress(p.Masked(), g) && g != p.Addr()
}

func sparePort(link Interface) bool {
	if !backupDevice(link.Name) || !roleInterfacePresent(&link) || !matchesRoleEthernet(&link, link.Hardware.DeviceID) {
		return false
	}
	switch link.Hardware.Driver {
	case "cdc_mbim", "qmi_wwan", "cdc_ncm", "rndis_host", "wwan":
		return false
	}
	return link.Hardware.Driver != ""
}

func freePort(ctx context.Context, dev string, owned bool) bool {
	if _, err := os.Lstat(filepath.Join(sysfsInterfacesDirectory, dev, "master")); !os.IsNotExist(err) {
		return false
	}
	status, err := readWANNetwork(ctx, dev)
	return err == nil && status.AdministrativeState == "unmanaged" && status.NetworkFile == "" && (owned || !status.administrativelyUp() && len(status.Addresses) == 0)
}

func availablePorts(ctx context.Context) []BackupPort {
	links, _ := ReadHardwareInterfaces()
	var result []BackupPort
	for _, link := range links {
		if len(result) == 8 {
			break
		}
		if sparePort(link) && freePort(ctx, link.Name, false) {
			result = append(result, BackupPort{link.Name, link.Hardware.DeviceID})
		}
	}
	return result
}

func (m *StaticWANManager) backupPath() string {
	return filepath.Join(filepath.Dir(m.statePath), "backup-wan-runtime.json")
}

func (m *StaticWANManager) readBackup() (*backupRuntime, error) {
	data, ok, _, err := readStaticWANFile(m.backupPath())
	if err != nil || !ok {
		return nil, err
	}
	var state backupRuntime
	if json.Unmarshal(data, &state) != nil || !(RoutingConfig{Backup: &state.Profile}).validBackup() {
		return nil, ErrRoutingResources
	}
	boot, err := currentBoot()
	if err != nil || state.Boot != boot {
		return nil, err
	}
	return &state, nil
}

func (b BackupWAN) physical(ctx context.Context, owner *backupRuntime) (*net.Interface, error) {
	links, err := ReadHardwareInterfaces()
	link := findRoleInterface(links, b.Device)
	if err != nil || !matchesRoleEthernet(link, b.DeviceID) || !sparePort(*link) {
		return nil, ErrRoutingResources
	}
	dev, err := net.InterfaceByName(b.Device)
	if err != nil || owner != nil && (owner.Index != dev.Index || owner.Profile != b) || !freePort(ctx, b.Device, owner != nil) {
		return nil, ErrRoutingResources
	}
	prefixes, err := interfacePrefixes(b.Device)
	if err != nil {
		return nil, err
	}
	for _, prefix := range prefixes {
		if owner == nil || prefix.String() != b.Address && !prefix.Addr().IsLinkLocalUnicast() {
			return nil, ErrRoutingResources
		}
	}
	return dev, nil
}

func (m *StaticWANManager) checkBackup(ctx context.Context, b BackupWAN, lan LANConfig, state *firewallState) error {
	owner, err := m.readBackup()
	if err != nil {
		return err
	}
	if _, err = b.physical(ctx, owner); err != nil {
		return err
	}
	dns, err := m.readLANDNS()
	if err != nil || dns.Primary != "" || state.ZoneRevision != firewallZonesRevision {
		return ErrRoutingResources
	}
	input, err := m.readWANProfileInput(ctx)
	if err != nil || input.foreign || input.protocol != "dhcp" || input.transportDevice() != roles.Active().WAN {
		return ErrRoutingWAN
	}
	prefix := netip.MustParsePrefix(b.Address)
	for _, z := range policyZones(lan) {
		if prefix.Overlaps(netip.MustParsePrefix(z.prefix)) {
			return ErrRoutingOverlap
		}
	}
	links, err := net.Interfaces()
	if err != nil {
		return err
	}
	for _, l := range links {
		if l.Name == b.Device {
			continue
		}
		prefixes, err := interfacePrefixes(l.Name)
		if err != nil {
			return err
		}
		for _, other := range prefixes {
			if prefix.Overlaps(other) {
				return ErrRoutingOverlap
			}
		}
	}
	return nil
}

func backupRA(dev string) string {
	return strings.TrimSpace(readFile(filepath.Join("/proc/sys/net/ipv6/conf", dev, "accept_ra")))
}

func (m *StaticWANManager) backupSettings(ctx context.Context, dev, forward, filter, ra string) error {
	if !backupDevice(dev) || !slices.Contains([]string{"0", "1"}, forward) || !slices.Contains([]string{"0", "1", "2"}, filter) || !slices.Contains([]string{"0", "1", "2"}, ra) {
		return ErrRoutingResources
	}
	return m.lanNetAdmin(ctx, "/usr/sbin/sysctl", "-qw", "net.ipv4.conf."+dev+".forwarding="+forward, "net.ipv4.conf."+dev+".rp_filter="+filter, "net.ipv6.conf."+dev+".accept_ra="+ra)
}

func (m *StaticWANManager) prepareBackup(ctx context.Context, b BackupWAN, s *backupRuntime) (*backupRuntime, error) {
	dev, err := b.physical(ctx, s)
	if err != nil {
		return nil, err
	}
	if s == nil {
		boot, err := currentBoot()
		if err != nil {
			return nil, err
		}
		fw, err := readInterfaceSetting(b.Device, "forwarding")
		if err != nil {
			return nil, err
		}
		rpf, err := readInterfaceSetting(b.Device, "rp_filter")
		if err != nil {
			return nil, err
		}
		s = &backupRuntime{Profile: b, Boot: boot, Index: dev.Index, Forward: fw, Filter: rpf, AcceptRA: backupRA(b.Device)}
		if s.AcceptRA == "" {
			return nil, ErrRoutingResources
		}
		if err = writeJSONFile(m.backupPath(), s); err != nil {
			return nil, err
		}
		// An interrupted first setup must be released before a new attempt.
		defer func() {
			if !s.Prepared {
				cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				defer cancel()
				_ = m.releaseBackup(cleanup)
			}
		}()
		if err = m.backupSettings(ctx, b.Device, "1", "2", "0"); err != nil {
			return nil, err
		}
		if err = m.lanNetAdmin(ctx, ipBinary, "-4", "addr", "add", b.Address, "dev", b.Device); err != nil {
			return nil, err
		}
		if err = m.lanNetAdmin(ctx, ipBinary, "link", "set", "dev", b.Device, "up"); err != nil {
			return nil, err
		}
		s.Prepared = true
		if err = writeJSONFile(m.backupPath(), s); err != nil {
			s.Prepared = false
			return nil, err
		}
	}
	return s, nil
}

func (m *StaticWANManager) releaseBackup(ctx context.Context) error {
	s, err := m.readBackup()
	if err != nil {
		return err
	}
	if s == nil {
		return removeRegularFile(m.backupPath())
	}
	b := s.Profile
	if _, err = os.Stat(filepath.Join(sysfsInterfacesDirectory, b.Device)); os.IsNotExist(err) {
		return removeRegularFile(m.backupPath())
	}
	if _, err = b.physical(ctx, s); err != nil {
		return err
	}
	if err = m.lanNetAdmin(ctx, ipBinary, "link", "set", "dev", b.Device, "down"); err != nil {
		return err
	}
	prefixes, err := interfacePrefixes(b.Device)
	if err != nil {
		return err
	}
	if slices.Contains(prefixes, netip.MustParsePrefix(b.Address)) {
		if err = m.lanNetAdmin(ctx, ipBinary, "-4", "addr", "del", b.Address, "dev", b.Device); err != nil {
			return err
		}
	}
	if err = m.backupSettings(ctx, b.Device, s.Forward, s.Filter, s.AcceptRA); err != nil {
		return err
	}
	return removeRegularFile(m.backupPath())
}

// Only the transient DNS client needs IP sockets. The persistent agent
// remains restricted to AF_UNIX and AF_NETLINK.
func (m *StaticWANManager) pathDNS(ctx context.Context, dev, resolver string) bool {
	ip, err := netip.ParseAddr(resolver)
	if err != nil || !isUsableIPv4(ip) {
		return false
	}
	_, err = m.run(ctx, "/usr/bin/systemd-run", "--system", "--quiet", "--collect", "--wait", "--pipe", "--property=Type=oneshot", "--property=TimeoutStartSec=3s", "--property=DynamicUser=yes", "--property=CapabilityBoundingSet=", "--property=NoNewPrivileges=yes", "--property=RestrictAddressFamilies=AF_INET AF_UNIX AF_NETLINK", "--", m.executable, "check-wan-dns", dev, resolver)
	return err == nil
}

func (m *StaticWANManager) primaryHealth(ctx context.Context, primary firewallRoute) (string, string) {
	dev := roles.Active().WAN
	if c := readCarrier(filepath.Join(sysfsInterfacesDirectory, dev, "carrier")); c == nil || !*c {
		return "link", ""
	}
	lease, err := ReadDHCPStatusWith(ctx, dev, runNetworkctl)
	if err != nil || primary.Device != dev || primary.Gateway == "" || lease.LeaseState != "leased" || lease.Gateway != primary.Gateway || len(lease.Addresses) == 0 {
		return "dhcp", ""
	}
	if len(lease.DNS) == 0 || !m.pathDNS(ctx, dev, lease.DNS[0]) {
		return "dns", ""
	}
	return "ok", lease.DNS[0]
}

func (m *StaticWANManager) secondaryHealth(ctx context.Context, b BackupWAN) string {
	carrier := readCarrier(filepath.Join(sysfsInterfacesDirectory, b.Device, "carrier"))
	if carrier == nil || !*carrier {
		return "link"
	}
	prefixes, err := interfacePrefixes(b.Device)
	if err != nil || !slices.Contains(prefixes, netip.MustParsePrefix(b.Address)) {
		return "address"
	}
	if !m.pathDNS(ctx, b.Device, b.Gateway) {
		return "dns"
	}
	return "ok"
}

func nextBackup(old BackupStatus, primary, secondary string) BackupStatus {
	next := BackupStatus{Primary: primary, Secondary: secondary, Active: "offline"}
	if primary == "ok" {
		next.Recovery = min(old.Recovery+1, 3)
		if old.Active == "" || old.Active == "primary" || next.Recovery >= 3 {
			next.Active = "primary"
			return next
		}
	}
	if secondary == "ok" {
		next.Active = "backup"
	}
	return next
}

func (m *StaticWANManager) chooseBackup(ctx context.Context, b BackupWAN, primary firewallRoute) (firewallRoute, error) {
	s, err := m.readBackup()
	if err != nil {
		return firewallRoute{}, err
	}
	if s != nil && !s.Prepared {
		if err = m.releaseBackup(ctx); err != nil {
			return firewallRoute{}, err
		}
		s = nil
	}
	state, err := m.prepareBackup(ctx, b, s)
	if err != nil && s == nil {
		return firewallRoute{}, err
	}
	if err != nil {
		state = s
	}
	secondary := "missing"
	if err == nil {
		secondary = m.secondaryHealth(ctx, b)
	}
	health, dns := m.primaryHealth(ctx, primary)
	now := m.now()
	if now.Sub(state.Last) >= 2*time.Second || state.Status.Primary != health || state.Status.Secondary != secondary {
		next := nextBackup(state.Status, health, secondary)
		if next.Active == "backup" {
			dns = b.Gateway
		} else if next.Active == "offline" {
			dns = ""
		}
		if next != state.Status || dns != state.Resolver {
			state.Last = now
			state.Status = next
			state.Resolver = dns
			if err = writeJSONFile(m.backupPath(), state); err != nil {
				return firewallRoute{}, err
			}
		}
	}
	switch state.Status.Active {
	case "primary":
		return primary, nil
	case "backup":
		return firewallRoute{Device: b.Device, Gateway: b.Gateway}, nil
	}
	return firewallRoute{}, nil
}

func (m *StaticWANManager) syncClientRoute(ctx context.Context, primary firewallRoute) error {
	config, err := m.readRouting()
	if err != nil {
		return err
	}
	if !config.validBackup() {
		return ErrInvalidRouting
	}
	if config.Backup == nil {
		return m.syncPolicyRoute(ctx, primary)
	}
	chosen, err := m.chooseBackup(ctx, *config.Backup, primary)
	if err != nil {
		return errors.Join(err, m.syncPolicyRoute(ctx, firewallRoute{}))
	}
	if err = m.syncPolicyRoute(ctx, chosen); err != nil {
		return err
	}
	return m.syncWANForwarders(ctx)
}

func (m *StaticWANManager) backupStatus(ctx context.Context, b *BackupWAN) *BackupStatus {
	s, err := m.readBackup()
	if err != nil || s == nil || !s.Prepared || b == nil || s.Profile != *b {
		return nil
	}
	routes, err := m.policyRoutes(ctx)
	if err != nil {
		return nil
	}
	guard, active := false, "offline"
	for _, r := range routes {
		if r.Destination != "default" {
			continue
		}
		if r.Type == "unreachable" && r.Metric == 32767 {
			guard = true
			continue
		}
		if r.Metric != wanRouteMetric {
			return nil
		}
		switch r.Device {
		case roles.Active().WAN:
			active = "primary"
		case b.Device:
			if r.Gateway != b.Gateway {
				return nil
			}
			active = "backup"
		default:
			return nil
		}
	}
	if !guard || active != s.Status.Active {
		return nil
	}
	return &s.Status
}

func (m *StaticWANManager) backupForwarders(b BackupWAN) []byte {
	data := []byte(wanForwarderMarker + "no-resolv\n")
	s, err := m.readBackup()
	if err != nil || s == nil || s.Profile != b {
		return data
	}
	dev := roles.Active().WAN
	if s.Status.Active == "backup" {
		dev = b.Device
	}
	if ip, err := netip.ParseAddr(s.Resolver); err == nil && isUsableIPv4(ip) && s.Status.Active != "offline" {
		data = fmt.Appendf(data, "server=%s@%s\n", ip, dev)
	}
	return data
}
