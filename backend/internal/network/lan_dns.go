package network

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/resolver"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

type DNSRecord struct {
	Name    string `json:"name"`
	Address string `json:"address"`
}

type LANDNSConfig struct {
	Resolver   *resolver.Profile `json:"resolver,omitempty"`
	Revision   string            `json:"revision,omitempty"`
	Primary    string            `json:"primary"`
	Backup     string            `json:"backup"`
	RouterOnly bool              `json:"router_only"`
	Records    []DNSRecord       `json:"records"`
}

const DNSWireLimit = 384 << 10

type LANDNSStatus struct {
	Blocked   uint64       `json:"blocked"`
	Forwarded uint64       `json:"forwarded"`
	Revision  string       `json:"revision"`
	Health    string       `json:"health,omitempty"`
	Managed   bool         `json:"managed"`
	Config    LANDNSConfig `json:"config"`
}

var ErrDNSConflict = errors.New("lan_dns_conflict")

func ValidateLANDNS(config LANDNSConfig) error {
	if len(config.Revision) > 64 {
		return ErrInvalidLANDNS
	}
	_, err := normalizeLANDNS(config)
	return err
}

var ErrInvalidLANDNS = errors.New("invalid_lan_dns")
var dnsLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func normalizeLANDNS(config LANDNSConfig) (LANDNSConfig, error) {
	if len(config.Records) > 24 || (config.Primary == "" && config.Backup != "") {
		return LANDNSConfig{}, ErrInvalidLANDNS
	}
	for _, field := range []*string{&config.Primary, &config.Backup} {
		if *field == "" {
			continue
		}
		addr, err := netip.ParseAddr(*field)
		if err != nil || addr.Zone() != "" || !addr.IsGlobalUnicast() {
			return LANDNSConfig{}, ErrInvalidLANDNS
		}
		*field = addr.Unmap().String()
	}
	if config.Primary != "" && config.Primary == config.Backup {
		return LANDNSConfig{}, ErrInvalidLANDNS
	}
	if config.Resolver != nil && !config.Resolver.Valid(config.Primary, config.Backup) {
		return LANDNSConfig{}, ErrInvalidLANDNS
	}
	out := make([]DNSRecord, 0, len(config.Records))
	seen := map[DNSRecord]bool{}
	for _, entry := range config.Records {
		entry.Name = strings.ToLower(strings.TrimSuffix(entry.Name, "."))
		if len(entry.Name) > 253 || !strings.Contains(entry.Name, ".") ||
			entry.Name == LANHostname || entry.Name == "localhost" || strings.HasSuffix(entry.Name, ".localhost") {
			return LANDNSConfig{}, ErrInvalidLANDNS
		}
		for _, label := range strings.Split(entry.Name, ".") {
			if !dnsLabel.MatchString(label) {
				return LANDNSConfig{}, ErrInvalidLANDNS
			}
		}
		addr, err := netip.ParseAddr(entry.Address)
		if err != nil || addr.Zone() != "" || !addr.IsGlobalUnicast() {
			return LANDNSConfig{}, ErrInvalidLANDNS
		}
		entry.Address = addr.Unmap().String()
		if seen[entry] {
			return LANDNSConfig{}, ErrInvalidLANDNS
		}
		seen[entry] = true
		out = append(out, entry)
	}
	config.Records = out
	return config, nil
}

func (m *StaticWANManager) dnsSettingsPath() string {
	return filepath.Join(filepath.Dir(m.statePath), "lan-dns-settings.json")
}

func lanUsesDNSAddress(lan LANConfig, dns LANDNSConfig) bool {
	address := netip.MustParsePrefix(lan.Address).Addr().String()
	return (dns.Resolver != nil && vlanPlan(lan.Bridge) != nil) || dns.uses(address)
}

func (dns LANDNSConfig) uses(address string) bool {
	if dns.Resolver != nil {
		for _, r := range dns.Resolver.Rules {
			if r.Server == address {
				return true
			}
		}
	}
	return dns.Primary == address || dns.Backup == address
}

func (m *StaticWANManager) readLANDNS() (LANDNSConfig, error) {
	config := LANDNSConfig{Records: []DNSRecord{}}
	data, exists, _, err := readStaticWANFile(m.dnsSettingsPath())
	if err != nil || !exists {
		return config, err
	}
	if err := json.Unmarshal(data, &config); err != nil {
		return config, err
	}
	return normalizeLANDNS(config)
}

func (m *StaticWANManager) LANDNSStatus() (LANDNSStatus, error) {
	var status LANDNSStatus
	err := withFileLock(wanLockPath(m.statePath), func() error {
		lan, err := ManagedLAN(m.lanPath())
		if err != nil {
			return err
		}
		status.Managed = lan != nil
		status.Config, err = m.readLANDNS()
		status.Revision = dnsRevision(status.Config)
		if status.Config.Resolver != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			status.Health = "unavailable"
			if v, e := m.run(ctx, "/usr/bin/systemctl", "--system", "show", "--property=ActiveState,StatusText", resolverUnit); e == nil && strings.Contains(v+"\n", "ActiveState=active\n") {
				for _, line := range strings.Split(v, "\n") {
					if line == "StatusText=idle" {
						status.Health = "idle"
						break
					}
					var path string
					if n, _ := fmt.Sscanf(line, "StatusText=%s %d %d", &path, &status.Blocked, &status.Forwarded); n == 3 {
						switch path {
						case "primary", "secondary", "failed", "blocked":
							status.Health = path
						}
					}
				}
			}
		}
		return err
	})
	return status, err
}

func (m *StaticWANManager) withManagedDNS(update func(*LANConfig) error) error {
	return withFileLock(wanLockPath(m.statePath), func() error {
		if err := requireStableNetwork(m.statePath); err != nil {
			return err
		}
		lan, err := ManagedLAN(m.lanPath())
		if err != nil {
			return err
		}
		if lan == nil {
			return ErrReservationsUnavailable
		}
		return update(lan)
	})
}

func (m *StaticWANManager) ApplyLANDNS(ctx context.Context, config LANDNSConfig) error {
	config, err := normalizeLANDNS(config)
	if err != nil {
		return err
	}
	return m.withManagedDNS(func(lan *LANConfig) error {
		old, err := m.readLANDNS()
		if err != nil {
			return err
		}
		if (config.Revision != "" || config.Resolver != nil || old.Resolver != nil) && config.Revision != dnsRevision(old) {
			return ErrDNSConflict
		}
		config.Revision = ""
		if lanUsesDNSAddress(*lan, config) {
			return ErrInvalidLANDNS
		}
		if routing, err := m.readRouting(); err != nil || routing.Backup != nil && config.Primary != "" {
			return ErrInvalidLANDNS
		}
		addrs, err := net.InterfaceAddrs()
		if err != nil {
			return err
		}
		for _, addr := range addrs {
			prefix, err := netip.ParsePrefix(addr.String())
			if err == nil && config.uses(prefix.Addr().Unmap().String()) {
				return ErrInvalidLANDNS
			}
		}
		txn, err := m.startTransaction(ctx, staticWANRecord{DNS: true}, m.dnsSettingsPath(), func() error {
			if err := writeJSONFile(m.dnsSettingsPath(), config); err != nil {
				return err
			}
			return m.syncLAN(ctx, lan, false)
		})
		if err != nil {
			return err
		}
		journal, err := matchingJournal(m.statePath, txn.ID, false)
		if err != nil {
			return err
		}
		saved, readErr := m.readLANDNS()
		if journal == nil || journal.Stage != pending || readErr != nil || !reflect.DeepEqual(saved, config) {
			return ErrStaticWANNotConfirmed
		}
		active, err := m.run(ctx, "/usr/bin/systemctl", "--system", "is-active", lanDNSUnit)
		if err != nil || strings.TrimSpace(active) != "active" || !m.now().Before(journal.Deadline) {
			return ErrStaticWANNotConfirmed
		}
		if config.Resolver != nil {
			state, err := m.run(ctx, "/usr/bin/systemctl", "--system", "is-active", resolverUnit)
			if err != nil || strings.TrimSpace(state) != "active" || !m.now().Before(journal.Deadline) {
				return ErrStaticWANNotConfirmed
			}
		}
		if err := journal.set(m.statePath, confirmed); err != nil {
			return err
		}
		return m.finishRollback(ctx, txn.ID, false)
	})
}

func (m *StaticWANManager) restoreDNS(ctx context.Context, directory string, backup staticWANBackup) error {
	path := m.dnsSettingsPath()
	if backup.OriginalExists {
		data, err := os.ReadFile(filepath.Join(directory, "original"))
		if err != nil {
			return err
		}
		if err := writeAtomicFile(path, data, os.FileMode(backup.OriginalMode)); err != nil {
			return err
		}
	} else if err := removeRegularFile(path); err != nil {
		return err
	}
	lan, err := ManagedLAN(m.lanPath())
	if err != nil {
		return err
	}
	return m.syncLAN(ctx, lan, false)
}

func (m *StaticWANManager) ClearLANDNSCache(ctx context.Context) error {
	return m.withManagedDNS(func(_ *LANConfig) error { return m.reloadLANDNS(ctx) })
}

func (m *StaticWANManager) reloadLANDNS(ctx context.Context) error {
	_, err := m.run(ctx, "/usr/bin/systemctl", "--system", "kill", "--signal=HUP", "--kill-whom=main", lanDNSUnit)
	return err
}

func appendLANDNS(content []byte, config LANDNSConfig, forwarders []byte) []byte {
	if config.Resolver != nil {
		if config.Resolver.DNSSEC {
			content = append(content, "dnssec\nconf-file=/usr/share/dnsmasq-base/trust-anchors.conf\n"...)
		}
		if config.Resolver.Segmented() {
			content = append(content, "strip-subnet\nadd-subnet=32,128\n"...)
		}
		content = append(content, "no-resolv\ndomain-needed\nbogus-priv\nlocal=/home.arpa/\nlocal=/local/\nserver=127.0.0.1#15353\n"...)
		for _, entry := range config.Records {
			content = fmt.Appendf(content, "local=/%s/\n", entry.Name)
		}
	} else if config.Primary != "" {
		content = fmt.Appendf(content, "no-resolv\nstrict-order\nfast-dns-retry=500,4000\nserver=%s\n", config.Primary)
		if config.Backup != "" {
			content = fmt.Appendf(content, "server=%s\n", config.Backup)
		}
	} else if len(forwarders) == 0 {
		// Retry a lost datagram for single-shot clients using system DNS.
		// dnsmasq 2.91 checks the cutoff in whole seconds. Allow a retry
		// across a second boundary, then stop before the next one at 2250 ms.
		content = append(content, "fast-dns-retry=750,2000\n"...)
	}
	for _, entry := range config.Records {
		content = fmt.Appendf(content, "host-record=%s,%s\n", entry.Name, entry.Address)
	}
	return append(content, forwarders...)
}

const wanForwarderMarker = "\n# router-wan-dhcp-upstream\n"

func renderWANForwarders(input wanProfileInput, lanDNS LANDNSConfig) []byte {
	if lanDNS.Primary != "" || input.foreign {
		return nil
	}
	var device string
	var servers []string
	switch {
	case input.protocol == "pppoe" && input.routedIPv6:
		device, servers = roles.WANPPP, input.peerDNS
	case input.protocol == "dhcp" && (input.provider != nil && input.provider.DNSMode != "" || input.vlan != nil && input.routedIPv6):
		source := "DHCPv4"
		if input.provider != nil && input.provider.DNSMode == "manual" {
			source = "static"
		}
		device, servers = input.transportDevice(), wanDNSAddresses(input.dhcpStatus(), source)
	default:
		return nil
	}
	// No fallback to the host resolver while waiting for the peer.
	content := []byte(wanForwarderMarker + "no-resolv\n")
	for _, address := range servers {
		if ip, err := netip.ParseAddr(address); err == nil && isUsableIPv4(ip) {
			content = fmt.Appendf(content, "server=%s@%s\n", ip, device)
		}
	}
	return content
}

// Backup selection already contains the path-bound resolver. Do not
// depend on networkctl for the failed primary when restarting dnsmasq.
func (m *StaticWANManager) clientDNSInput(ctx context.Context) (wanProfileInput, error) {
	routing, err := m.readRouting()
	if err != nil || routing.Backup != nil {
		return wanProfileInput{}, nil
	}
	return m.readWANProfileInput(ctx)
}

func (m *StaticWANManager) clientForwarders(input wanProfileInput, config LANDNSConfig) []byte {
	routing, err := m.readRouting()
	if err != nil {
		return []byte(wanForwarderMarker + "no-resolv\n")
	}
	if routing.Backup != nil {
		return m.backupForwarders(*routing.Backup)
	}
	return renderWANForwarders(input, config)
}

func (m *StaticWANManager) syncWANForwarders(ctx context.Context) error {
	current, exists, _, err := readStaticWANFile(filepath.Join(filepath.Dir(m.statePath), "lan-dnsmasq.conf"))
	if err != nil || !exists {
		return err
	}
	_, tail, hasPolicy := bytes.Cut(current, []byte(wanForwarderMarker))
	if !hasPolicy && !m.wanDNSConfigured() {
		return nil
	}
	lan, err := ManagedLAN(m.lanPath())
	if err != nil || lan == nil {
		return err
	}
	config, err := m.readLANDNS()
	if err != nil {
		return err
	}
	input, err := m.clientDNSInput(ctx)
	if err != nil {
		return err
	}
	desired := m.clientForwarders(input, config)
	if !hasPolicy && desired == nil || hasPolicy && bytes.Equal(append([]byte(wanForwarderMarker), tail...), desired) {
		return nil
	}
	return m.syncLAN(ctx, lan, false)
}

func (m *StaticWANManager) wanDNSConfigured() bool {
	if c, err := m.readRouting(); err == nil && c.Backup != nil {
		return true
	}
	if state, err := m.readIPv6Runtime(); err == nil && state != nil && state.device() != roles.Active().WAN {
		return true
	}
	if content, err := readWANProfileFile(m.configPath); err == nil {
		if provider, _ := importProviderBase(content, roles.Active().WAN); provider != nil && provider.DNSMode != "" {
			return true
		}
	}
	if content, err := readWANProfileFile(wanLinePath(m.configPath)); err == nil {
		if line, err := decodeWANLine(content); err == nil && line.Provider != nil && line.Provider.DNSMode != "" {
			return true
		}
	}
	return false
}

func (m *StaticWANManager) wanForwardersReady(ctx context.Context, input wanProfileInput) bool {
	lan, err := ManagedLAN(m.lanPath())
	if err != nil || lan == nil {
		return err == nil
	}
	config, err := m.readLANDNS()
	if err != nil {
		return false
	}
	desired := m.clientForwarders(input, config)
	current, exists, _, err := readStaticWANFile(filepath.Join(filepath.Dir(m.statePath), "lan-dnsmasq.conf"))
	if desired == nil {
		return err == nil && (!exists || !bytes.Contains(current, []byte(wanForwarderMarker)))
	}
	if err != nil || !exists || !bytes.HasSuffix(current, desired) || input.routedIPv6 && !bytes.Contains(desired, []byte("\nserver=")) {
		return false
	}
	state, err := m.run(ctx, "/usr/bin/systemctl", "--system", "is-active", lanDNSUnit)
	return err == nil && strings.TrimSpace(state) == "active"
}

func dnsRevision(c LANDNSConfig) string {
	data, _ := json.Marshal(c)
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

const resolverUnit = "debian-router-resolver.service"

func (m *StaticWANManager) syncResolver(ctx context.Context, config LANDNSConfig) error {
	load, err := m.run(ctx, "/usr/bin/systemctl", "--system", "show", "--property=LoadState", "--value", resolverUnit)
	if err != nil {
		return err
	}
	if strings.TrimSpace(load) == "loaded" {
		if _, err := m.run(ctx, "/usr/bin/systemctl", "--system", "stop", resolverUnit); err != nil {
			return err
		}
		if err := m.waitLANUnitCollected(ctx, resolverUnit); err != nil {
			return err
		}
	}
	if config.Resolver == nil {
		return nil
	}
	_, err = m.run(ctx, "/usr/bin/systemd-run", "--system", "--quiet", "--collect", "--unit="+resolverUnit,
		"--property=PartOf="+lanDNSUnit, "--property=Type=notify", "--property=NotifyAccess=main", "--property=DynamicUser=yes",
		"--property=ProtectSystem=strict", "--property=ProtectHome=yes", "--property=PrivateTmp=yes",
		"--property=NoNewPrivileges=yes", "--property=CapabilityBoundingSet=", "--property=Restart=on-failure",
		"--property=TimeoutStartSec=5s", "--property=MemoryMax=128M", "--property=TasksMax=64",
		"--property=LoadCredential=settings:"+m.dnsSettingsPath(), "--", m.executable, "resolver-worker")
	return err
}
