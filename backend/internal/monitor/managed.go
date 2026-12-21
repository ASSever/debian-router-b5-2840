package monitor

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

type Change struct {
	Revision string `json:"revision"`
	Config   Config `json:"config"`
}

func (c *Change) Validate() error {
	if len(c.Revision) != 64 || strings.Trim(c.Revision, "0123456789abcdef") != "" {
		return errors.New("invalid_revision")
	}
	return c.Config.validateManaged()
}

// Managed configurations cannot introduce another resolver, arbitrary local
// services or ports. Apply the same address checks after DNS, for every dial.
func (cfg *Config) validateManaged() error {
	if err := cfg.validate(); err != nil {
		return err
	}
	if cfg.DNSServer != "" || cfg.IntervalSeconds < 5 {
		return errors.New("invalid_monitor_interval_or_dns")
	}
	for _, t := range cfg.Targets {
		switch t.Path {
		case "local":
			if t.Kind != "tcp" || t.Address != "127.0.0.1:11080" {
				return errors.New("invalid_local_probe")
			}
			continue
		case "lan":
			if t.Kind != "icmp" {
				return errors.New("invalid_lan_probe")
			}
		case "wan", "wan-vlan", "pppoe":
		default:
			return errors.New("invalid_managed_path")
		}
		if t.Kind == "dns" && t.port != "53" || (t.Kind == "https" || t.Kind == "tcp") && t.port != "443" && t.port != "80" && t.port != "853" && t.port != "8443" {
			return errors.New("invalid_probe_port")
		}
		if a, err := netip.ParseAddr(t.host); err == nil {
			if !allowedAddress(t, a.Unmap()) {
				return errors.New("invalid_probe_address")
			}
		} else if t.Path == "lan" || !strings.Contains(strings.TrimSuffix(t.host, "."), ".") {
			return errors.New("invalid_probe_name")
		}
	}
	cfg.managed = true
	return nil
}

var excluded = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("2001::/32"),
}

func allowedAddress(t Target, ip netip.Addr) bool {
	if t.Path == "local" {
		return ip.String() == "127.0.0.1"
	}
	if t.Path == "lan" {
		return ip.IsPrivate()
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is6() && ip.As16()[0]&0xe0 != 0x20 {
		return false
	}
	for _, prefix := range excluded {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

func (s *Scheduler) Manage(configPath, dir string) error {
	if configPath != DefaultConfigPath {
		return nil
	}
	if _, err := os.Stat(configPath); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	s.file = filepath.Join(dir, "ui.json")
	active := s.cfg
	var stored Config
	if err := readConfig(s.file, &stored); err == nil {
		if err = stored.validateManaged(); err != nil {
			return err
		}
		active = stored
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	s.current.Store(&active)
	return nil
}

func (s *Scheduler) save(c Change) string {
	current := s.current.Load()
	if current == nil {
		return "external_config"
	}
	if c.Validate() != nil {
		return "invalid_monitor"
	}
	if current.Revision() == c.Config.Revision() {
		return ""
	}
	if current.Revision() != c.Revision {
		return "revision_conflict"
	}
	f, err := os.CreateTemp(filepath.Dir(s.file), ".monitor-*")
	if err != nil {
		return "monitor_write_failed"
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(c.Config)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil || os.Rename(f.Name(), s.file) != nil {
		return "monitor_write_failed"
	}
	var actual Config
	if readConfig(s.file, &actual) != nil || actual.validateManaged() != nil || actual.Revision() != c.Config.Revision() {
		return "monitor_readback_failed"
	}
	s.current.Store(&actual)
	select {
	case s.Wake <- struct{}{}:
	default:
	}
	return ""
}
