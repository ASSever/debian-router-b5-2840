package monitor

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
)

const DefaultConfigPath = "/etc/debian-router-b5-2840/monitor.json"
const RestoreHold = DefaultConfigPath + ".restore-pending"

type Config struct {
	managed         bool
	IntervalSeconds int      `json:"interval_seconds"`
	TimeoutSeconds  int      `json:"timeout_seconds"`
	DNSServer       string   `json:"dns_server"`
	Targets         []Target `json:"targets"`
}

type Target struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	Kind    string `json:"kind"`
	Path    string `json:"path"`
	TLSName string `json:"tls_name,omitempty"`
	Query   string `json:"query,omitempty"`
	host    string
	port    string
}

var targetName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
var dnsLabel = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func LoadConfig(path string) (Config, error) {
	// Restart=on-failure retries after the agent resolves the durable decision.
	if path == DefaultConfigPath {
		if _, err := os.Lstat(RestoreHold); !errors.Is(err, os.ErrNotExist) {
			return Config{}, errors.New("monitor restore pending")
		}
	}
	cfg := Config{IntervalSeconds: 60, TimeoutSeconds: 5}
	err := readConfig(path, &cfg)
	if errors.Is(err, os.ErrNotExist) && path == DefaultConfigPath {
		return ConfiguredProbes(nil)
	} else if err != nil {
		return Config{}, err
	}
	if err := cfg.validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func readConfig(path string, cfg *Config) error {
	const maxSize = 64 * 1024
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	body, err := io.ReadAll(io.LimitReader(file, maxSize+1))
	if err != nil {
		return err
	}
	if len(body) > maxSize {
		return errors.New("monitor configuration exceeds 64 KiB")
	}
	return decodeMonitor(body, cfg)
}

// ValidateBackup checks the same strict schema as the service without staging a file.
func ValidateBackup(data []byte) error {
	if len(data) == 0 {
		return errors.New("empty monitor snapshot")
	}
	_, err := ConfiguredProbes(data)
	return err
}

// ConfiguredProbes expands the same defaults as LoadConfig without opening
// a file or resolving a name. nil denotes the absence of a custom file.
func ConfiguredProbes(data []byte) (Config, error) {
	cfg := Config{IntervalSeconds: 60, TimeoutSeconds: 5}
	if data == nil {
		cfg.Targets = []Target{
			{Name: "internet", Path: "wan", Address: "github.com:443"},
			{Name: "sing-box-listener", Path: "local", Address: "127.0.0.1:11080"},
		}
	} else if len(data) > 64<<10 || decodeMonitor(data, &cfg) != nil {
		return Config{}, errors.New("invalid monitor snapshot")
	}
	if err := cfg.validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}
func decodeMonitor(body []byte, cfg *Config) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(cfg); err != nil {
		return errors.New("invalid monitor configuration JSON")
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("monitor configuration must contain one JSON object")
	}
	return nil
}

func (c *Config) validate() error {
	if c.IntervalSeconds < 1 || c.IntervalSeconds > 3600 || c.TimeoutSeconds < 1 || c.TimeoutSeconds > 30 {
		return errors.New("monitor interval must be 1–3600 seconds and timeout 1–30 seconds")
	}
	if c.DNSServer != "" {
		server, err := netip.ParseAddrPort(c.DNSServer)
		if err != nil || server.Port() == 0 || server.Addr().Zone() != "" {
			return errors.New("dns_server must be an IP address with a nonzero port")
		}
	}
	if len(c.Targets) < 1 || len(c.Targets) > 16 {
		return errors.New("monitor configuration needs 1–16 targets")
	}
	seen := make(map[string]bool, len(c.Targets))
	for i := range c.Targets {
		target := &c.Targets[i]
		if !targetName.MatchString(target.Name) || seen[target.Name] {
			return fmt.Errorf("target %d needs a unique name using letters, digits, hyphens or underscores", i+1)
		}
		seen[target.Name] = true
		if target.Path == "" {
			target.Path = "system"
		} // Unlabelled legacy probes follow the host route only.
		switch target.Path {
		case "wan", "wan-vlan", "pppoe", "lan", "local", "system":
		default:
			return errors.New("invalid monitor path")
		}
		if target.Kind == "" {
			target.Kind = "tcp"
		}
		if target.Kind != "https" && target.TLSName != "" || target.Kind != "dns" && target.Query != "" {
			return errors.New("unexpected probe parameters")
		}
		switch target.Kind {
		case "icmp":
			if !validHost(target.Address) {
				return errors.New("invalid echo destination")
			}
			target.host = target.Address
			continue
		case "dns":
			if _, err := netip.ParseAddrPort(target.Address); err != nil || !validHost(target.Query) || net.ParseIP(target.Query) != nil {
				return errors.New("DNS needs server IP:port and query name")
			}
		case "tcp", "https":
		default:
			return errors.New("unsupported monitor probe")
		}
		host, port, err := net.SplitHostPort(target.Address)
		if target.Kind == "https" {
			if target.TLSName == "" {
				target.TLSName = strings.TrimSuffix(host, ".")
			}
			if !validHost(target.TLSName) {
				return errors.New("invalid TLS identity")
			}
		}
		number, portErr := strconv.ParseUint(port, 10, 16)
		if err != nil || portErr != nil || number == 0 || !validHost(host) {
			return fmt.Errorf("target %d needs a DNS name or IP address with a nonzero port", i+1)
		}
		target.host = host
		target.port = strconv.FormatUint(number, 10)
	}
	return nil
}

func validHost(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Zone() == "" && !addr.IsUnspecified() && !addr.IsMulticast()
	}
	host = strings.TrimSuffix(host, ".")
	if len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}
