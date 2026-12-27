// Package roles resolves the router's fixed interface assignments.
package roles

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sync"
)

const ConfigPath = "/etc/debian-router-roles.json"

const (
	LegacyWAN        = "enp1s0"
	LegacyLAN        = "enp2s0"
	legacyManagement = "wlp3s0"
	WANVLAN          = "router-wan-vlan"
	WANPPP           = "ppp0"
)

var (
	ErrMissingRole = errors.New("network role missing")
	namePattern    = regexp.MustCompile("^[a-zA-Z0-9_.-]{1,15}$")
	runtime        = sync.OnceValues(loadRuntime)
)

// Resolver is a value snapshot. Its source is fixed for the lifetime of a process.
type Resolver struct {
	WAN        string `json:"wan"`
	LAN        string `json:"lan"`
	Management string `json:"management"`
}

func LegacyB5() Resolver {
	return Resolver{WAN: LegacyWAN, LAN: LegacyLAN, Management: legacyManagement}
}

func ValidInterfaceName(name string) bool { return namePattern.MatchString(name) }

func (r Resolver) Resolve(role string) (string, error) {
	var name string
	switch role {
	case "wan":
		name = r.WAN
	case "lan":
		name = r.LAN
	case "management":
		name = r.Management
	}
	if name == "" {
		return "", fmt.Errorf("%w: %s", ErrMissingRole, role)
	}
	return name, nil
}

// EffectiveWAN maps the configured WAN mode to the actual network device.
func (r Resolver) EffectiveWAN(mode string) (string, error) {
	wan, err := r.Resolve("wan")
	if err != nil {
		return "", err
	}
	switch mode {
	case "physical":
		return wan, nil
	case "vlan":
		return WANVLAN, nil
	case "pppoe":
		return WANPPP, nil
	default:
		return "", fmt.Errorf("unsupported WAN device mode %q", mode)
	}
}

func (r Resolver) IsWAN(device string) bool {
	return r.WAN != "" && (device == r.WAN || device == WANVLAN || device == WANPPP)
}

// Load imports the legacy B5 profile only when no explicit assignment is present.
// A malformed or incomplete explicit configuration never falls back to the legacy profile.
func Load(path string) (Resolver, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return LegacyB5(), nil
	}
	if err != nil {
		return Resolver{}, fmt.Errorf("read network roles: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() > 1024 || info.Mode().Perm()&0o022 != 0 || !trustedOwner(info) {
		return Resolver{}, errors.New("network roles must be a small root-owned regular file writable only by root")
	}
	file, err := os.Open(path)
	if err != nil {
		return Resolver{}, fmt.Errorf("open network roles: %w", err)
	}
	defer file.Close()
	return decode(file)
}

// ParseSnapshot validates the role mapping without consulting the destination.
func ParseSnapshot(data []byte) (Resolver, error) {
	if len(data) > 1024 {
		return Resolver{}, ErrMissingRole
	}
	return decode(bytes.NewReader(data))
}

func decode(source io.Reader) (Resolver, error) {
	decoder := json.NewDecoder(io.LimitReader(source, 1025))
	decoder.DisallowUnknownFields()
	result := Resolver{}
	if err := decoder.Decode(&result); err != nil {
		return Resolver{}, fmt.Errorf("decode network roles: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return Resolver{}, errors.New("network roles must contain one JSON object")
	}
	seen := map[string]bool{"lo": true, ".": true, "..": true, WANVLAN: true, WANPPP: true}
	for _, role := range []string{"wan", "lan", "management"} {
		name, err := result.Resolve(role)
		if err != nil {
			return Resolver{}, err
		}
		if !ValidInterfaceName(name) || seen[name] {
			return Resolver{}, fmt.Errorf("invalid or duplicate device for network role %s", role)
		}
		seen[name] = true
	}
	return result, nil
}

func loadRuntime() (Resolver, error) {
	executable, err := os.Executable()
	if err != nil {
		return Resolver{}, err
	}
	if snapshot := InstalledSnapshot(executable); snapshot != "" {
		if _, err := os.Lstat(snapshot); err != nil {
			return Resolver{}, fmt.Errorf("installed network role snapshot unavailable: %w", err)
		}
		return Load(snapshot)
	}
	return Load(ConfigPath)
}

// InstalledSnapshot locates the role assignment beside an installed executable.
func InstalledSnapshot(executable string) string {
	directory := filepath.Dir(executable)
	if filepath.Dir(directory) == "/opt/debian-router-b5-2840/releases" {
		return filepath.Join(directory, "roles.json")
	}
	return ""
}

// Runtime loads the assignment once per process. Installed release files pin
// the same roles for the API, agent, and any independent rollback workers.
func Runtime() (Resolver, error) { return runtime() }

// Active is used by consumers after startup has validated Runtime.
func Active() Resolver {
	result, err := Runtime()
	if err != nil {
		panic(err)
	}
	return result
}
