package desiredstate

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const (
	wanProfile   = "etc/systemd/network/10-wan.network"
	lanProfile   = "etc/systemd/network/20-lan.network"
	pppoeOptions = "var/lib/debian-router-agent/pppoe-active/options"
	proxySource  = "var/lib/debian-router-b5-2840/proxy-subscription.json"
	maxProfile   = 16 << 10
)

// ProxySource is the logical legacy location, independent of the ZIP namespace.
const ProxySource = proxySource

type Conflict struct {
	Object string `json:"object"`
	Reason string `json:"reason"`
}

type ImportReport struct {
	Document  Document   `json:"document"`
	Conflicts []Conflict `json:"conflicts"`
}

// InspectLegacy reads a finite set of sources from an offline copy. A match
// describes the known file format. It cannot prove which profile networkd chose.
func InspectLegacy(path string) (ImportReport, error) {
	root, err := os.OpenRoot(path)
	if err != nil {
		return ImportReport{}, err
	}
	defer root.Close()
	return inspectRoot(root), nil
}

type profileSource struct {
	read                       func(string) ([]byte, error)
	wanOverride, lanOverride   bool
	pppoe, proxy, proxyInvalid bool
}

func inspectRoot(root *os.Root) ImportReport {
	return inspectProfiles(profileSource{
		read:         func(name string) ([]byte, error) { return readProfile(root, name) },
		wanOverride:  hasOverride(root, "10-wan.network.d") || exists(root, "etc/systemd/network/09-router-wan.network"),
		lanOverride:  hasOverride(root, "20-lan.network.d"),
		pppoe:        regular(root, pppoeOptions),
		proxy:        regular(root, proxySource),
		proxyInvalid: exists(root, proxySource),
	})
}

// InspectVerified uses only the logical files returned by archive validation.
// Presence, not the contents of either secret, is enough for the draft.
func InspectVerified(files map[string][]byte) ImportReport {
	has := func(name string) bool { _, ok := files[name]; return ok }
	read := func(name string) ([]byte, error) {
		data, found := files[name]
		if !found {
			return nil, fs.ErrNotExist
		}
		if len(data) > maxProfile {
			return nil, errors.New("profile is too large")
		}
		return data, nil
	}
	report := inspectProfiles(profileSource{
		read:        read,
		wanOverride: has(wanProfile+".d") || has(wanProfile+".d/50-router-ipv6.conf") || has("etc/systemd/network/09-router-wan.network"),
		lanOverride: has(lanProfile+".d") || has(lanProfile+".d/50-router-ipv6.conf"),
		pppoe:       has(pppoeOptions) || has("reference/pppoe.json"),
		proxy:       has(proxySource) || has("reference/subscription.json"),
	})
	if raw, ok := files["reference/roles.json"]; ok {
		var original roles.Resolver
		if json.Unmarshal(raw, &original) != nil || original != roles.Active() {
			report.Conflicts = append(report.Conflicts, Conflict{Object: "roles", Reason: "source_roles_incompatible"})
			report.Document.WAN = Empty().WAN
			report.Document.LAN = nil
		}
	}
	return report
}

func inspectProfiles(source profileSource) ImportReport {
	report := ImportReport{Document: Empty(), Conflicts: []Conflict{}}
	conflict := func(object, reason string) {
		report.Conflicts = append(report.Conflicts, Conflict{Object: object, Reason: reason})
	}

	wan, err := source.read(wanProfile)
	switch {
	case source.wanOverride:
		conflict("wan", "additional_networkd_profile")
	case errors.Is(err, fs.ErrNotExist):
		conflict("wan", "missing_profile")
	case err != nil:
		conflict("wan", "unreadable_profile")
	case string(wan) == "[Match]\nName="+roles.Active().WAN+"\n\n[Network]\nDHCP=ipv4\n":
		report.Document.WAN.Mode = WANDHCP
	case string(wan) == "[Match]\nName="+roles.Active().WAN+"\n\n[Network]\nDHCP=no\nIPv6AcceptRA=no\nLinkLocalAddressing=no\n" && source.pppoe:
		report.Document.WAN = WAN{Mode: WANPPPoE, Credentials: PPPoECredentials}
	default:
		if config := legacyStatic(wan); config != nil {
			report.Document.WAN = WAN{Mode: WANStatic, Static: config}
		} else {
			conflict("wan", "unrecognized_profile")
		}
	}

	lan, err := source.read(lanProfile)
	switch {
	case source.lanOverride:
		conflict("lan", "additional_networkd_profile")
	case errors.Is(err, fs.ErrNotExist):
		conflict("lan", "missing_profile")
	case err != nil:
		conflict("lan", "unreadable_profile")
	default:
		config, err := network.ParseManagedLAN(lan)
		if err != nil || config == nil {
			conflict("lan", "unrecognized_profile")
		} else {
			report.Document.LAN = &LAN{Settings: *config, Uplink: "wan"}
		}
	}
	if source.proxy {
		report.Document.Proxy = ProxySubscription
	} else if source.proxyInvalid {
		conflict("proxy", "unreadable_secret_reference")
	}
	return report
}

func legacyStatic(data []byte) *network.StaticWANConfig {
	var config network.StaticWANConfig
	for line := range strings.SplitSeq(string(data), "\n") {
		key, value, _ := strings.Cut(line, "=")
		switch key {
		case "Address":
			config.Address = value
		case "Gateway":
			config.Gateway = value
		case "DNS":
			config.DNS = append(config.DNS, value)
		}
	}
	canonical, err := network.RenderStaticWAN(config)
	if err != nil || !bytes.Equal(canonical, data) {
		return nil
	}
	return &config
}

func hasOverride(root *os.Root, name string) bool {
	for _, directory := range []string{"etc", "run", "usr/local/lib", "usr/lib"} {
		if exists(root, directory+"/systemd/network/"+name) {
			return true
		}
	}
	return false
}

func exists(root *os.Root, path string) bool {
	_, err := root.Lstat(path)
	return !errors.Is(err, fs.ErrNotExist)
}

func regular(root *os.Root, path string) bool {
	info, err := root.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}

func readProfile(root *os.Root, path string) ([]byte, error) {
	info, err := root.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("profile is not a regular file")
	}
	file, err := root.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if opened, err := file.Stat(); err != nil || !os.SameFile(info, opened) {
		return nil, errors.New("profile changed")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxProfile+1))
	if len(data) > maxProfile {
		return nil, errors.New("profile is too large")
	}
	return data, err
}
