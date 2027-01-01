package network

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const (
	ProfileDirectory = "etc/systemd/network/"
	wanBase          = "10-wan.network"
	lanBase          = "20-lan.network"
	pppProfile       = "09-router-ppp.network"
	ipv6Suffix       = ".d/50-router-ipv6.conf"
	hostsFile        = "20-router-dhcp.hosts"
)

var (
	errProfileSet = errors.New("inconsistent or unmanaged network profiles")
	lanChild      = regexp.MustCompile(`^19-router-lan(\.([1-9][0-9]{0,3})\.(network|netdev)|-bridge\.netdev|-member-[A-Za-z0-9_.-]{1,15}\.network)$`)
)

// ProfileName is a lexical bound only. ValidateProfileSet requires exact
// membership and content before any of these names may enter an archive.
func ProfileName(name string) bool {
	base, drop := strings.CutSuffix(name, ipv6Suffix)
	if drop && (!strings.HasSuffix(base, ".network") || strings.Contains(base, "-member-")) {
		return false
	}
	switch base {
	case wanBase, lanBase, wanLineFile, wanVLANFiles + ".network", wanVLANFiles + ".netdev", pppProfile, hostsFile:
		return true
	}
	return lanChild.MatchString(base)
}

// PPPoEReference is a comparison record only. Neither credential is a
// placeholder accepted by the PPP daemon or a request to read a given path.
type PPPoEReference struct {
	Carrier     string `json:"carrier"`
	MTU         int    `json:"mtu,omitempty"`
	MRU         int    `json:"mru,omitempty"`
	Credentials string `json:"credentials_ref"`
}

func ReadPPPoEReference(options []byte, wan string) (PPPoEReference, error) {
	c, err := parsePPPoEFor(options, wan)
	if err != nil {
		return PPPoEReference{}, errProfileSet
	}
	return PPPoEReference{c.carrier, c.MTU, c.MRU, "pppoe-credentials"}, nil
}

// RecoverPPPoE only returns the parsed owner model. A carrier from another
// machine is not an instruction to select that port here.
func RecoverPPPoE(options []byte, wan string) (PPPoEConfig, error) {
	cfg, err := parsePPPoEFor(options, wan)
	if err != nil {
		return PPPoEConfig{}, errProfileSet
	}
	cfg.carrier = ""
	return cfg, nil
}

// ValidateProfileSet uses source role names and never changes the active
// resolver. Live reads also check the machine-derived bridge address.
func ValidateProfileSet(files map[string][]byte, live bool) error {
	names := roles.LegacyB5()
	if data, ok := files["reference/roles.json"]; ok {
		var err error
		names, err = roles.ParseSnapshot(data)
		if err != nil {
			return errProfileSet
		}
	}
	if live && names != roles.Active() {
		return errProfileSet
	}
	have := map[string][]byte{}
	for path, data := range files {
		if name, ok := strings.CutPrefix(path, ProfileDirectory); ok {
			if !ProfileName(name) || len(data) > 64<<10 {
				return errProfileSet
			}
			have[name] = data
		}
	}
	want := map[string][]byte{}
	options, ppp := files["var/lib/debian-router-agent/pppoe-active/options"]
	reference, linked := files["reference/pppoe.json"]
	if linked && (live || ppp) {
		return errProfileSet
	}
	uplink, device, err := backupWAN(have, want, names, ppp || linked)
	if err != nil {
		return err
	}
	if ppp {
		cfg, err := parsePPPoEFor(options, names.WAN)
		if err != nil || cfg.carrier != device {
			return errProfileSet
		}
	}
	if linked {
		var ref PPPoEReference
		if json.Unmarshal(reference, &ref) != nil || ref.Credentials != "pppoe-credentials" || ref.Carrier != device || !validPPPoESize(ref.MTU, 1492) || !validPPPoESize(ref.MRU, 1492) {
			return errProfileSet
		}
		raw, err := json.Marshal(ref)
		if err != nil || !bytes.Equal(raw, reference) {
			return errProfileSet
		}
		ppp = true
	}
	lan, err := backupLAN(have, want, names, live)
	if err != nil {
		return err
	}
	var routing RoutingConfig
	if raw, ok := files["var/lib/debian-router-agent/routing.json"]; ok && json.Unmarshal(raw, &routing) != nil {
		return errProfileSet
	}
	if routing.IPv6 != nil || routing.IPv6Auto {
		if lan == nil || uplink == "" || routing.IPv6 != nil && routing.IPv6Auto {
			return errProfileSet
		}
		if ppp {
			uplink, device = pppProfile, roles.WANPPP
			want[pppProfile] = []byte(pppBase)
		}
		if routing.IPv6Auto {
			want[uplink+ipv6Suffix] = renderAutoWANProfile(want[uplink])
			if err := backupSegments(have, want, lan, device); err != nil {
				return err
			}
		} else {
			normalized, err := normalizeRouting(*lan, RoutingConfig{IPv6: routing.IPv6})
			if err != nil || normalized.IPv6 == nil {
				return errProfileSet
			}
			want[uplink+ipv6Suffix] = renderWANIPv6(*normalized.IPv6)
			want[lanBase+ipv6Suffix] = renderLANIPv6(*normalized.IPv6)
		}
	}
	if len(want) != len(have) {
		return errProfileSet
	}
	for name, expected := range want {
		if data, ok := have[name]; !ok || !bytes.Equal(data, expected) {
			return errProfileSet
		}
	}
	return nil
}

func baseDHCPVariant(raw []byte, device string) bool {
	full := string(renderBaseDHCP(device))
	short := "[Match]\nName=" + device + "\n\n[Network]\nDHCP=ipv4\n"
	for _, profile := range []string{full, short} {
		if string(raw) == profile || string(raw) == strings.Replace(profile, "\n\n[Network]", "\n[Network]", 1) {
			return true
		}
	}
	return false
}

// CheckSelectedProfiles refuses snapshots when networkd has selected other
// files (including aliases, matching catch-all files or foreign drop-ins).
func CheckSelectedProfiles(ctx context.Context, files map[string][]byte) error {
	return checkProfileSelection(ctx, files, readWANNetwork)
}

func checkProfileSelection(ctx context.Context, files map[string][]byte, read func(context.Context, string) (networkctlStatus, error)) error {
	names := roles.Active()
	links := map[string]string{}
	for path, data := range files {
		base, ok := strings.CutPrefix(path, ProfileDirectory)
		if !ok || !strings.HasSuffix(base, ".network") {
			continue
		}
		if base == wanBase {
			if _, ok := files[ProfileDirectory+wanLineFile]; ok {
				continue
			}
		}
		if base == pppProfile {
			if _, err := net.InterfaceByName(roles.WANPPP); err != nil {
				continue
			}
		}
		_, tail, ok := strings.Cut(string(data), "[Match]\nName=")
		name, _, _ := strings.Cut(tail, "\n")
		if !ok || !roles.ValidInterfaceName(name) || strings.HasPrefix(name, "-") || links[name] != "" {
			return errProfileSet
		}
		links[name] = path
	}
	if links[names.LAN] == "" || links[names.WAN] == "" {
		return errProfileSet
	}
	for device, path := range links {
		link, err := read(ctx, device)
		var drops []string
		if _, ok := files[path+ipv6Suffix]; ok {
			drops = append(drops, "/"+path+ipv6Suffix)
		}
		if err != nil || link.NetworkFile != "/"+path || !slices.Equal(link.NetworkFileDropins, drops) {
			return errProfileSet
		}
	}
	return nil
}

func backupWAN(have, want map[string][]byte, names roles.Resolver, ppp bool) (string, string, error) {
	active, device := "", names.WAN
	mode := ""
	if base, ok := have[wanBase]; ok {
		if provider, found := importProviderBase(base, device); found {
			if provider != nil {
				mode = "dhcp"
			}
		} else if bytes.Equal(base, renderPPPoEPhysicalProfile(device)) {
			mode = "pppoe"
		} else {
			var config StaticWANConfig
			mode, config = importBaseWANProfile(base, device)
			if mode == "static" && !bytes.Equal(base, renderStaticFor(config, device)) {
				return "", "", errProfileSet
			}
			if mode == "dhcp" && !baseDHCPVariant(base, device) {
				return "", "", errProfileSet
			}
		}
		if mode == "" {
			return "", "", errProfileSet
		}
		want[wanBase] = base
		active = wanBase
	}
	if parent, ok := have[wanLineFile]; ok {
		line, err := decodeWANLine(parent)
		if err != nil || active == "" {
			return "", "", errProfileSet
		}
		mode = line.mode()
		a, b, c := renderWANLineFor(line, device)
		want[wanLineFile] = a
		active = wanLineFile
		if b != nil {
			active, device = wanVLANFiles+".network", roles.WANVLAN
			want[active], want[wanVLANFiles+".netdev"] = b, c
		}
	}
	if (mode == "pppoe") != ppp {
		return "", "", errProfileSet
	}
	return active, device, nil
}

func backupLAN(have, want map[string][]byte, names roles.Resolver, live bool) (*LANConfig, error) {
	data, ok := have[lanBase]
	if !ok {
		return nil, nil
	}
	lan, err := parseLANFor(data, names)
	if err != nil || lan == nil {
		return nil, errProfileSet
	}
	want[lanBase] = data
	if raw, ok := have[hostsFile]; ok {
		_, entries, err := parseReservationFile(raw)
		if err != nil {
			return nil, errProfileSet
		}
		seen := map[string]bool{}
		for _, entry := range entries {
			if !validReservationAddress(*lan, entry.Address) || seen[entry.MAC] || seen[entry.Address] {
				return nil, errProfileSet
			}
			seen[entry.MAC], seen[entry.Address] = true, true
		}
		want[hostsFile] = raw
	}
	if lan.Bridge == nil {
		return lan, nil
	}
	var mac net.HardwareAddr
	if live {
		mac = bridgeMAC()
	} else {
		// machine-id is deliberately absent. Accept only the generator's
		// locally administered form, then match the complete netdev below.
		_, tail, _ := strings.Cut(string(have["19-router-lan-bridge.netdev"]), "\nMACAddress=")
		addr, _, _ := strings.Cut(tail, "\n")
		mac, err = net.ParseMAC(addr)
		if err != nil || len(mac) != 6 || mac[0] != 2 {
			return nil, errProfileSet
		}
	}
	for name, content := range bridgeFilesFor(lan.Bridge, mac) {
		if !matchesBridgeFile(name, have[name], content) {
			return nil, errProfileSet
		}
		want[name] = have[name]
	}
	return lan, nil
}

// Reproduce the emitted RA profiles, including short-lived withdrawals.
// Only values represented in the generated file are needed, never the
// source runtime state, timers, lease database or machine-id.
func backupSegments(have, want map[string][]byte, lan *LANConfig, device string) error {
	segments := map[string]int{lanBase: 0}
	for _, s := range vlanSegments(lan.Bridge) {
		segments["19-"+vlanDevice(s.VID)+".network"] = s.VID
	}
	used := map[int]bool{}
	for name, vid := range segments {
		path := name + ipv6Suffix
		raw := string(have[path])
		state := ipv6Runtime{WAN: device, DefaultRoute: strings.Contains(raw, "\nRouterLifetimeSec=180\n")}
		seg := ipv6Segment{VID: vid}
		if strings.Contains(raw, "\nDHCPPrefixDelegation=yes\n") {
			// Only the presence of a delegation is reflected in the file.
			if vid != 0 || state.DefaultRoute {
				seg.Prefix = "present"
			}
			_, tail, _ := strings.Cut(raw, "\nSubnetId=")
			id, _, _ := strings.Cut(tail, "\n")
			n, err := strconv.Atoi(id)
			if err != nil || n < 0 || n > 8 || (n == 0) != (vid == 0) || used[n] {
				return errProfileSet
			}
			used[n] = true
			seg.ID = n
		}
		for _, part := range strings.Split(raw, "\n[IPv6Prefix]\nPrefix=")[1:] {
			prefix, body, _ := strings.Cut(part, "\n")
			if prefix == "" || segmentPrefix(prefix, 0) != prefix {
				return errProfileSet
			}
			if strings.HasPrefix(body, "PreferredLifetimeSec=300\n") {
				seg.Local = prefix
			} else if seg.Old == "" {
				seg.Old = prefix
			} else {
				seg.OldLocal = prefix
			}
		}
		want[path] = segmentProfile(&state, seg, false)
	}
	return nil
}
