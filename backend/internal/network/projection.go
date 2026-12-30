package network

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

// ConfirmedNetwork is agent evidence, never the editable document. Only
// configured values cross the socket. Neither leases nor PPP credentials do.
type ConfirmedNetwork struct {
	Roles        roles.Resolver     `json:"roles"`
	Revision     string             `json:"revision"`
	Generation   string             `json:"generation"`
	Mode         string             `json:"mode"`
	Static       *StaticWANConfig   `json:"static,omitempty"`
	Provider     *WANProviderConfig `json:"provider,omitempty"`
	Line         *WANLineConfig     `json:"line,omitempty"`
	PPP          *PPPoEReference    `json:"ppp,omitempty"`
	LAN          LANConfig          `json:"lan"`
	Reservations []DHCPReservation  `json:"reservations"`
	DNS          LANDNSConfig       `json:"dns"`
	Routing      RoutingConfig      `json:"routing"`
	Enabled      bool               `json:"enabled"`
	Zoned        bool               `json:"zoned"`
	IGD          *IGDPermissions    `json:"igd,omitempty"`
	Rules        FirewallRules      `json:"rules"`
	Observed     NetworkObservation `json:"observed"`
}

type NetworkObservation struct {
	LANAddress bool `json:"lan_address"`
	WANAddress bool `json:"wan_address"`
	DHCPDNS    bool `json:"dhcp_dns"`
	Forwarding bool `json:"forwarding"`
	Zones      bool `json:"zones"`
	Routing    bool `json:"routing"`
	Topology   bool `json:"topology"`
}

const stateDir = "var/lib/debian-router-agent/"

func (m *StaticWANManager) WithProjection(read func() error) error {
	return withInstalledNetworkLock(func() error {
		return withExistingLock(wanLockPath(m.statePath), func() error {
			if err := m.SystemMaintenanceReady(); err != nil {
				return err
			}
			if err := read(); err != nil {
				return err
			}
			return m.SystemMaintenanceReady()
		})
	})
}

// Trust only the files already checked against the generators and networkd.
// In particular a DHCP provider's current address and DNS leases have no
// representation in this path.
func configuredLinks(files map[string][]byte, names roles.Resolver) (ConfirmedNetwork, error) {
	var c ConfirmedNetwork
	c.Roles = names
	wan, hasWAN := files[ProfileDirectory+wanBase]
	lan, hasLAN := files[ProfileDirectory+lanBase]
	hosts, hasHosts := files[ProfileDirectory+hostsFile]
	if !hasWAN || !hasLAN || !hasHosts {
		return c, errProfileSet
	}
	config, err := parseLANFor(lan, names)
	if err != nil || config == nil {
		return c, errProfileSet
	}
	c.LAN = *config
	if _, c.Reservations, err = parseReservationFile(hosts); err != nil {
		return c, errProfileSet
	}
	if raw, ok := files[ProfileDirectory+wanLineFile]; ok {
		line, err := decodeWANLine(raw)
		if err != nil {
			return c, errProfileSet
		}
		c.Mode, c.Line, c.Static, c.Provider = line.mode(), &line.Config, line.Static, line.Provider
	} else if provider, marked := importProviderBase(wan, names.WAN); marked {
		c.Provider, c.Mode = provider, "dhcp"
	} else if bytes.Equal(wan, renderPPPoEPhysicalProfile(names.WAN)) {
		c.Mode = "pppoe"
	} else {
		mode, s := importBaseWANProfile(wan, names.WAN)
		c.Mode = mode
		if mode == "static" {
			c.Static = &s
		}
	}
	switch c.Mode {
	case "dhcp", "static":
	case "pppoe":
		var ref PPPoEReference
		if raw, ok := files["reference/pppoe.json"]; ok {
			// Only validated offline profile sets may contain this reference.
			err = json.Unmarshal(raw, &ref)
		} else {
			ref, err = ReadPPPoEReference(files[stateDir+"pppoe-active/options"], names.WAN)
		}
		if err != nil {
			return c, errProfileSet
		}
		c.PPP = &ref
	default:
		return c, errProfileSet
	}
	return c, nil
}

// ArchivedNetwork projects generated source files without consulting the
// target's leases, processes or active interface names.
func ArchivedNetwork(files map[string][]byte) (ConfirmedNetwork, error) {
	names, err := roles.ParseSnapshot(files["reference/roles.json"])
	if err != nil || ValidateProfileSet(files, false) != nil {
		return ConfirmedNetwork{}, errProfileSet
	}
	c, err := configuredLinks(files, names)
	if err != nil || c.owners(files) != nil {
		return ConfirmedNetwork{}, errProfileSet
	}
	return c, nil
}

// Optional stores have an explicit disabled/default state. Existing but
// unreadable, null or unrecognised data must never collapse to that state.
func ownerJSON(data []byte, target any, required ...string) error {
	var keys map[string]json.RawMessage
	if !jsontext.Value(data).IsValid() || json.Unmarshal(data, &keys) != nil || len(keys) == 0 {
		return errProfileSet
	}
	for _, k := range required {
		if keys[k] == nil || bytes.Equal(keys[k], []byte("null")) {
			return errProfileSet
		}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(target) != nil {
		return errProfileSet
	}
	return nil
}

func (c *ConfirmedNetwork) owners(files map[string][]byte) error {
	var err error
	c.IGD = nil
	if data, ok := files[stateDir+igdFile]; ok {
		var permissions IGDPermissions
		if ownerJSON(data, &permissions, "client_a", "client_b") != nil {
			return errProfileSet
		}
		c.IGD = &permissions
	}
	c.Rules = FirewallRules{}
	if data, ok := files[stateDir+"firewall.json"]; ok {
		var state firewallState
		if ownerJSON(data, &state) != nil || state.Boot == "" || state.Interfaces == nil || state.ZoneRevision < 0 || state.ZoneRevision > firewallZonesRevision {
			return errProfileSet
		}
		c.Enabled, c.Zoned = true, state.ZoneRevision == firewallZonesRevision
	}
	if data, ok := files[stateDir+"firewall-rules.json"]; ok {
		if ownerJSON(data, &c.Rules, "forwards", "allow", "block") != nil {
			return errProfileSet
		}
	}
	if c.Rules, err = normalizeFirewallRules(c.LAN, c.Rules); err != nil {
		return errProfileSet
	}
	if data, ok := files[stateDir+"routing.json"]; ok {
		if ownerJSON(data, &c.Routing, "routes") != nil {
			return errProfileSet
		}
	}
	for _, family := range []string{"-4", "-6"} {
		if raw, ok := files[stateDir+"installed-routes"+family+".json"]; ok {
			var installed []installedStatic
			if json.Unmarshal(raw, &installed) != nil {
				return errProfileSet
			}
			for _, route := range installed {
				if !slices.ContainsFunc(c.Routing.Routes, func(r StaticRoute) bool {
					r = r.defaults()
					return r.Metric == route.Key.Metric && r.Destination == route.Key.Destination && r.Gateway == route.Gateway
				}) {
					return errProfileSet
				}
			}
		}
	}
	if c.Routing, err = normalizeRouting(c.LAN, c.Routing); err != nil {
		return errProfileSet
	}
	if data, ok := files[stateDir+"lan-dns-settings.json"]; ok {
		if ownerJSON(data, &c.DNS, "primary", "backup", "router_only", "records") != nil {
			return errProfileSet
		}
	}
	if c.DNS, err = normalizeLANDNS(c.DNS); err != nil || lanUsesDNSAddress(c.LAN, c.DNS) {
		return errProfileSet
	}
	return nil
}

func hasAddress(dev, want string) (bool, error) {
	addresses, err := interfacePrefixes(dev)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(addresses, func(p netip.Prefix) bool { return p.Addr().Is4() && (want == "" || p.String() == want) }), nil
}

func (m *StaticWANManager) observeServices(ctx context.Context, c *ConfirmedNetwork, files map[string][]byte) error {
	dns, ok := files[stateDir+"lan-dnsmasq.conf"]
	if !ok || !bytes.Equal(files[stateDir+"lan-nftables.conf"], renderLANAccess(c.LAN, c.DNS)) {
		return errProfileSet
	}
	input, err := m.clientDNSInput(ctx)
	if err != nil {
		return errProfileSet
	}
	expected := renderLANService(c.LAN, m.reservationPath(), c.DNS, m.clientForwarders(input, c.DNS))
	// A dynamic forwarder can change between samples. Never import it.
	fixed, _, _ := bytes.Cut(dns, []byte(wanForwarderMarker))
	rendered, _, _ := bytes.Cut(expected, []byte(wanForwarderMarker))
	if !bytes.Equal(fixed, rendered) {
		return errProfileSet
	}
	state, err := m.run(ctx, "/usr/bin/systemctl", "--system", "show", "--property=ActiveState", "--value", lanDNSUnit)
	if err != nil {
		return errProfileSet
	}
	c.Observed.DHCPDNS = strings.TrimSpace(state) == "active" && bytes.Equal(dns, expected)
	active, err := m.firewallTableExists(ctx)
	if err != nil || active != c.Enabled {
		return errProfileSet
	}
	if active {
		expected, err := m.firewallContent(ctx, c.LAN)
		if err != nil || !bytes.Equal(expected, files[stateDir+"firewall.nft"]) {
			return errProfileSet
		}
		live, err := m.runNetAdmin(ctx, "/usr/sbin/nft", "-j", "list", "table", "inet", firewallTable)
		if err != nil || !observedChains(expected, []byte(live)) {
			return errProfileSet
		}
		c.Observed.Forwarding = m.firewallReady(ctx)
		c.Observed.Zones = m.installedFirewallZones(ctx)
	}
	c.Observed.Routing = m.routingReady(ctx)
	return nil
}

// InspectProjection runs inside WithProjection. The backup validator also
// checks bridge membership, VLAN children, IPv6 drop-ins and active PPP carrier.
func (m *StaticWANManager) InspectProjection(ctx context.Context, files map[string][]byte) (ConfirmedNetwork, error) {
	var zero ConfirmedNetwork
	names, err := roles.Load(roles.ConfigPath)
	if err != nil {
		return zero, errProfileSet
	}
	// A confirmed Ethernet swap updates the installed snapshot. The bootstrap
	// file is not a second writer. Accept only the exact inverse on the same
	// pair, with the original management interface and a verified snapshot.
	if names != roles.Active() {
		swapped := names
		swapped.WAN, swapped.LAN = names.LAN, names.WAN
		path := roles.InstalledSnapshot(m.executable)
		if swapped != roles.Active() || path == "" {
			return zero, errProfileSet
		}
		installed, e := roles.Load(path)
		if e != nil || installed != swapped {
			return zero, errProfileSet
		}
		names = installed
		files["reference/roles.json"], err = json.Marshal(installed)
	}
	if err != nil || ValidateProfileSet(files, true) != nil || CheckSelectedProfiles(ctx, files) != nil {
		return zero, errProfileSet
	}
	c, err := configuredLinks(files, names)
	if err != nil || c.owners(files) != nil {
		return zero, errProfileSet
	}
	j, err := readTransactionJournal(m.statePath)
	if err != nil || j != nil && !j.terminal() {
		return zero, ErrStaticWANPending
	}
	c.Revision = "0"
	if j != nil {
		revision := j.BaseRevision
		if j.Stage == confirmed {
			revision = j.CandidateRevision
		}
		c.Revision = strconv.FormatUint(revision, 10)
	}
	c.Observed.LANAddress, err = hasAddress(lanDevice(&c.LAN), c.LAN.Address)
	if err != nil {
		return zero, errProfileSet
	}
	dev, want := names.WAN, ""
	if c.Line != nil && c.Line.VLANID != 0 {
		dev = roles.WANVLAN
	}
	if c.Static != nil {
		want = c.Static.Address
	}
	if c.PPP != nil {
		dev = roles.WANPPP
	}
	c.Observed.WANAddress, err = hasAddress(dev, want)
	if err != nil && dev == roles.WANPPP {
		// A disconnected PPP session does not remove its configured profile.
		links, listErr := net.Interfaces()
		if listErr == nil && !slices.ContainsFunc(links, func(i net.Interface) bool { return i.Name == dev }) {
			err = nil
		}
	}
	if err != nil {
		return zero, errProfileSet
	}
	c.Observed.Topology = c.LAN.Bridge == nil || bridgeMatches(c.LAN.Bridge) && (c.LAN.Bridge.VLAN == nil || m.vlanReady(ctx, &c.LAN))
	if err = m.observeServices(ctx, &c, files); err != nil {
		return zero, err
	}
	return c, nil
}
