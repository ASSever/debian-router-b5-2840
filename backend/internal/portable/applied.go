package portable

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/desiredstate"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
)

// Comparison rows distinguish missing intent from disagreement with runtime.
// A missing draft is not an implicit request to reset the router.
type Comparison struct {
	Section     string `json:"section"`
	Draft       string `json:"draft"`
	Observation string `json:"observation"`
}

func CompareNetwork(c network.ConfirmedNetwork, draft desiredstate.Snapshot) []Comparison {
	w, l := "absent", "absent"
	if draft.Revision != 0 {
		if draft.WAN.Mode == desiredstate.WANUnknown {
			w = "unknown"
		} else {
			w = "different"
			if string(draft.WAN.Mode) == c.Mode && reflect.DeepEqual(draft.WAN.Static, c.Static) {
				w = "match"
			}
		}
		if draft.LAN != nil {
			l = "different"
			if reflect.DeepEqual(draft.LAN.Settings, c.LAN) {
				l = "match"
			}
		}
	}
	state := func(same bool) string {
		if same {
			return "match"
		}
		return "different"
	}
	wan := state(c.Observed.WANAddress)
	if c.Mode == "dhcp" && c.Observed.WANAddress {
		wan = "dynamic"
	}
	edge := state(c.Enabled == c.Observed.Forwarding && c.Zoned == c.Observed.Zones)
	if c.Enabled && edge == "match" {
		edge = "structure_only"
	}
	return []Comparison{
		{"roles", "unsupported", "match"},
		{"wan", w, wan},
		{"lan", l, state(c.Observed.LANAddress && c.Observed.Topology)},
		{"dhcp_dns", "unsupported", state(c.Observed.DHCPDNS)},
		{"edge", "unsupported", edge},
		{"routing", "unsupported", state(c.Observed.Routing)},
	}
}

func list[T any](items []T) []T { return append([]T{}, items...) }

func policyItems(rules []network.PolicyRule) []Rule {
	out := make([]Rule, 0, len(rules))
	occurrences := map[string]int{}
	for _, p := range rules {
		// Legacy policies have no ID. Retain the identity across reordering
		// distinct matches, editing comments, disabling or changing the verdict.
		key := p
		key.Action, key.Comment, key.Enabled = "", "", false
		raw, _ := json.Marshal(key)
		hash := sha256.Sum256(raw)
		prefix := fmt.Sprintf("rule-%x", hash[:16])
		occurrences[prefix]++
		out = append(out, Rule{ID: fmt.Sprintf("%s-%d", prefix, occurrences[prefix]), Source: p.Source, Destination: p.Destination, Family: p.Family, Protocol: p.Protocol, FirstPort: p.FirstPort, LastPort: p.LastPort, Action: p.Action, Enabled: p.Enabled, SourceCIDR: optional(p.SourceCIDR, p.SourceCIDR == ""), TargetCIDR: optional(p.TargetCIDR, p.TargetCIDR == ""), SourceMAC: optional(p.SourceMAC, p.SourceMAC == ""), Comment: optional(p.Comment, p.Comment == "")})
	}
	return out
}

func Applied(c network.ConfirmedNetwork) (Document, map[string]string, error) {
	if c.Reservations == nil || c.DNS.Records == nil || c.Routing.Routes == nil || c.Mode == "" || c.Mode == "unknown" || (c.Mode == "pppoe") != (c.PPP != nil) {
		return Document{}, nil, issue(fieldPath("sections", "network"), "missing_owner")
	}
	link := c.LAN
	link.Bridge = nil
	draft := desiredstate.Document{Version: desiredstate.Version, WAN: desiredstate.WAN{Mode: desiredstate.WANMode(c.Mode), Static: c.Static}, LAN: &desiredstate.LAN{Uplink: "wan", Settings: link}}
	if c.PPP != nil {
		draft.WAN.Credentials = desiredstate.PPPoECredentials
	}
	result, err := Project(draft)
	if err != nil {
		return Document{}, nil, err
	}
	d := result.Document
	if d.Sections.LAN.DHCP == nil {
		d.Sections.LAN.DHCP = &DHCP{Enabled: true, LeaseSeconds: 43200}
	}
	n := &NetworkOptions{Provider: c.Provider}
	d.Sections.Network = n
	bridge, ports := logicalBridge(c.LAN.Bridge, c.Roles.LAN)
	n.Bridge = bridge
	if ports == nil {
		ports = map[string]string{}
	}
	ports["wan"], ports["lan"], ports["management"] = c.Roles.WAN, c.Roles.LAN, c.Roles.Management
	if v := c.Line; v != nil {
		n.Line = &Line{v.VLANID, v.Priority, v.MTU, v.MAC}
	}
	if v := c.PPP; v != nil {
		n.PPP = &PPPSizes{v.MTU, v.MRU}
	}
	n.Reservations = Collection[Reservation]{Mode: "merge", Items: []Reservation{}}
	for _, r := range c.Reservations {
		n.Reservations.Items = append(n.Reservations.Items, Reservation{"host-" + strings.ReplaceAll(r.MAC, ":", ""), r.MAC, r.Address})
	}
	s := c.DNS
	n.DNS = LocalDNS{Primary: s.Primary, Backup: s.Backup, RouterOnly: s.RouterOnly, Records: s.Records, Resolver: s.Resolver}
	if s.Resolver != nil && s.Resolver.Filter != nil {
		profile, filter := *s.Resolver, *s.Resolver.Filter
		filter.Allow, filter.Block, filter.Scopes = list(filter.Allow), list(filter.Block), list(filter.Scopes)
		profile.Filter = &filter
		n.DNS.Resolver = &profile
	}
	r := c.Routing
	n.Routing = Routing{Paths: list(r.Paths), IPv6Auto: r.IPv6Auto, IPv6ULA: r.IPv6ULA, Routes: r.Routes}
	if b := r.Backup; b != nil {
		ports["backup"] = b.Device
		n.Routing.Backup = &Backup{"backup", b.Address, b.Gateway}
	}
	if v := r.IPv6; v != nil {
		n.Routing.IPv6 = &IPv6{v.WANAddress, v.WANGateway, v.LANPrefix}
	}
	f := c.Rules
	n.Edge = Edge{Enabled: c.Enabled, Zoned: c.Zoned, Devices: list(f.Devices), Forwards: list(f.Forwards), Allow: list(f.Allow), Block: list(f.Block)}
	d.Sections.Rules = &Collection[Rule]{Mode: "merge", Items: policyItems(f.Policy)}
	if _, err := Encode(d); err != nil {
		return Document{}, nil, err
	}
	return d.Canonical(), ports, nil
}
