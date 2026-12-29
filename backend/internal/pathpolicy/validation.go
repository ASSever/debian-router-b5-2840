package pathpolicy

import (
	"net"
	"net/netip"
	"regexp"
	"strings"
)

var (
	id     = regexp.MustCompile("^[a-z][a-z0-9_-]{0,62}$")
	device = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$")
)

func address(v string) bool {
	a, e := netip.ParseAddr(v)
	return e == nil && a.Zone() == "" && !a.Is4In6() && a.String() == v && (a.IsGlobalUnicast() || a.IsLoopback())
}

func prefix(v string) bool {
	p, e := netip.ParsePrefix(v)
	return e == nil && !p.Addr().Is4In6() && p.Masked().String() == v
}

func hostname(v string) bool {
	if len(v) > 253 || !strings.Contains(v, ".") || !strings.ContainsAny(v, "abcdefghijklmnopqrstuvwxyz") {
		return false
	}
	for _, part := range strings.Split(v, ".") {
		if !label.MatchString(part) {
			return false
		}
	}
	return true
}

func validMAC(v string) bool {
	m, e := net.ParseMAC(v)
	return e == nil && len(m) == 6 && m[0]&1 == 0 && m.String() == v && v != "00:00:00:00:00:00"
}

func (p Packet) valid() bool {
	if !address(p.Source) || p.Port == 0 || p.Protocol != "tcp" && p.Protocol != "udp" {
		return false
	}
	switch p.Zone {
	case "explicit":
		return p.MAC == "" && netip.MustParseAddr(p.Source).IsLoopback() && (address(p.Destination) || hostname(p.Destination))
	case "lan":
		if !validMAC(p.MAC) || netip.MustParseAddr(p.Source).IsLoopback() {
			return false
		}
	case "wan", "host":
		if p.MAC != "" {
			return false
		}
	default:
		return false
	}
	return address(p.Destination) && strings.Contains(p.Source, ":") == strings.Contains(p.Destination, ":")
}

func (r Rule) valid() bool {
	if !id.MatchString(r.ID) || r.Priority == 0 || (r.Zone != "lan" && r.Zone != "host" && r.Zone != "explicit") {
		return false
	}
	if r.MAC != "" && (r.Zone != "lan" || !validMAC(r.MAC)) {
		return false
	}
	if r.Source != "*" && !address(r.Source) && !prefix(r.Source) && !selector(r.Source) {
		return false
	}
	if r.Protocol != "tcp" && r.Protocol != "udp" && r.Protocol != "any" {
		return false
	}
	v := r.Destination
	return v == "*" || address(v) || prefix(v) || r.Zone == "explicit" && hostname(strings.TrimPrefix(v, "*.")) || r.Zone == "lan" && domainPattern(v) != ""
}

// Resource represents an external claim. Executor reservations are added
// automatically, so omitting a redundant claim never frees an occupied slot.
type Resource struct {
	Owner    string  `json:"owner"`
	Table    uint32  `json:"table,omitempty"`
	Priority uint32  `json:"priority,omitempty"`
	Mask     uint32  `json:"mask,omitempty"`
	Device   string  `json:"device,omitempty"`
	Queue    *uint16 `json:"queue,omitempty"`
	Hook     string  `json:"hook,omitempty"`
}

func checkClaims(external []Resource, engines map[string]bool) string {
	claims := []Resource{{Owner: "kernel", Table: 253, Priority: 32767}, {Owner: "kernel", Table: 254, Priority: 32766},
		{Owner: "kernel", Table: 255}, {Owner: "edge", Table: 24224, Priority: 24224}, {Owner: "edge", Table: 24226, Priority: 24226},
		{Owner: "probe", Mask: 0x01000000}, {Owner: "pbr", Mask: 0x0c000000, Table: 24180, Priority: 24180}, {Owner: "pbr", Table: 24181, Priority: 24181}}
	if engines["tun"] || engines["legacy-tcp"] {
		claims = append(claims, Resource{Owner: "tun", Table: 24170, Priority: 24170, Device: "b5tun", Mask: 0x10000000})
	}
	if engines["wireguard"] {
		claims = append(claims, Resource{Owner: "wireguard", Table: 24160, Priority: 24160, Device: "b5wgc"})
	}
	if engines["scoped"] {
		q := uint16(62232)
		claims = append(claims, Resource{Owner: "scoped", Queue: &q, Mask: 0x42000000})
	}
	for _, r := range external {
		if !id.MatchString(r.Owner) || r.Device != "" && !device.MatchString(r.Device) ||
			(r.Table == 0 && r.Priority == 0 && r.Mask == 0 && r.Device == "" && r.Queue == nil && r.Hook == "") {
			return "invalid_claim"
		}
		for _, c := range claims {
			switch {
			case r.Table != 0 && r.Table == c.Table:
				return "table_collision"
			case r.Priority != 0 && r.Priority == c.Priority:
				return "priority_collision"
			case r.Device != "" && r.Device == c.Device:
				return "device_collision"
			case r.Mask&c.Mask != 0:
				return "mark_collision"
			case r.Queue != nil && c.Queue != nil && *r.Queue == *c.Queue:
				return "queue_collision"
			}
		}
		if engines["wireguard"] && r.Priority > 0 && r.Priority <= 24161 {
			// The live preflight reserves the entire range through the DNS probe.
			return "priority_collision"
		}
		if r.Hook != "" {
			switch r.Hook {
			case "global-zapret", "failover", "dnat", "flowtable", "zones", "pbr", "vpn", "tun":
				return "unsupported_hook"
			default:
				return "invalid_claim"
			}
		}
		if engines["wireguard"] || engines["legacy-tcp"] || engines["tun"] {
			if r.Mask != 0 || r.Device == "b5wgc" || r.Device == "b5wgs" || r.Device == "b5tun" {
				return "incompatible_engines"
			}
		}
		claims = append(claims, r)
	}
	return ""
}

func (s Snapshot) resolve() (map[string]Profile, string) {
	byID, targets := map[string]Profile{}, map[string]Profile{}
	engines := map[string]bool{}
	for _, p := range s.Profiles {
		if !id.MatchString(p.ID) || byID[p.ID].ID != "" {
			return nil, "profile_id"
		}
		if (p.Kind == "alias") != (p.Ref != "") || p.Kind == "alias" && (p.Ready || p.IPv6) {
			return nil, "invalid_profile"
		}
		switch p.Kind {
		case Direct, Block, "alias":
			if p.Engine != "" {
				return nil, "invalid_profile"
			}
		case Proxy:
			if p.Engine != "explicit" && p.Engine != "tun" && p.Engine != "legacy-tcp" {
				return nil, "unsupported_engine"
			}
		case Assisted:
			if p.Engine != "scoped" && p.Engine != "alt11" && p.Engine != "alt11-tcp" {
				return nil, "unsupported_engine"
			}
		case WireGuard:
			if p.Engine != "wireguard" {
				return nil, "unsupported_engine"
			}
		default:
			return nil, "invalid_profile"
		}
		if engines[p.Engine] && p.Engine != "explicit" && p.Engine != "" {
			return nil, "executor_collision"
		}
		engines[p.Engine] = true
		byID[p.ID] = p
	}
	for _, p := range s.Profiles {
		t := p
		for depth := 0; t.Ref != ""; depth++ {
			if depth >= len(byID) {
				return nil, "cycle"
			}
			t = byID[t.Ref]
			if t.ID == "" {
				return nil, "missing_profile"
			}
		}
		targets[p.ID] = t
	}
	if engines["alt11"] || engines["alt11-tcp"] {
		if engines["alt11"] && engines["alt11-tcp"] || engines["wireguard"] || engines["legacy-tcp"] ||
			engines["tun"] || engines["scoped"] || s.Pair != nil || len(s.Occupied) != 0 {
			return nil, "incompatible_engines"
		}
		var first *Rule
		for i, r := range s.Rules {
			t := targets[r.Profile]
			if t.Kind != Assisted {
				continue
			}
			if r.Zone != "lan" || !validMAC(r.MAC) || !address(r.Source) || !address(r.Destination) ||
				!netip.MustParseAddr(r.Source).Is4() || !netip.MustParseAddr(r.Destination).Is4() ||
				!netip.MustParseAddr(r.Source).IsGlobalUnicast() || !netip.MustParseAddr(r.Destination).IsGlobalUnicast() ||
				r.Source == r.Destination || r.Profile != t.ID || first != nil && (r.Source != first.Source || r.MAC != first.MAC || r.Destination != first.Destination) {
				return nil, "unsupported_scope"
			}
			first = &s.Rules[i]
		}
	}
	if s.Pair != nil {
		if why := s.validatePair(byID); why != "" {
			return nil, why
		}
	} else if engines["wireguard"] && (engines["tun"] || engines["legacy-tcp"] || engines["scoped"]) ||
		engines["legacy-tcp"] && engines["tun"] || engines["scoped"] && !engines["tun"] {
		return nil, "incompatible_engines"
	}
	return targets, checkClaims(s.Occupied, engines)
}

func (s Snapshot) validate() (map[string]Profile, string) {
	if !s.Packet.valid() {
		return nil, "invalid_packet"
	}
	if len(s.Rules) > 256 || len(s.Profiles) > 128 || len(s.Guards) > 128 || len(s.Occupied) > 128 {
		return nil, "limit"
	}
	for _, v := range s.Local {
		if !address(v) {
			return nil, "invalid_local"
		}
	}
	for _, name := range s.Plain {
		if !device.MatchString(name) {
			return nil, "invalid_device"
		}
	}
	for _, r := range s.Routes {
		if !prefix(r.Prefix) || !device.MatchString(r.Device) {
			return nil, "invalid_route"
		}
	}
	targets, reason := s.resolve()
	if reason != "" {
		return nil, reason
	}
	seen := map[string]bool{}
	for _, g := range s.Guards {
		t := targets[g.Profile]
		if t.ID == "" {
			return nil, "missing_profile"
		}
		if t.Kind != WireGuard || t.ID != g.Profile || !validMAC(g.MAC) || seen[g.MAC] || len(g.Addresses) == 0 {
			return nil, "invalid_guard"
		}
		seen[g.MAC] = true
		for _, a := range g.Addresses {
			if !address(a) || seen[a] {
				return nil, "invalid_guard"
			}
			seen[a] = true
		}
	}
	names := map[string]bool{}
	type rank struct {
		zone     string
		priority uint16
	}
	ranks := map[rank]bool{}
	for _, r := range s.Rules {
		k := rank{r.Zone, r.Priority}
		if !r.valid() || names[r.ID] {
			return nil, "invalid_rule"
		}
		if targets[r.Profile].ID == "" {
			return nil, "missing_profile"
		}
		if ranks[k] {
			return nil, "ambiguous_priority"
		}
		ranks[k], names[r.ID] = true, true
	}
	return targets, s.validateSources()
}
