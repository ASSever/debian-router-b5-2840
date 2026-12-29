package pathpolicy

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	"net/netip"
	"slices"
	"strings"
)

const (
	Local     Kind = "local"
	WireGuard Kind = "wireguard"
)

// Snapshot describes one new flow. Callers supply observations, never commands,
// credentials, or handles to live state. Simulation cannot commit a projection.
type Snapshot struct {
	Pair       *Pair       `json:"pair,omitempty"`
	DNS        *DNSContext `json:"dns,omitempty"`
	Sources    *SourceMap  `json:"sources,omitempty"`
	Packet     Packet      `json:"packet"`
	Local      []string    `json:"local"`
	Forwarding bool        `json:"forwarding"`
	Routes     []Route     `json:"routes"`
	Plain      []string    `json:"plain,omitempty"`
	Guards     []Guard     `json:"guards"`
	Profiles   []Profile   `json:"profiles"`
	Rules      []Rule      `json:"rules"`
	Occupied   []Resource  `json:"occupied"`
}

type Packet struct {
	Zone        string `json:"zone"`
	Source      string `json:"source"`
	MAC         string `json:"mac,omitempty"`
	Destination string `json:"destination"`
	Protocol    string `json:"protocol"`
	Port        uint16 `json:"port"`
}

type Route struct {
	Prefix string `json:"prefix"`
	Device string `json:"device"`
	Metric uint32 `json:"metric"`
}

type Guard struct {
	MAC       string   `json:"mac"`
	Addresses []string `json:"addresses"`
	Profile   string   `json:"profile"`
}

type Profile struct {
	ID     string `json:"id"`
	Kind   Kind   `json:"kind"`
	Engine string `json:"engine,omitempty"`
	Ref    string `json:"ref,omitempty"`
	Ready  bool   `json:"ready"`
	IPv6   bool   `json:"ipv6"`
}

type Rule struct {
	ID          string `json:"id"`
	Priority    uint16 `json:"priority"`
	Zone        string `json:"zone"`
	Source      string `json:"source"`
	MAC         string `json:"mac,omitempty"`
	Destination string `json:"destination"`
	Protocol    string `json:"protocol"`
	Port        uint16 `json:"port,omitempty"`
	Profile     string `json:"profile"`
}

type Candidate struct {
	Rule    string `json:"rule"`
	Profile string `json:"profile"`
	Target  string `json:"target"`
	Reason  string `json:"reason"`
}

type Decision struct {
	Domain     *DomainView `json:"domain,omitempty"`
	Source     *SourceView `json:"source,omitempty"`
	Valid      bool        `json:"valid"`
	Path       Kind        `json:"path"`
	Reason     string      `json:"reason"`
	Rule       string      `json:"rule,omitempty"`
	Target     string      `json:"target,omitempty"`
	Device     string      `json:"device,omitempty"`
	Candidates []Candidate `json:"candidates"`
}

// Simulate accepts exactly one bounded snapshot. Re-encoding rejects missing,
// unknown, case-folded and null fields. Canonicalization rejects duplicate keys.
func Simulate(in io.Reader) (Decision, error) {
	s, err := DecodeSnapshot(in)
	if err != nil {
		return Decision{}, err
	}
	return s.Decide(), nil
}

// DecodeSnapshot enforces the same wire contract for both diagnostic commands.
func DecodeSnapshot(in io.Reader) (Snapshot, error) {
	const limit = 65536
	var s Snapshot
	raw, err := io.ReadAll(io.LimitReader(in, limit+1))
	invalid := errors.New("invalid_snapshot")
	if err != nil || len(raw) > limit || json.Unmarshal(raw, &s) != nil ||
		s.Local == nil || s.Routes == nil || s.Guards == nil || s.Profiles == nil || s.Rules == nil || s.Occupied == nil {
		return Snapshot{}, invalid
	}
	encoded, err := json.Marshal(s)
	a, b := jsontext.Value(raw), jsontext.Value(encoded)
	if err != nil || a.Canonicalize() != nil || b.Canonicalize() != nil || !bytes.Equal(a, b) {
		return Snapshot{}, invalid
	}
	return s, nil
}

func (r Rule) excludes(p Packet, view *SourceView) string {
	switch {
	case r.Zone != p.Zone:
		return "zone"
	case r.MAC != "" && r.MAC != p.MAC:
		return "mac"
	case selector(r.Source) && !view.includes(r.Source):
		return "membership"
	case !selector(r.Source) && !matches(r.Source, p.Source):
		return "source"
	case !matches(r.Destination, p.Destination):
		return "destination"
	case r.Protocol != "any" && r.Protocol != p.Protocol:
		return "protocol"
	case r.Port != 0 && r.Port != p.Port:
		return "port"
	}
	return ""
}

func matches(pattern, value string) bool {
	if pattern == "*" || pattern == value {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		return !address(value) && (value == pattern[2:] || strings.HasSuffix(value, pattern[1:]))
	}
	prefix, err := netip.ParsePrefix(pattern)
	ip, e := netip.ParseAddr(value)
	return err == nil && e == nil && prefix.Contains(ip)
}

// A guard remains in force when either identity changes. Only the exact
// binding may reach the protected executor. No alternate direct selection.
func (s Snapshot) protection(target Profile) string {
	p := s.Packet
	if p.Zone != "lan" {
		return ""
	}
	for _, g := range s.Guards {
		mac, ip := g.MAC == p.MAC, slices.Contains(g.Addresses, p.Source)
		if (mac || ip) && (!mac || !ip || target.ID != g.Profile) {
			return "protected_client"
		}
	}
	return ""
}

// Scoped TUN owns the selected source. A default direct rule is not an
// exception to that guard, even when the client's address has changed.
func (s Snapshot) transparentLimit(r Rule, t Profile, targets map[string]Profile) string {
	p := s.Packet
	if p.Zone != "lan" {
		return ""
	}
	scoped, bound := false, false
	for _, profile := range s.Profiles {
		if profile.Engine == "scoped" {
			scoped = true
		}
	}
	for _, other := range s.Rules {
		if other.Zone != "lan" || targets[other.Profile].Engine != "tun" {
			continue
		}
		if other.MAC == p.MAC || other.Source == p.Source {
			bound = true
			if other.Source == p.Source && other.MAC != p.MAC {
				return "client_mismatch"
			}
		}
	}
	exact := r.Source == p.Source && r.Destination == p.Destination
	switch {
	case t.Engine == "legacy-tcp" && !exact:
		return "unsupported_scope"
	case t.Engine == "scoped" || t.Engine == "tun":
		if !exact || r.MAC != p.MAC {
			return "unsupported_scope"
		}
	case t.Kind == Direct && bound && (scoped || p.Protocol == "udp" || strings.Contains(p.Source, ":")):
		if !scoped || !exact || r.MAC != p.MAC {
			return "transparent_guard"
		}
	}
	return ""
}

func (s Snapshot) unavailable(t Profile) string {
	p := s.Packet
	if reason := s.protection(t); reason != "" {
		return reason
	}
	if p.Zone == "lan" && !s.Forwarding {
		return "forwarding_off"
	}
	if !t.Ready {
		return "executor_down"
	}
	v6 := strings.Contains(p.Destination, ":")
	if v6 && !t.IPv6 {
		return "family"
	}
	switch t.Kind {
	case Direct:
		return ""
	case WireGuard:
		if p.Zone == "lan" {
			return ""
		}
	case Proxy:
		switch t.Engine {
		case "explicit":
			if p.Zone == "explicit" && p.Protocol == "tcp" {
				return ""
			}
		case "tun":
			if p.Zone == "lan" {
				return ""
			}
		case "legacy-tcp":
			if p.Zone == "lan" && !v6 && p.Protocol == "tcp" {
				return ""
			}
		}
	case Assisted:
		if p.Zone == "lan" && !v6 && (p.Protocol == "tcp" && p.Port == 443 || p.Protocol == "udp" && p.Port == 19302 && t.Engine != "alt11-tcp") {
			return ""
		}
	}
	return "unsupported_path"
}

// Host lookup is intentionally limited to a plain main table with no PBR.
func (s Snapshot) route() (string, string) {
	ip := netip.MustParseAddr(s.Packet.Destination)
	var best Route
	bits := -1
	ambiguous := false
	for _, r := range s.Routes {
		prefix := netip.MustParsePrefix(r.Prefix)
		if !prefix.Contains(ip) {
			continue
		}
		if prefix.Bits() > bits || prefix.Bits() == bits && r.Metric < best.Metric {
			best, bits, ambiguous = r, prefix.Bits(), false
		} else if prefix.Bits() == bits && r.Metric == best.Metric && best.Device != r.Device {
			ambiguous = true
		}
	}
	if ambiguous {
		return "", "ambiguous_route"
	}
	if bits < 0 {
		return "", "no_route"
	}
	if !slices.Contains(s.Plain, best.Device) {
		return "", "unknown_device"
	}
	switch best.Device {
	case "lo", "b5wgc", "b5wgs", "b5tun":
		return "", "reserved_device"
	}
	for _, r := range s.Occupied {
		if r.Device == best.Device {
			return "", "device_collision"
		}
	}
	return best.Device, ""
}

// Decide resolves every reference before matching. An explicit deny wins
// over every ordinary rule, regardless of the order supplied by the caller.
func (s Snapshot) Decide() Decision {
	d := Decision{Path: Block, Candidates: []Candidate{}}
	targets, reason := s.validate()
	if reason != "" {
		d.Reason = reason
		return d
	}
	index, reason := s.indexDNS()
	if reason != "" {
		d.Reason = reason
		return d
	}
	return s.decide(targets, index)
}

func (s Snapshot) decide(targets map[string]Profile, index dnsIndex) Decision {
	d := Decision{Valid: true, Path: Block, Candidates: []Candidate{}}
	p := s.Packet
	if s.Sources != nil && p.Zone == "lan" {
		d.Source = s.Sources.preview(p)
	}
	rules := slices.Clone(s.Rules)
	// Bound selectors are equivalent to exact pairs for executor guards.
	for i, r := range rules {
		if selector(r.Source) && d.Source.includes(r.Source) {
			rules[i].Source, rules[i].MAC = p.Source, p.MAC
		}
	}
	domainReason := s.bindDomains(rules, targets, &d, index)
	s.Rules = rules
	slices.SortFunc(rules, func(a, b Rule) int { return int(a.Priority) - int(b.Priority) })
	selected := -1
	for i, r := range rules {
		t := targets[r.Profile]
		c := Candidate{r.ID, r.Profile, t.ID, r.excludes(p, d.Source)}
		if c.Reason == "" {
			if d.Source != nil {
				d.Source.Matches = append(d.Source.Matches, r.ID)
			}
			c.Reason = "lower_priority"
			if selected < 0 || (t.Kind == Block && targets[rules[selected].Profile].Kind != Block) {
				selected = i
			}
		}
		d.Candidates = append(d.Candidates, c)
	}
	switch {
	case p.Zone == "wan":
		d.Reason = "wan_excluded"
	case p.Zone != "explicit" && slices.Contains(s.Local, p.Destination):
		d.Path, d.Reason = Local, "local_delivery"
	case d.Source != nil && d.Source.State != "observed":
		d.Reason = d.Source.State
	case domainReason != "":
		d.Reason = domainReason
	case s.Pair != nil && (p.Destination == s.Pair.VPN.Endpoint || p.Destination == s.Pair.Proxy.Endpoint):
		d.Reason = "transport_endpoint"
	case selected < 0:
		d.Reason = "no_match"
	default:
		r := rules[selected]
		t := targets[r.Profile]
		d.Rule, d.Target = r.ID, t.ID
		if t.Kind == Block {
			d.Reason = "deny"
		} else {
			d.Reason = s.unavailable(t)
			if d.Reason == "" {
				d.Reason = s.transparentLimit(r, t, targets)
			}
			if d.Reason == "" && p.Zone == "host" {
				d.Device, d.Reason = s.route()
			}
			if d.Reason == "" {
				d.Path, d.Reason = t.Kind, "selected"
			}
		}
	}
	for i, c := range d.Candidates {
		if c.Reason != "lower_priority" {
			continue
		}
		switch {
		case d.Rule == "":
			d.Candidates[i].Reason = d.Reason
		case i == selected:
			d.Candidates[i].Reason = d.Reason
		case d.Reason == "deny":
			d.Candidates[i].Reason = "denied"
		case s.protection(targets[c.Profile]) != "":
			d.Candidates[i].Reason = "protected_client"
		}
	}
	return d
}
